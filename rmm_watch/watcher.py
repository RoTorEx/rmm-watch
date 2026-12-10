"""Background watcher loop, persistent audit log, scanner, and morning digest."""
from __future__ import annotations

import json
import os
import re
import signal
import sys
import time
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .config import WatchConfig
from .detector import (
    LogDetector,
    WatchEvent,
    diff_policy_snapshots,
    list_relay_files,
    scan_scriptlib_for_unknown,
    snapshot_sensitive_policies,
)
from .notifier import MacNotifier, get_hid_idle_seconds


RE_AGENT_LOG = re.compile(r"^NinjaRMMAgent_(\d{8})T(\d{2}\.\d{2}\.\d{2})\.(\d+)\.log$")


def list_agent_logs(logs_dir: Path) -> List[Path]:
    """Return NinjaRMMAgent_*.log files sorted chronologically by sequence number and name."""
    if not logs_dir.is_dir():
        return []
    entries: List[Tuple[str, int, Path]] = []
    for p in logs_dir.iterdir():
        if not p.is_file():
            continue
        m = RE_AGENT_LOG.match(p.name)
        if m:
            entries.append((m.group(1) + m.group(2), int(m.group(3)), p))
    entries.sort(key=lambda item: (item[1], item[0]))
    return [item[2] for item in entries]


def _extract_log_timestamp(log_path: Path, line: str) -> Optional[str]:
    """Combine date from NinjaRMMAgent_YYYYMMDD... filename with HH:MM:SS from line."""
    m_file = RE_AGENT_LOG.match(log_path.name)
    m_time = re.match(r"^(\d{2}:\d{2}:\d{2})", line)
    if m_file and m_time:
        d = m_file.group(1)
        return f"{d[:4]}-{d[4:6]}-{d[6:8]}T{m_time.group(1)}"
    return None


def load_state(state_file: Path) -> Tuple[Dict[str, Any], bool]:
    """Load persisted state. Returns (state_dict, is_new)."""
    if not state_file.is_file():
        return {}, True
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data, False
    except (OSError, ValueError):
        pass
    return {}, True


def save_state(state_file: Path, state: Dict[str, Any]) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, state_file)


def append_event(events_file: Path, event: WatchEvent) -> None:
    events_file.parent.mkdir(parents=True, exist_ok=True)
    with events_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")


def read_events(events_file: Path, since: Optional[datetime] = None) -> List[WatchEvent]:
    if not events_file.is_file():
        return []
    events: List[WatchEvent] = []
    for raw in events_file.read_text(encoding="utf-8", errors="replace").splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            ev = WatchEvent.from_dict(json.loads(raw))
        except ValueError:
            continue
        if since is not None:
            ev_dt = _parse_event_dt(ev.timestamp)
            if ev_dt is not None and ev_dt < since:
                continue
        events.append(ev)
    return events


def _parse_event_dt(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is not None:
            return dt.astimezone().replace(tzinfo=None)
        return dt
    except ValueError:
        return None


def scan_existing_logs(cfg: WatchConfig) -> List[WatchEvent]:
    """Retroactively scan all currently retained NinjaRMMAgent_*.log files."""
    detector = LogDetector(cfg.allowlisted_script_ids, cfg.allowlisted_script_names)
    findings: List[WatchEvent] = []
    for log_path in list_agent_logs(cfg.logs_dir):
        with log_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                ts = _extract_log_timestamp(log_path, line)
                ev = detector.inspect_line(line, source=log_path.name, timestamp=ts)
                if ev is not None:
                    findings.append(ev)
    return findings


def build_digest_summary(
    events: List[WatchEvent],
    lookback_hours: int,
) -> Tuple[str, str, str]:
    """Return (title, subtitle, body) for a digest notification."""
    if not events:
        return (
            "RMM Watch — Morning Digest",
            f"All quiet (last {lookback_hours}h)",
            "No remote access, file, terminal, or unexpected script activity detected.",
        )

    counts = Counter(ev.category for ev in events)
    parts = [f"{cat}: {cnt}" for cat, cnt in counts.most_common(4)]
    last_ts = events[-1].timestamp
    return (
        f"RMM Watch — {len(events)} unusual event(s)!",
        f"Last {lookback_hours}h digest",
        f"{', '.join(parts)}. Latest: {last_ts}. See events.jsonl.",
    )


class RmmWatcher:
    """Stateful polling watchdog for NinjaRMMAgent logs, policies, and morning digest."""

    def __init__(
        self,
        cfg: WatchConfig,
        notifier: Optional[MacNotifier] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        idle_fn: Optional[Callable[[], Optional[float]]] = None,
    ) -> None:
        self.cfg = cfg
        self.notifier = notifier or MacNotifier(sound=cfg.notify_sound)
        self.now_fn = now_fn or datetime.now
        self.idle_fn = idle_fn or get_hid_idle_seconds
        self.detector = LogDetector(cfg.allowlisted_script_ids, cfg.allowlisted_script_names)

        self.state, is_new = load_state(cfg.state_file)
        self._last_alert_at: Dict[str, float] = {}
        self._stop_requested = False

        if is_new:
            self._initialize_state()

    def _initialize_state(self) -> None:
        """Seed initial cursors at current EOF so first startup does not replay old logs."""
        now = self.now_fn()
        logs = list_agent_logs(self.cfg.logs_dir)
        if logs:
            latest = logs[-1]
            st = latest.stat()
            self.state["log_file"] = latest.name
            self.state["log_inode"] = st.st_ino
            self.state["log_offset"] = st.st_size
        else:
            self.state["log_file"] = ""
            self.state["log_inode"] = 0
            self.state["log_offset"] = 0

        self.state["policies"] = snapshot_sensitive_policies(self.cfg.policy_dir)
        self.state["relay_files"] = sorted(list_relay_files(self.cfg.relay_logs_dir))
        self.state["reported_script_ids"] = []
        self.state["access_lost_notified"] = False

        # If first launched during/after morning hours today, schedule the first
        # morning digest for tomorrow so setup doesn't emit a spurious morning popup.
        if now.hour >= self.cfg.morning_digest.after_hour:
            self.state["last_digest_date"] = now.strftime("%Y-%m-%d")
        else:
            self.state["last_digest_date"] = ""

        save_state(self.cfg.state_file, self.state)

    def _emit_event(self, event: WatchEvent) -> None:
        append_event(self.cfg.events_file, event)

        dedup_key = f"{event.category}:{event.detail}"
        now_mono = time.monotonic()
        last = self._last_alert_at.get(dedup_key, -1e9)
        if now_mono - last < self.cfg.cooldown_seconds:
            return

        self._last_alert_at[dedup_key] = now_mono
        prefix = "ALERT" if event.severity == "critical" else "Notice"
        self.notifier.send(
            title=f"RMM Watch — {prefix}",
            subtitle=event.title,
            message=event.detail,
        )

    def _poll_logs(self) -> List[WatchEvent]:
        events: List[WatchEvent] = []
        try:
            logs = list_agent_logs(self.cfg.logs_dir)
        except PermissionError as exc:
            if not self.state.get("access_lost_notified"):
                self.state["access_lost_notified"] = True
                ev = WatchEvent(
                    timestamp=self.now_fn().isoformat(timespec="seconds"),
                    severity="warning",
                    category="log_access_lost",
                    title="Cannot read NinjaRMM logs",
                    detail=f"Permission denied reading {self.cfg.logs_dir}: {exc}",
                    source="watcher",
                )
                events.append(ev)
                self._emit_event(ev)
            return events

        if self.state.get("access_lost_notified"):
            self.state["access_lost_notified"] = False

        if not logs:
            return events

        prev_name = str(self.state.get("log_file") or "")
        prev_inode = int(self.state.get("log_inode") or 0)
        prev_offset = int(self.state.get("log_offset") or 0)

        # Find which files need to be read since our previous cursor.
        to_read: List[Tuple[Path, int]] = []
        found_prev = False
        for log_path in logs:
            try:
                st = log_path.stat()
            except OSError:
                continue
            if prev_inode and st.st_ino == prev_inode:
                found_prev = True
                start_offset = prev_offset if st.st_size >= prev_offset else 0
                to_read.append((log_path, start_offset))
            elif found_prev:
                to_read.append((log_path, 0))
            elif prev_name and log_path.name == prev_name:
                found_prev = True
                start_offset = prev_offset if st.st_size >= prev_offset else 0
                to_read.append((log_path, start_offset))

        if not found_prev:
            # Rotated completely past our previous file; read the newest file from start
            # if we previously tracked a file, or from EOF if we had none.
            latest = logs[-1]
            start_offset = 0 if prev_name else latest.stat().st_size
            to_read = [(latest, start_offset)]

        for log_path, start_offset in to_read:
            try:
                st = log_path.stat()
                with log_path.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(start_offset)
                    while True:
                        line = fh.readline()
                        if not line:
                            break
                        if not line.endswith("\n"):
                            # Partial line still being written; rewind and read next tick.
                            fh.seek(fh.tell() - len(line.encode("utf-8", errors="replace")))
                            break
                        ev = self.detector.inspect_line(
                            line,
                            source=log_path.name,
                            timestamp=self.now_fn().isoformat(timespec="seconds"),
                        )
                        if ev is not None:
                            events.append(ev)
                            self._emit_event(ev)
                    new_offset = fh.tell()
                self.state["log_file"] = log_path.name
                self.state["log_inode"] = st.st_ino
                self.state["log_offset"] = new_offset
            except PermissionError as exc:
                if not self.state.get("access_lost_notified"):
                    self.state["access_lost_notified"] = True
                    ev = WatchEvent(
                        timestamp=self.now_fn().isoformat(timespec="seconds"),
                        severity="warning",
                        category="log_access_lost",
                        title="Cannot read NinjaRMM log file",
                        detail=f"Permission denied reading {log_path.name}: {exc}",
                        source="watcher",
                    )
                    events.append(ev)
                    self._emit_event(ev)
                break
            except OSError:
                continue

        return events

    def _poll_policies_and_files(self) -> List[WatchEvent]:
        events: List[WatchEvent] = []
        now_iso = self.now_fn().isoformat(timespec="seconds")

        # 1. Policy transitions.
        current_policies = snapshot_sensitive_policies(self.cfg.policy_dir)
        prev_policies = dict(self.state.get("policies") or {})
        for ev in diff_policy_snapshots(prev_policies, current_policies, timestamp=now_iso):
            events.append(ev)
            self._emit_event(ev)
        self.state["policies"] = current_policies

        # 2. New scripts cached in scriptlib/.
        reported: Set[int] = {int(x) for x in self.state.get("reported_script_ids", [])}
        for sid, ev in scan_scriptlib_for_unknown(
            self.cfg.scriptlib_dir,
            self.detector.allowlisted_ids,
            reported,
            timestamp=now_iso,
        ):
            reported.add(sid)
            events.append(ev)
            self._emit_event(ev)
        self.state["reported_script_ids"] = sorted(reported)

        # 3. New files appearing in logs/njrelay/.
        prev_relay = set(self.state.get("relay_files") or [])
        curr_relay = list_relay_files(self.cfg.relay_logs_dir)
        new_relay = sorted(curr_relay - prev_relay)
        for fname in new_relay:
            ev = WatchEvent(
                timestamp=now_iso,
                severity="critical",
                category="remote_screen",
                title="New NinjaRelay session log",
                detail=f"File created in logs/njrelay/: {fname}",
                source="njrelay",
            )
            events.append(ev)
            self._emit_event(ev)
        self.state["relay_files"] = sorted(curr_relay)

        return events

    def _maybe_send_morning_digest(self) -> bool:
        md = self.cfg.morning_digest
        if not md.enabled:
            return False

        now = self.now_fn()
        today = now.strftime("%Y-%m-%d")
        if now.hour < md.after_hour:
            return False
        if self.state.get("last_digest_date") == today:
            return False

        idle_sec = self.idle_fn()
        if idle_sec is not None and idle_sec > md.max_idle_seconds:
            # Wait until the user wakes up and starts interacting with the Mac.
            return False

        since = now - timedelta(hours=md.lookback_hours)
        recent = read_events(self.cfg.events_file, since=since)
        title, subtitle, body = build_digest_summary(recent, md.lookback_hours)
        sound = self.cfg.notify_sound if recent else ""
        if self.notifier.send(title=title, subtitle=subtitle, message=body, sound=sound):
            self.state["last_digest_date"] = today
            return True
        return False

    def poll_once(self) -> List[WatchEvent]:
        """Run one complete polling cycle (logs, policies/files, morning digest)."""
        events = self._poll_logs()
        events.extend(self._poll_policies_and_files())
        self._maybe_send_morning_digest()
        save_state(self.cfg.state_file, self.state)
        return events

    def run_forever(self) -> None:
        def _handle_stop(signum: int, _frame: Any) -> None:
            self._stop_requested = True

        signal.signal(signal.SIGTERM, _handle_stop)
        signal.signal(signal.SIGINT, _handle_stop)

        print(
            f"rmm-watch: watching {self.cfg.logs_dir} "
            f"(allowlisted script IDs: {sorted(self.detector.allowlisted_ids)})",
            flush=True,
        )
        while not self._stop_requested:
            try:
                self.poll_once()
            except Exception as exc:
                print(f"rmm-watch: poll error: {exc}", file=sys.stderr, flush=True)
            time.sleep(self.cfg.poll_interval_seconds)
        print("rmm-watch: stopped cleanly.", flush=True)
