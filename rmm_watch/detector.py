"""Log line and filesystem event detector for NinjaRMM / NinjaOne agents."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


@dataclass
class WatchEvent:
    timestamp: str
    severity: str  # "critical" | "warning" | "info"
    category: str
    title: str
    detail: str
    source: str
    raw_line: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WatchEvent":
        return cls(
            timestamp=str(data.get("timestamp", "")),
            severity=str(data.get("severity", "warning")),
            category=str(data.get("category", "unknown")),
            title=str(data.get("title", "")),
            detail=str(data.get("detail", "")),
            source=str(data.get("source", "")),
            raw_line=str(data.get("raw_line", "")),
        )


# Patterns observed in NinjaRMMAgent logs.
RE_WAMP_INVOCATION = re.compile(r"Invocation added\s*:\s*([^\s,]+)")
RE_SCRIPT_LOADED = re.compile(
    r"Loaded script version from cache\.\s*Name:\s*([^;]+?);\s*ScriptId:\s*(\d+)"
)
RE_SCRIPT_FETCH = re.compile(
    r"Url\[https?://[^/\]]+/ws/agent/scripting/scripts/(\d+)"
)
RE_SCRIPT_EXEC = re.compile(r"Executing script \(([^/]+?)\s*/")
RE_NCPEER_ENABLED = re.compile(
    r"NCPeer:.*Enabled:\s*true", re.IGNORECASE
)

# Routine WAMP invocations that occur normally without manual intervention.
ROUTINE_WAMP_PREFIXES: Set[str] = {
    ".fetch:ACTIONSET_JOB",
    ".fetch:ALL_CONFIG",
    ".fetch:CUSTOMFIELDS_CONFIG",
    ".fetch:ITAMTAGS_CONFIG",
    ".fetch:CLIENTDOCUMENTATION_CONFIG",
    ".fetch:UNMANAGEDDEVICES_CONFIG",
    ".fetch:WIRELESSNETWORK_CONFIG",
    ".fetch:ACTIONSETSCHEDULES_CONFIG",
    ".fetch:SCHEDULEDTASK_CONFIG",
    ".fetch:MAINTENANCEMODE_CONFIG",
    ".fetch:CONDITIONS_CONFIG",
    ".fetch:CONDITION_JOB",
    ".fetch:PATCHMANAGEMENT_CONFIG",
    ".fetch:SOFTWAREPATCHMANAGEMENT_CONFIG",
    ".fetch:PATCH_MANAGEMENT_JOB",
    ".fetch:SOFTWARE_PATCH_MANAGEMENT_JOB",
    ".fetch:ANTIVIRUS_CONFIG",
    ".fetch:GET_ANTIVIRUS_CONFIG",
    ".fetch:ANTIVIRUS_JOB",
    ".fetch:GRAVITYZONE_CONFIG",
    ".fetch:CROWDSTRIKE_CONFIG",
    ".fetch:SENTINELONE_CONFIG",
    ".fetch:CONNECTWISE_CONFIG",
    ".fetch:BACKUP_CONFIG",
    ".fetch:LOCKHART_JOB",
    ".fetch:LOCKHART_BACKUP_JOB",
    ".ping",
    ".status",
    ".invalidate_dataspec",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _normalize_script_name(name: str) -> str:
    s = name.strip().lower()
    if s.startswith("run "):
        s = s[4:].strip()
    return s


def classify_wamp_invocation(prefix: str) -> Optional[Tuple[str, str, str]]:
    """Map a WAMP invocation prefix to (severity, category, title) or None if routine."""
    clean = prefix.rstrip(".,;:")
    if not clean or clean in ROUTINE_WAMP_PREFIXES:
        return None

    if clean == ".rtc.terminal.start" or clean.startswith(".rtc.terminal."):
        return ("critical", "remote_terminal", "Remote terminal session started")

    if (
        clean == ".nc.start"
        or clean.startswith(".nc.")
        or clean.startswith(".splashtop.")
        or clean.startswith(".teamviewer.")
    ):
        return ("critical", "remote_screen", "Remote screen / desktop tool invoked")

    if clean.startswith(".rmm.xfer.") or clean.startswith(".rmm.os.filesystem."):
        return ("critical", "remote_files", "Remote file browser / transfer activity")

    if clean.startswith(".rmm.os.process.") or clean.startswith(".rmm.os.service."):
        return ("warning", "process_control", "Remote process or service control")

    if clean in {".live.enable", ".live.continue", ".get_idle_time"}:
        return ("warning", "live_session", "Live inspection session opened")

    if clean.startswith(".rmm.chat."):
        return ("warning", "remote_chat", "Remote chat session initiated")

    if clean in {".enable_debug", ".restart_agent", ".change_server"}:
        return ("warning", "agent_control", "Remote agent control command")

    if clean in {
        ".fetch:GET_NINJACONTROL_CONFIG",
        ".fetch:GET_NINJAREMOTE_CONFIG",
        ".fetch:SPLASHTOP_CONFIG",
        ".fetch:TEAMVIEWER_CONFIG",
        ".fetch:CHAT_CONFIG",
        ".fetch:BINARY_METERING_CONFIG",
        ".fetch:TRAYICON_CONFIG",
    }:
        return ("warning", "policy_push", "Remote-access or metering policy update")

    return ("warning", "unknown_wamp", "Unrecognized remote WAMP command")


class LogDetector:
    """Stateless line-by-line classifier parameterized by local allowlists."""

    def __init__(
        self,
        allowlisted_script_ids: Iterable[int] = (),
        allowlisted_script_names: Iterable[str] = (),
    ) -> None:
        self.allowlisted_ids: Set[int] = {int(x) for x in allowlisted_script_ids}
        self.allowlisted_names: Set[str] = {
            _normalize_script_name(x) for x in allowlisted_script_names if str(x).strip()
        }

    def inspect_line(
        self,
        line: str,
        source: str = "",
        timestamp: Optional[str] = None,
    ) -> Optional[WatchEvent]:
        """Inspect a single NinjaRMMAgent log line and return a WatchEvent if notable."""
        stripped = line.strip()
        if not stripped:
            return None

        # Never trigger on startup WAMP handler registration lines.
        if "Registered" in stripped and "WAMP handler" in stripped:
            return None

        ts = timestamp or _now_iso()

        # 1. WAMP remote invocations.
        m_wamp = RE_WAMP_INVOCATION.search(stripped)
        if m_wamp:
            prefix = m_wamp.group(1).rstrip(".,;:")
            classified = classify_wamp_invocation(prefix)
            if classified is not None:
                severity, category, title = classified
                return WatchEvent(
                    timestamp=ts,
                    severity=severity,
                    category=category,
                    title=title,
                    detail=f"WAMP command: {prefix}",
                    source=source,
                    raw_line=stripped[:300],
                )
            return None

        # 2. NinjaRemote / NCPeer becoming enabled in runtime logs.
        if RE_NCPEER_ENABLED.search(stripped):
            return WatchEvent(
                timestamp=ts,
                severity="critical",
                category="remote_screen",
                title="NinjaRemote / NCPeer enabled",
                detail="Agent logged NCPeer enabled=true",
                source=source,
                raw_line=stripped[:300],
            )

        # 3. Cached script load with explicit ScriptId.
        m_loaded = RE_SCRIPT_LOADED.search(stripped)
        if m_loaded:
            name = m_loaded.group(1).strip()
            script_id = int(m_loaded.group(2))
            if script_id not in self.allowlisted_ids and _normalize_script_name(name) not in self.allowlisted_names:
                return WatchEvent(
                    timestamp=ts,
                    severity="critical",
                    category="unexpected_script",
                    title="Unexpected RMM script loaded",
                    detail=f"ScriptId {script_id} ({name})",
                    source=source,
                    raw_line=stripped[:300],
                )
            return None

        # 4. Script fetch via HTTP API.
        m_fetch = RE_SCRIPT_FETCH.search(stripped)
        if m_fetch:
            script_id = int(m_fetch.group(1))
            if script_id not in self.allowlisted_ids:
                return WatchEvent(
                    timestamp=ts,
                    severity="critical",
                    category="unexpected_script",
                    title="Unexpected RMM script fetched",
                    detail=f"ScriptId {script_id}",
                    source=source,
                    raw_line=stripped[:300],
                )
            return None

        # 5. Script execution line.
        m_exec = RE_SCRIPT_EXEC.search(stripped)
        if m_exec:
            name = m_exec.group(1).strip()
            if _normalize_script_name(name) not in self.allowlisted_names:
                return WatchEvent(
                    timestamp=ts,
                    severity="critical",
                    category="unexpected_script",
                    title="Unexpected RMM script executed",
                    detail=f"Action: {name}",
                    source=source,
                    raw_line=stripped[:300],
                )
            return None

        return None


def snapshot_sensitive_policies(policy_dir: Path) -> Dict[str, bool]:
    """Return a boolean map of sensitive RMM capabilities currently enabled in policy/."""
    flags: Dict[str, bool] = {}
    if not policy_dir.is_dir():
        return flags

    checks = {
        "splashtop": ("ws.agent.config.splashtop.json", lambda d: bool(d.get("enabled"))),
        "chat": ("ws.agent.config.chat.json", lambda d: bool((d.get("general") or {}).get("enabled"))),
        "binary_metering": (
            "ws.agent.config.binaryMetering.json",
            lambda d: bool((d.get("general") or {}).get("enabled")),
        ),
        "teamviewer": (
            "ws.agent.config.teamviewer.json",
            lambda d: bool(d.get("enabled")) or d.get("resultCode") == "SUCCESS",
        ),
        "tray_icon": (
            "agent.config.trayicon.json",
            lambda d: d.get("resultCode") == "SUCCESS",
        ),
    }

    for key, (filename, extractor) in checks.items():
        fpath = policy_dir / filename
        if not fpath.is_file():
            continue
        try:
            payload = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
            flags[key] = bool(extractor(payload))
        except (OSError, ValueError):
            continue

    return flags


def diff_policy_snapshots(
    previous: Dict[str, bool],
    current: Dict[str, bool],
    timestamp: Optional[str] = None,
) -> List[WatchEvent]:
    """Emit events when any sensitive policy flips from disabled to enabled."""
    events: List[WatchEvent] = []
    ts = timestamp or _now_iso()
    for key, enabled in sorted(current.items()):
        if enabled and not previous.get(key, False):
            sev = "critical" if key in {"splashtop", "teamviewer"} else "warning"
            events.append(
                WatchEvent(
                    timestamp=ts,
                    severity=sev,
                    category="policy_change",
                    title=f"RMM module enabled: {key}",
                    detail=f"Policy '{key}' changed to enabled=true",
                    source="policy",
                )
            )
    return events


def scan_scriptlib_for_unknown(
    scriptlib_dir: Path,
    allowlisted_ids: Set[int],
    already_reported_ids: Set[int],
    timestamp: Optional[str] = None,
) -> List[Tuple[int, WatchEvent]]:
    """Detect newly appearing scriptlib files whose numeric ID is not allowlisted."""
    results: List[Tuple[int, WatchEvent]] = []
    if not scriptlib_dir.is_dir():
        return results

    ts = timestamp or _now_iso()
    for entry in sorted(scriptlib_dir.iterdir()):
        if not entry.is_file() or not entry.name.isdigit():
            continue
        sid = int(entry.name)
        if sid in allowlisted_ids or sid in already_reported_ids:
            continue
        name = "unknown"
        try:
            payload = json.loads(entry.read_text(encoding="utf-8", errors="replace"))
            name = str(payload.get("name") or "unknown").strip()
        except (OSError, ValueError):
            pass
        results.append(
            (
                sid,
                WatchEvent(
                    timestamp=ts,
                    severity="critical",
                    category="unexpected_script",
                    title="New script cached in scriptlib",
                    detail=f"ScriptId {sid} ({name})",
                    source=str(entry),
                ),
            )
        )
    return results


def list_relay_files(relay_logs_dir: Path) -> Set[str]:
    """List filenames currently present in logs/njrelay/."""
    if not relay_logs_dir.is_dir():
        return set()
    try:
        return {p.name for p in relay_logs_dir.iterdir() if p.is_file()}
    except OSError:
        return set()
