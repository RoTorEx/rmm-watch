"""Integration tests for RmmWatcher: rotation, deduplication, and morning digest."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple

from rmm_watch.config import MorningDigestConfig, WatchConfig
from rmm_watch.notifier import MacNotifier
from rmm_watch.watcher import RmmWatcher, read_events, scan_existing_logs


class FakeNotifier(MacNotifier):
    def __init__(self) -> None:
        super().__init__(sound="", dry_run=True)
        self.sent: List[Tuple[str, str, str]] = []

    def send(
        self,
        title: str,
        message: str,
        subtitle: str = "",
        sound: Optional[str] = None,
    ) -> bool:
        self.sent.append((title, subtitle, message))
        return True


class WatcherTests(unittest.TestCase):
    def _make_env(self, root: Path, now: datetime) -> Tuple[WatchConfig, FakeNotifier]:
        agent_dir = root / "programdata"
        (agent_dir / "logs" / "njrelay").mkdir(parents=True)
        (agent_dir / "policy").mkdir(parents=True)
        (agent_dir / "scriptlib").mkdir(parents=True)
        state_dir = root / "state"
        cfg = WatchConfig(
            agent_data_dir=agent_dir,
            state_dir=state_dir,
            allowlisted_script_ids=[101],
            allowlisted_script_names=["Routine Check"],
            cooldown_seconds=60,
            morning_digest=MorningDigestConfig(
                enabled=True,
                after_hour=6,
                max_idle_seconds=120,
                lookback_hours=24,
            ),
        )
        return cfg, FakeNotifier()

    def test_tails_new_lines_and_handles_log_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clock = [datetime(2026, 12, 10, 20, 0, 0)]
            cfg, notifier = self._make_env(root, clock[0])

            log1 = cfg.logs_dir / "NinjaRMMAgent_20261210T16.00.00.115.log"
            log1.write_text(
                "19:59:00.000 I CLIWNG:5 [wampworkerng.h:87] Invocation added : .rtc.terminal.start.\n",
                encoding="utf-8",
            )

            # First startup seeds at EOF: old lines before startup do not alert.
            watcher = RmmWatcher(cfg, notifier=notifier, now_fn=lambda: clock[0], idle_fn=lambda: 5.0)
            self.assertEqual(len(notifier.sent), 0)

            # Append a remote file browser command to log1.
            with log1.open("a", encoding="utf-8") as fh:
                fh.write("20:01:00.000 I RFBWRK:17 [wampworkerng.h:87] Invocation added : .rmm.os.filesystem.dirlist.\n")
            events = watcher.poll_once()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].category, "remote_files")
            self.assertEqual(len(notifier.sent), 1)

            # Rotate to log2 (.116) with a remote terminal event.
            log2 = cfg.logs_dir / "NinjaRMMAgent_20261211T00.00.01.116.log"
            log2.write_text(
                "00:05:00.000 I CLIWNG:5 [wampworkerng.h:87] Invocation added : .rtc.terminal.start.\n",
                encoding="utf-8",
            )
            clock[0] = datetime(2026, 12, 11, 0, 5, 1)
            events2 = watcher.poll_once()
            self.assertEqual(len(events2), 1)
            self.assertEqual(events2[0].category, "remote_terminal")
            self.assertEqual(len(notifier.sent), 2)

            # Both events persisted in events.jsonl.
            stored = read_events(cfg.events_file)
            self.assertEqual(len(stored), 2)

    def test_cooldown_deduplicates_burst_alerts_but_logs_all(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clock = [datetime(2026, 12, 10, 20, 0, 0)]
            cfg, notifier = self._make_env(root, clock[0])
            log1 = cfg.logs_dir / "NinjaRMMAgent_20261210T16.00.00.115.log"
            log1.write_text("", encoding="utf-8")

            watcher = RmmWatcher(cfg, notifier=notifier, now_fn=lambda: clock[0], idle_fn=lambda: 5.0)
            with log1.open("a", encoding="utf-8") as fh:
                for _ in range(5):
                    fh.write("20:02:00.000 I RFBWRK:17 [wampworkerng.h:87] Invocation added : .rmm.os.filesystem.dirlist.\n")

            events = watcher.poll_once()
            self.assertEqual(len(events), 5)
            self.assertEqual(len(read_events(cfg.events_file)), 5)
            # Only 1 desktop popup sent for the burst.
            self.assertEqual(len(notifier.sent), 1)

    def test_morning_digest_waits_for_wake_and_fires_once_per_day(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clock = [datetime(2026, 12, 10, 20, 0, 0)]
            idle = [0.0]
            cfg, notifier = self._make_env(root, clock[0])
            log1 = cfg.logs_dir / "NinjaRMMAgent_20261210T16.00.00.115.log"
            log1.write_text("", encoding="utf-8")

            # Initialized in the evening of Dec 10 -> does not fire digest on Dec 10.
            watcher = RmmWatcher(cfg, notifier=notifier, now_fn=lambda: clock[0], idle_fn=lambda: idle[0])
            watcher.poll_once()
            self.assertEqual(len(notifier.sent), 0)

            # Next morning at 05:30 (before after_hour=6) -> still does not fire.
            clock[0] = datetime(2026, 12, 11, 5, 30, 0)
            watcher.poll_once()
            self.assertEqual(len(notifier.sent), 0)

            # 07:00 but user is still asleep (idle = 3600s > 120s) -> waits.
            clock[0] = datetime(2026, 12, 11, 7, 0, 0)
            idle[0] = 3600.0
            watcher.poll_once()
            self.assertEqual(len(notifier.sent), 0)

            # 08:45 user opens laptop and touches trackpad (idle = 2s) -> fires once!
            clock[0] = datetime(2026, 12, 11, 8, 45, 0)
            idle[0] = 2.0
            watcher.poll_once()
            self.assertEqual(len(notifier.sent), 1)
            self.assertIn("Morning Digest", notifier.sent[0][0])
            self.assertIn("All quiet", notifier.sent[0][1])

            # Subsequent polls on the same day do not fire again.
            clock[0] = datetime(2026, 12, 11, 9, 0, 0)
            watcher.poll_once()
            self.assertEqual(len(notifier.sent), 1)

    def test_retroactive_scan_and_relay_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clock = [datetime(2026, 12, 10, 20, 0, 0)]
            cfg, notifier = self._make_env(root, clock[0])
            log1 = cfg.logs_dir / "NinjaRMMAgent_20261210T16.00.00.115.log"
            log1.write_text(
                "16:25:32.585 I SCRWRK:18 [scriptinglibmanager.cpp:89] Loaded script version from cache. Name: Routine Check; ScriptId: 101\n"
                "16:30:00.000 I NJCTRL:15 [wampworkerng.h:87] Invocation added : .nc.start.\n",
                encoding="utf-8",
            )
            found = scan_existing_logs(cfg)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0].category, "remote_screen")

            watcher = RmmWatcher(cfg, notifier=notifier, now_fn=lambda: clock[0], idle_fn=lambda: 1.0)
            (cfg.relay_logs_dir / "session_01.log").write_text("started", encoding="utf-8")
            events = watcher.poll_once()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].category, "remote_screen")


if __name__ == "__main__":
    unittest.main()
