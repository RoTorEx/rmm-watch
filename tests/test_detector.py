"""Unit tests for log line classification and policy/scriptlib diffing."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rmm_watch.detector import (
    LogDetector,
    diff_policy_snapshots,
    scan_scriptlib_for_unknown,
    snapshot_sensitive_policies,
)


class DetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = LogDetector(
            allowlisted_script_ids=[101, 102],
            allowlisted_script_names=["Routine Health Check", "Run Disk Report"],
        )

    def test_ignores_startup_wamp_registrations(self) -> None:
        lines = [
            "00:24:02.387 I CLIWNG:5 [wampworkerng.cpp:92] Registered WAMP handler run on behalf worker: prefix <.rtc.terminal.start>, handler count=<1>",
            "00:24:02.385 I RFBWRK:17 [wampworkerng.cpp:112] Registered Qt async WAMP handler: prefix <.rmm.os.filesystem.deleteobject>, handler count=<1>",
            "00:24:02.386 I NJCTRL:15 [wampworkerng.cpp:92] Registered WAMP handler run on behalf worker: prefix <.nc.start>, handler count=<1>",
        ]
        for line in lines:
            self.assertIsNone(self.detector.inspect_line(line))

    def test_ignores_routine_wamp_and_allowlisted_scripts(self) -> None:
        lines = [
            "19:40:03.615 I SCRWRK:18 [wampworkerng.h:87] Invocation added : .fetch:ACTIONSET_JOB. Total outstanding invocations: 1",
            "11:25:08.519 I CFIWRK:8 [wampworkerng.h:87] Invocation added : .fetch:CUSTOMFIELDS_CONFIG. Total outstanding invocations: 1",
            "16:25:32.585 I SCRWRK:18 [scriptinglibmanager.cpp:89] Loaded script version from cache. Name: Routine Health Check; ScriptId: 101",
            "16:25:32.622 I NETNGW:14 [netjob.cpp:40] MAINTH Url[https://agent-eu-central.ninjarmm.com:443/ws/agent/scripting/scripts/102?ccid=1]",
            "16:25:32.630 I SCRWRK:18 [scriptingworker.cpp:2801] Executing script (Run Routine Health Check / 00000000-0000-0000-0000-000000000000 / true)",
            "16:25:32.630 I SCRWRK:18 [scriptingworker.cpp:2801] Executing script (Disk Report / 00000000-0000-0000-0000-000000000000 / true)",
        ]
        for line in lines:
            self.assertIsNone(self.detector.inspect_line(line), f"Unexpected match: {line}")

    def test_detects_remote_terminal_screen_files_and_process(self) -> None:
        cases = [
            (
                "12:00:01.000 I CLIWNG:5 [wampworkerng.h:87] Invocation added : .rtc.terminal.start. Total outstanding invocations: 1",
                "remote_terminal",
                "critical",
            ),
            (
                "12:00:02.000 I NJCTRL:15 [wampworkerng.h:87] Invocation added : .nc.start. Total outstanding invocations: 1",
                "remote_screen",
                "critical",
            ),
            (
                "12:00:03.000 I SPLWRK:22 [wampworkerng.h:87] Invocation added : .splashtop.get_suuid.",
                "remote_screen",
                "critical",
            ),
            (
                "12:00:04.000 I RFBWRK:17 [wampworkerng.h:87] Invocation added : .rmm.os.filesystem.dirlist.",
                "remote_files",
                "critical",
            ),
            (
                "12:00:05.000 I RFBWRK:17 [wampworkerng.h:87] Invocation added : .rmm.xfer.download.file.",
                "remote_files",
                "critical",
            ),
            (
                "12:00:06.000 I :11 [wampworkerng.h:87] Invocation added : .rmm.os.process.terminate.",
                "process_control",
                "warning",
            ),
            (
                "12:00:07.000 I :11 [wampworkerng.h:87] Invocation added : .live.enable.",
                "live_session",
                "warning",
            ),
            (
                "12:00:08.000 I CHATWR:4 [wampworkerng.h:87] Invocation added : .rmm.chat.new_session.",
                "remote_chat",
                "warning",
            ),
        ]
        for line, expected_cat, expected_sev in cases:
            ev = self.detector.inspect_line(line)
            self.assertIsNotNone(ev, f"Failed to detect: {line}")
            assert ev is not None
            self.assertEqual(ev.category, expected_cat)
            self.assertEqual(ev.severity, expected_sev)

    def test_detects_unexpected_scripts(self) -> None:
        ev1 = self.detector.inspect_line(
            "12:05:00.000 I SCRWRK:18 [scriptinglibmanager.cpp:89] Loaded script version from cache. Name: Ad Hoc Export; ScriptId: 999"
        )
        self.assertIsNotNone(ev1)
        assert ev1 is not None
        self.assertEqual(ev1.category, "unexpected_script")
        self.assertIn("999", ev1.detail)

        ev2 = self.detector.inspect_line(
            "12:05:01.000 I NETNGW:14 [netjob.cpp:40] Url[https://agent-eu-central.ninjarmm.com:443/ws/agent/scripting/scripts/777?ccid=5]"
        )
        self.assertIsNotNone(ev2)
        assert ev2 is not None
        self.assertEqual(ev2.category, "unexpected_script")

        ev3 = self.detector.inspect_line(
            "12:05:02.000 I SCRWRK:18 [scriptingworker.cpp:2801] Executing script (Run Secret Collector / 1111 / true)"
        )
        self.assertIsNotNone(ev3)
        assert ev3 is not None
        self.assertEqual(ev3.category, "unexpected_script")

    def test_policy_diff_and_scriptlib_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy_dir = root / "policy"
            scriptlib_dir = root / "scriptlib"
            policy_dir.mkdir()
            scriptlib_dir.mkdir()

            (policy_dir / "ws.agent.config.splashtop.json").write_text(
                json.dumps({"enabled": False}), encoding="utf-8"
            )
            (policy_dir / "ws.agent.config.chat.json").write_text(
                json.dumps({"general": {"enabled": False}}), encoding="utf-8"
            )
            before = snapshot_sensitive_policies(policy_dir)
            self.assertFalse(before["splashtop"])
            self.assertFalse(before["chat"])

            (policy_dir / "ws.agent.config.splashtop.json").write_text(
                json.dumps({"enabled": True}), encoding="utf-8"
            )
            after = snapshot_sensitive_policies(policy_dir)
            events = diff_policy_snapshots(before, after)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].category, "policy_change")
            self.assertEqual(events[0].severity, "critical")

            (scriptlib_dir / "101").write_text(json.dumps({"name": "Routine"}), encoding="utf-8")
            (scriptlib_dir / "555").write_text(json.dumps({"name": "New Script"}), encoding="utf-8")
            unknown = scan_scriptlib_for_unknown(scriptlib_dir, {101}, set())
            self.assertEqual(len(unknown), 1)
            self.assertEqual(unknown[0][0], 555)
            self.assertIn("New Script", unknown[0][1].detail)


if __name__ == "__main__":
    unittest.main()
