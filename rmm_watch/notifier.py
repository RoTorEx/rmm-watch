"""macOS notification delivery and user activity (HIDIdleTime) detection."""
from __future__ import annotations

import re
import subprocess
import sys
from typing import Optional


OSASCRIPT_BIN = "/usr/bin/osascript"
IOREG_BIN = "/usr/sbin/ioreg"
RE_HID_IDLE = re.compile(r'"HIDIdleTime"\s*=\s*(\d+)')


def _escape_applescript(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


class MacNotifier:
    """Delivers native macOS Notification Center alerts via osascript."""

    def __init__(self, sound: str = "Submarine", dry_run: bool = False) -> None:
        self.sound = sound
        self.dry_run = dry_run

    def send(
        self,
        title: str,
        message: str,
        subtitle: str = "",
        sound: Optional[str] = None,
    ) -> bool:
        chosen_sound = self.sound if sound is None else sound
        if self.dry_run:
            print(f"[NOTIFY] {title} | {subtitle} | {message}")
            return True

        parts = [f'display notification "{_escape_applescript(message)}"']
        parts.append(f'with title "{_escape_applescript(title)}"')
        if subtitle:
            parts.append(f'subtitle "{_escape_applescript(subtitle)}"')
        if chosen_sound:
            parts.append(f'sound name "{_escape_applescript(chosen_sound)}"')
        script = " ".join(parts)

        try:
            proc = subprocess.run(
                [OSASCRIPT_BIN, "-e", script],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode != 0:
                print(
                    f"rmm-watch: osascript failed ({proc.returncode}): {proc.stderr.strip()}",
                    file=sys.stderr,
                )
                return False
            return True
        except OSError as exc:
            print(f"rmm-watch: failed to invoke osascript: {exc}", file=sys.stderr)
            return False


def get_hid_idle_seconds() -> Optional[float]:
    """Return macOS HIDIdleTime in seconds, or None if unavailable."""
    try:
        proc = subprocess.run(
            [IOREG_BIN, "-c", "IOHIDSystem"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0:
            return None
        match = RE_HID_IDLE.search(proc.stdout)
        if not match:
            return None
        return int(match.group(1)) / 1_000_000_000.0
    except (OSError, ValueError):
        return None
