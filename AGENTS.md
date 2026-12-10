# rmm-watch

Lightweight, read-only macOS watchdog for NinjaOne / NinjaRMM (`NinjaRMMAgent`) logs with real-time notifications and a once-a-day morning wake-up digest.

## Owners & layout

- User docs and CLI reference: `README.md`
- Core package (stdlib-only Python 3.9+):
  - `rmm_watch/config.py` — defaults and `~/.config/rmm-watch/config.json` loading
  - `rmm_watch/detector.py` — log line classification, `scriptlib/` & `policy/` diffing
  - `rmm_watch/notifier.py` — macOS `osascript` notifications and `ioreg` idle detection
  - `rmm_watch/watcher.py` — tailing with inode/rotation tracking, JSONL audit log, morning digest
  - `rmm_watch/launchagent.py` — `~/Library/LaunchAgents/local.rmm-watch.plist` install/uninstall/status
  - `rmm_watch/cli.py` — CLI entry point (`bin/rmm-watch`)
- Test suite: `tests/`

## Verification command

```zsh
/usr/bin/python3 -m unittest discover -s tests -v
```

## Boundaries

- Keep the repository strictly generic: never commit credentials, hostnames, SSIDs, corporate identifiers, or machine-specific script IDs.
- Keep zero external runtime dependencies and Python 3.9 compatibility (matching macOS `/usr/bin/python3`).
- Never modify or interfere with `/Applications/NinjaRMMAgent`; treat all agent directories as strictly read-only.
