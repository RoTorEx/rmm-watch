# rmm-watch

Lightweight, read-only macOS watchdog for **NinjaOne / NinjaRMM (`NinjaRMMAgent`)** logs.

It runs quietly in the background as a user `LaunchAgent` (no `root`, no third-party dependencies, stdlib Python 3.9+), alerts you via macOS notifications if someone initiates remote access or runs an unexpected script, keeps an append-only audit log that does not expire after 7 days, and delivers a **once-a-day morning wake-up digest** when you start using your Mac.

## What it detects

Real-time alerts (typically within ~1–2 seconds of the agent logging the event):

- **Remote screen / desktop:** `.nc.start` (NinjaRemote), `.splashtop.*`, `.teamviewer.*`, or new files in `logs/njrelay/`.
- **Remote terminal:** `.rtc.terminal.start`.
- **Remote file browser & transfers:** `.rmm.xfer.upload.file`, `.rmm.xfer.download.file`, `.rmm.os.filesystem.*` (`dirlist`, `search`, `volumes`, `copy`, `move`, `delete`, `compress`, etc.).
- **Process & service control / live view:** `.rmm.os.process.*`, `.rmm.os.service.control`, `.live.enable`, `.live.continue`, `.get_idle_time`, `.restart_agent`.
- **Remote chat:** `.rmm.chat.new_session`.
- **Unexpected scripts:** any executed or newly cached `ScriptId` / script name **not** in your local allowlist (`~/.config/rmm-watch/config.json`).
- **Sensitive policy changes:** previously disabled modules in `programdata/policy/` flipping to enabled (`splashtop`, `chat`, `binaryMetering`, `teamviewer`, `trayicon`).
- **Log access loss:** alerts once if `programdata/logs` becomes unreadable (e.g. if an agent update tightens file permissions).

Startup handler registrations (`Registered WAMP handler...`), routine heartbeats, and allowlisted scheduled scripts are ignored so you do not get noise.

## Morning wake-up digest

Once per calendar day—after your configured `after_hour` (default `06:00` local time) and once macOS reports active keyboard/trackpad input (`HIDIdleTime < 120s`)—`rmm-watch` sends one summary notification reporting whether any non-routine activity happened in the last 24 hours.

## Privacy & local-only configuration

- This repository contains **zero** credentials, hostnames, IP addresses, SSIDs, or organization-specific script IDs.
- Machine-specific allowlists live strictly in `~/.config/rmm-watch/config.json` (outside the repository).
- Persistent audit history and state live in `~/.local/state/rmm-watch/` (`events.jsonl`, `state.json`).

## Quick start

Requires macOS and Python 3.9+ (`/usr/bin/python3` works out of the box).

```zsh
# 1. Generate local config and allowlist your machine's existing routine scripts
./bin/rmm-watch init-config --allowlist-current

# 2. Scan the existing local NinjaRMM logs retroactively
./bin/rmm-watch scan

# 3. Verify macOS notifications work
./bin/rmm-watch test-notify

# 4. Install and start the background LaunchAgent
#    (stages runtime into ~/.local/libexec/rmm-watch so macOS TCC allows launchd access)
./bin/rmm-watch install-agent

# 5. Check status or view the last 24h digest anytime
./bin/rmm-watch status
./bin/rmm-watch digest --hours 24
```

To stop and remove the background agent:

```zsh
./bin/rmm-watch uninstall-agent
```

## Configuration (`~/.config/rmm-watch/config.json`)

Example local config:

```json
{
  "agent_data_dir": "/Applications/NinjaRMMAgent/programdata",
  "allowlisted_script_ids": [101, 102],
  "allowlisted_script_names": ["Routine Health Check"],
  "poll_interval_seconds": 1.5,
  "cooldown_seconds": 60,
  "notify_sound": "Submarine",
  "morning_digest": {
    "enabled": true,
    "after_hour": 6,
    "max_idle_seconds": 120,
    "lookback_hours": 24
  }
}
```

## Running tests

```zsh
/usr/bin/python3 -m unittest discover -s tests -v
```

## Limitations

- **Detection only, not blocking:** `rmm-watch` runs unprivileged as your user and reads logs passively. It cannot stop a `root` daemon from running commands.
- **Depends on log readability:** if a future NinjaRMM update restricts `programdata/logs` permissions to `root`-only (`0600`), unprivileged log watching will stop seeing new lines (and `rmm-watch` will emit a `log_access_lost` notification).
- **Local visibility only:** it sees what the local agent logs; it cannot detect passive web-console viewing of telemetry already uploaded to the server.
