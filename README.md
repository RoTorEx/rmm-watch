# rmm-watch

Lightweight, read-only macOS watchdog written in **Rust** for **NinjaOne / NinjaRMM (`NinjaRMMAgent`)** logs.

Compiles to a single `~1.5 MB` native binary with a tiny background footprint (`~5 MB` RAM, `~0%` CPU), runs quietly as a user `LaunchAgent` (no `root`), alerts you via macOS Notification Center if someone initiates remote access or runs an unexpected script, keeps an append-only audit log that does not expire after 7 days, and delivers a **once-a-day morning wake-up digest** when you start using your Mac.

## What it detects

Real-time alerts (typically within ~1–2 seconds of the agent logging the event):

- **Remote screen / desktop:** `.nc.start` (NinjaRemote), `.splashtop.*`, `.teamviewer.*`, runtime `NCPeer enabled=true`, or new files in `logs/njrelay/`.
- **Remote terminal:** `.rtc.terminal.start`.
- **Remote file browser & transfers:** `.rmm.xfer.upload.file`, `.rmm.xfer.download.file`, `.rmm.os.filesystem.*` (`dirlist`, `search`, `volumes`, `copy`, `move`, `delete`, `compress`, etc.).
- **Process & service control / live view:** `.rmm.os.process.*`, `.rmm.os.service.control`, `.live.enable`, `.live.continue`, `.get_idle_time`, `.restart_agent`.
- **Remote chat:** `.rmm.chat.new_session`.
- **Unexpected scripts:** any executed, fetched, or newly cached `ScriptId` / script name **not** in your local allowlist (`~/.config/rmm-watch/config.json`).
- **Sensitive policy changes:** previously disabled modules in `programdata/policy/` flipping to enabled (`splashtop`, `chat`, `binaryMetering`, `teamviewer`, `trayicon`).
- **Log access loss:** alerts once if `programdata/logs` becomes unreadable (e.g. if an agent update tightens file permissions).

Startup handler registrations (`Registered WAMP handler...`), routine heartbeats, and allowlisted scheduled scripts are ignored so you do not get noise.

## Morning wake-up digest

Once per calendar day—after your configured `after_hour` (default `06:00` local time) and once macOS reports active keyboard/trackpad input (`HIDIdleTime <= 120s`)—`rmm-watch` sends one summary notification reporting whether any non-routine activity happened in the last 24 hours.

## Privacy & local-only configuration

- This repository contains **zero** credentials, hostnames, IP addresses, SSIDs, or organization-specific script IDs.
- Machine-specific allowlists live strictly in `~/.config/rmm-watch/config.json` (outside the repository).
- Persistent audit history and state live in `~/.local/state/rmm-watch/` (`events.jsonl`, `state.json`).

## Quick start

Requires macOS and a Rust toolchain (`cargo`).

```zsh
# 1. Build the release binary
cargo build --release

# 2. Generate local config and allowlist your machine's existing routine scripts
./target/release/rmm-watch init-config --allowlist-current

# 3. Scan existing local NinjaRMM logs retroactively
./target/release/rmm-watch scan

# 4. Verify macOS notifications work
./target/release/rmm-watch test-notify

# 5. Stage binary to ~/.local/libexec/rmm-watch/ and install + start LaunchAgent
./target/release/rmm-watch install-agent

# 6. Check status or view the last 24h digest anytime
./target/release/rmm-watch status
./target/release/rmm-watch digest --hours 24
```

To stop and remove the background agent and staged binary:

```zsh
./target/release/rmm-watch uninstall-agent
```

## Configuration (`~/.config/rmm-watch/config.json`)

```json
{
  "agent_data_dir": "/Applications/NinjaRMMAgent/programdata",
  "state_dir": "/Users/you/.local/state/rmm-watch",
  "allowlisted_script_ids": [101, 102],
  "allowlisted_script_names": ["Routine Health Check"],
  "poll_interval_seconds": 1.5,
  "policy_poll_interval_seconds": 15,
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

## Running checks

```zsh
cargo test
cargo clippy --all-targets -- -D warnings
```

## Limitations

- **Detection only, not blocking:** `rmm-watch` runs unprivileged as your user and reads logs passively. It cannot stop a `root` daemon from running commands.
- **Depends on log readability:** if a future NinjaRMM update restricts `programdata/logs` permissions to `root`-only (`0600`), unprivileged log watching will stop seeing new lines (and `rmm-watch` will emit a `log_access_lost` notification).
- **Local visibility only:** it sees what the local agent logs; it cannot detect passive web-console viewing of telemetry already uploaded to the server.
