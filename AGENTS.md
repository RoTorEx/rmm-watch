# rmm-watch

Lightweight, read-only macOS watchdog in Rust for NinjaOne / NinjaRMM (`NinjaRMMAgent`) logs with real-time alerts and a once-a-day morning wake-up digest.

## Owners & layout

- User docs and CLI reference: `README.md`
- Rust crate (`Cargo.toml`, edition 2021):
  - `src/main.rs` — CLI entry point (`clap`)
  - `src/config.rs` — defaults and `~/.config/rmm-watch/config.json` loading
  - `src/detector.rs` — log line classification, `scriptlib/` & `policy/` diffing, unit tests
  - `src/notifier.rs` — macOS `osascript` notifications and `ioreg` idle detection
  - `src/watcher.rs` — inode/rotation log tailing, JSONL audit log, morning digest, integration tests
  - `src/launchagent.rs` — binary staging to `~/.local/libexec/rmm-watch/` and `~/Library/LaunchAgents/local.rmm-watch.plist`

## Verification commands

```zsh
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

## Boundaries

- Keep the repository strictly generic: never commit credentials, hostnames, SSIDs, corporate identifiers, or machine-specific script IDs.
- Never modify or interfere with `/Applications/NinjaRMMAgent`; treat all agent directories as strictly read-only.
- Stage the compiled binary to `~/.local/libexec/rmm-watch/rmm-watch` so `launchd` does not hit macOS TCC restrictions on `~/Documents`.
