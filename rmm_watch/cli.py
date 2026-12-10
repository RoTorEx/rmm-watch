"""Command-line interface for rmm-watch."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional

from . import __version__
from .config import (
    DEFAULT_CONFIG_PATH,
    WatchConfig,
    discover_current_scripts,
    load_config,
    save_config,
)
from .launchagent import agent_status, install_agent, uninstall_agent
from .notifier import MacNotifier
from .watcher import (
    RmmWatcher,
    build_digest_summary,
    load_state,
    read_events,
    scan_existing_logs,
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def cmd_init_config(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else DEFAULT_CONFIG_PATH
    cfg = load_config(cfg_path) if cfg_path.is_file() else WatchConfig()

    if args.allowlist_current:
        ids, names = discover_current_scripts(cfg.scriptlib_dir)
        cfg.allowlisted_script_ids = sorted(set(cfg.allowlisted_script_ids) | set(ids))
        cfg.allowlisted_script_names = sorted(set(cfg.allowlisted_script_names) | set(names))

    saved = save_config(cfg, cfg_path)
    print(f"Saved config: {saved}")
    print(f"Allowlisted script IDs: {cfg.allowlisted_script_ids}")
    print(f"Allowlisted script names: {cfg.allowlisted_script_names}")
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else None
    cfg = load_config(cfg_path)
    notifier = MacNotifier(sound=cfg.notify_sound, dry_run=args.dry_run)
    watcher = RmmWatcher(cfg, notifier=notifier)
    if args.once:
        events = watcher.poll_once()
        print(f"Poll complete ({len(events)} event(s)).")
        return 0
    watcher.run_forever()
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else None
    cfg = load_config(cfg_path)
    events = scan_existing_logs(cfg)
    if not events:
        print(f"Clean: 0 unusual events found in {cfg.logs_dir}")
        return 0
    print(f"Found {len(events)} unusual event(s) in {cfg.logs_dir}:")
    for ev in events:
        print(f"  [{ev.timestamp}] ({ev.severity}) {ev.category}: {ev.title} — {ev.detail}")
    return 0


def cmd_digest(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else None
    cfg = load_config(cfg_path)
    hours = args.hours if args.hours is not None else cfg.morning_digest.lookback_hours
    since = datetime.now() - timedelta(hours=hours)
    events = read_events(cfg.events_file, since=since)
    title, subtitle, body = build_digest_summary(events, hours)
    print(f"{title}\n{subtitle}\n{body}")
    if args.notify:
        notifier = MacNotifier(sound=cfg.notify_sound if events else "")
        notifier.send(title=title, subtitle=subtitle, message=body)
    return 0


def cmd_test_notify(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else None
    cfg = load_config(cfg_path)
    notifier = MacNotifier(sound=cfg.notify_sound)
    ok = notifier.send(
        title="RMM Watch — Test Notification",
        subtitle="Notifications are working",
        message="You will be alerted here on any non-routine RMM activity.",
    )
    return 0 if ok else 1


def cmd_status(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else DEFAULT_CONFIG_PATH
    cfg = load_config(cfg_path)
    state, is_new = load_state(cfg.state_file)
    la = agent_status()
    recent = read_events(
        cfg.events_file,
        since=datetime.now() - timedelta(hours=24),
    )
    summary = {
        "version": __version__,
        "config_path": str(cfg_path),
        "config_exists": cfg_path.is_file(),
        "allowlisted_script_ids": cfg.allowlisted_script_ids,
        "launchagent": la,
        "state_initialized": not is_new,
        "current_log_file": state.get("log_file"),
        "last_digest_date": state.get("last_digest_date"),
        "events_last_24h": len(recent),
        "events_file": str(cfg.events_file),
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def cmd_install_agent(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else None
    target = install_agent(repo_root=_repo_root(), config_path=cfg_path)
    print(f"Installed and loaded LaunchAgent: {target}")
    return 0


def cmd_uninstall_agent(_args: argparse.Namespace) -> int:
    removed = uninstall_agent()
    print("Uninstalled LaunchAgent." if removed else "LaunchAgent was not installed.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rmm-watch",
        description="Lightweight read-only macOS watchdog for NinjaRMM logs.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", help="Path to local config.json (default: ~/.config/rmm-watch/config.json)")

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-config", help="Create/update local ~/.config/rmm-watch/config.json")
    p_init.add_argument(
        "--allowlist-current",
        action="store_true",
        help="Read current NinjaRMM scriptlib/ and add its script IDs and names to local allowlist",
    )
    p_init.set_defaults(func=cmd_init_config)

    p_watch = sub.add_parser("watch", help="Run the live log watcher daemon")
    p_watch.add_argument("--once", action="store_true", help="Run a single poll tick and exit")
    p_watch.add_argument("--dry-run", action="store_true", help="Print notifications to stdout instead of osascript")
    p_watch.set_defaults(func=cmd_watch)

    p_scan = sub.add_parser("scan", help="Retroactively scan existing NinjaRMM logs")
    p_scan.set_defaults(func=cmd_scan)

    p_digest = sub.add_parser("digest", help="Show (and optionally notify) summary of recent events")
    p_digest.add_argument("--hours", type=int, default=None, help="Lookback window in hours (default from config)")
    p_digest.add_argument("--notify", action="store_true", help="Also send a macOS notification")
    p_digest.set_defaults(func=cmd_digest)

    p_test = sub.add_parser("test-notify", help="Send a test macOS notification")
    p_test.set_defaults(func=cmd_test_notify)

    p_status = sub.add_parser("status", help="Show daemon, config, and recent event status")
    p_status.set_defaults(func=cmd_status)

    p_inst = sub.add_parser("install-agent", help="Install and start ~/Library/LaunchAgents/local.rmm-watch.plist")
    p_inst.set_defaults(func=cmd_install_agent)

    p_uninst = sub.add_parser("uninstall-agent", help="Stop and remove the LaunchAgent")
    p_uninst.set_defaults(func=cmd_uninstall_agent)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
