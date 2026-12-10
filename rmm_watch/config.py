"""Configuration management for rmm-watch.

Machine-specific allowlists live strictly in ~/.config/rmm-watch/config.json
so the repository stays generic and free of local identifiers.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_AGENT_DATA_DIR = Path("/Applications/NinjaRMMAgent/programdata")
DEFAULT_CONFIG_PATH = Path.home() / ".config" / "rmm-watch" / "config.json"
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "rmm-watch"
DEFAULT_LAUNCHAGENT_LABEL = "local.rmm-watch"


@dataclass
class MorningDigestConfig:
    enabled: bool = True
    after_hour: int = 6
    max_idle_seconds: int = 120
    lookback_hours: int = 24


@dataclass
class WatchConfig:
    agent_data_dir: Path = DEFAULT_AGENT_DATA_DIR
    state_dir: Path = DEFAULT_STATE_DIR
    allowlisted_script_ids: List[int] = field(default_factory=list)
    allowlisted_script_names: List[str] = field(default_factory=list)
    poll_interval_seconds: float = 1.5
    cooldown_seconds: int = 60
    notify_sound: str = "Submarine"
    morning_digest: MorningDigestConfig = field(default_factory=MorningDigestConfig)

    @property
    def logs_dir(self) -> Path:
        return self.agent_data_dir / "logs"

    @property
    def policy_dir(self) -> Path:
        return self.agent_data_dir / "policy"

    @property
    def scriptlib_dir(self) -> Path:
        return self.agent_data_dir / "scriptlib"

    @property
    def relay_logs_dir(self) -> Path:
        return self.logs_dir / "njrelay"

    @property
    def state_file(self) -> Path:
        return self.state_dir / "state.json"

    @property
    def events_file(self) -> Path:
        return self.state_dir / "events.jsonl"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_data_dir": str(self.agent_data_dir),
            "state_dir": str(self.state_dir),
            "allowlisted_script_ids": sorted(set(self.allowlisted_script_ids)),
            "allowlisted_script_names": sorted(set(self.allowlisted_script_names)),
            "poll_interval_seconds": self.poll_interval_seconds,
            "cooldown_seconds": self.cooldown_seconds,
            "notify_sound": self.notify_sound,
            "morning_digest": {
                "enabled": self.morning_digest.enabled,
                "after_hour": self.morning_digest.after_hour,
                "max_idle_seconds": self.morning_digest.max_idle_seconds,
                "lookback_hours": self.morning_digest.lookback_hours,
            },
        }


def load_config(path: Optional[Path] = None) -> WatchConfig:
    cfg_path = (path or DEFAULT_CONFIG_PATH).expanduser()
    if not cfg_path.is_file():
        return WatchConfig()

    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    md_raw = raw.get("morning_digest") or {}
    morning = MorningDigestConfig(
        enabled=bool(md_raw.get("enabled", True)),
        after_hour=int(md_raw.get("after_hour", 6)),
        max_idle_seconds=int(md_raw.get("max_idle_seconds", 120)),
        lookback_hours=int(md_raw.get("lookback_hours", 24)),
    )
    return WatchConfig(
        agent_data_dir=Path(raw.get("agent_data_dir", str(DEFAULT_AGENT_DATA_DIR))).expanduser(),
        state_dir=Path(raw.get("state_dir", str(DEFAULT_STATE_DIR))).expanduser(),
        allowlisted_script_ids=[int(x) for x in raw.get("allowlisted_script_ids", [])],
        allowlisted_script_names=[str(x).strip() for x in raw.get("allowlisted_script_names", []) if str(x).strip()],
        poll_interval_seconds=float(raw.get("poll_interval_seconds", 1.5)),
        cooldown_seconds=int(raw.get("cooldown_seconds", 60)),
        notify_sound=str(raw.get("notify_sound", "Submarine")),
        morning_digest=morning,
    )


def save_config(cfg: WatchConfig, path: Optional[Path] = None) -> Path:
    cfg_path = (path or DEFAULT_CONFIG_PATH).expanduser()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return cfg_path


def discover_current_scripts(scriptlib_dir: Path) -> Tuple[List[int], List[str]]:
    """Read currently cached NinjaRMM scriptlib entries to build a local allowlist."""
    ids: List[int] = []
    names: List[str] = []
    if not scriptlib_dir.is_dir():
        return ids, names

    for entry in sorted(scriptlib_dir.iterdir()):
        if not entry.is_file() or not entry.name.isdigit():
            continue
        ids.append(int(entry.name))
        try:
            payload = json.loads(entry.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        name = str(payload.get("name", "")).strip()
        if name:
            names.append(name)
            # NinjaRMM logs often prefix action names with "Run "
            if not name.startswith("Run "):
                names.append("Run " + name)

    return sorted(set(ids)), sorted(set(names))
