"""macOS LaunchAgent generation, installation, and status helpers."""
from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Optional

from .config import DEFAULT_LAUNCHAGENT_LABEL


SYSTEM_PYTHON = "/usr/bin/python3"


def plist_path(label: str = DEFAULT_LAUNCHAGENT_LABEL) -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"


def daemon_log_dir() -> Path:
    return Path.home() / "Library" / "Logs" / "rmm-watch"


def runtime_install_dir() -> Path:
    """Install runtime outside ~/Documents so macOS TCC allows launchd access."""
    return Path.home() / ".local" / "libexec" / "rmm-watch"


def stage_runtime(repo_root: Path, dest_dir: Optional[Path] = None) -> Path:
    """Copy the rmm_watch package into ~/.local/libexec/rmm-watch."""
    target_root = dest_dir or runtime_install_dir()
    src_pkg = repo_root / "rmm_watch"
    if not src_pkg.is_dir():
        raise RuntimeError(f"Package directory not found: {src_pkg}")
    dst_pkg = target_root / "rmm_watch"
    target_root.mkdir(parents=True, exist_ok=True)
    if dst_pkg.exists():
        shutil.rmtree(dst_pkg)
    shutil.copytree(
        src_pkg,
        dst_pkg,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    return target_root


def build_plist(
    runtime_root: Path,
    config_path: Optional[Path] = None,
    label: str = DEFAULT_LAUNCHAGENT_LABEL,
    python_bin: str = SYSTEM_PYTHON,
) -> Dict[str, object]:
    logs = daemon_log_dir()
    args = [python_bin, "-m", "rmm_watch", "watch"]
    if config_path is not None:
        args.extend(["--config", str(config_path)])

    return {
        "Label": label,
        "ProgramArguments": args,
        "WorkingDirectory": str(runtime_root),
        "EnvironmentVariables": {
            "PYTHONPATH": str(runtime_root),
            "PYTHONUNBUFFERED": "1",
        },
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 15,
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "StandardOutPath": str(logs / "stdout.log"),
        "StandardErrorPath": str(logs / "stderr.log"),
    }


def _gui_domain() -> str:
    return f"gui/{os.getuid()}"


def install_agent(
    repo_root: Path,
    config_path: Optional[Path] = None,
    label: str = DEFAULT_LAUNCHAGENT_LABEL,
) -> Path:
    runtime_root = stage_runtime(repo_root)
    target = plist_path(label)
    target.parent.mkdir(parents=True, exist_ok=True)
    daemon_log_dir().mkdir(parents=True, exist_ok=True)

    payload = build_plist(runtime_root=runtime_root, config_path=config_path, label=label)
    with target.open("wb") as fh:
        plistlib.dump(payload, fh)
    os.chmod(target, 0o600)

    domain = _gui_domain()
    # Unload any previous instance cleanly before bootstrapping the new plist.
    subprocess.run(
        ["/bin/launchctl", "bootout", f"{domain}/{label}"],
        capture_output=True,
        text=True,
        check=False,
    )
    proc = subprocess.run(
        ["/bin/launchctl", "bootstrap", domain, str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"launchctl bootstrap failed ({proc.returncode}): {proc.stderr.strip()}"
        )
    return target


def uninstall_agent(label: str = DEFAULT_LAUNCHAGENT_LABEL) -> bool:
    target = plist_path(label)
    domain = _gui_domain()
    subprocess.run(
        ["/bin/launchctl", "bootout", f"{domain}/{label}"],
        capture_output=True,
        text=True,
        check=False,
    )
    removed = False
    if target.exists():
        target.unlink()
        removed = True
    runtime_dir = runtime_install_dir()
    if runtime_dir.exists():
        shutil.rmtree(runtime_dir)
    return removed


def agent_status(label: str = DEFAULT_LAUNCHAGENT_LABEL) -> Dict[str, object]:
    target = plist_path(label)
    domain = _gui_domain()
    proc = subprocess.run(
        ["/bin/launchctl", "print", f"{domain}/{label}"],
        capture_output=True,
        text=True,
        check=False,
    )
    loaded = proc.returncode == 0
    pid = None
    if loaded:
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line.startswith("pid = "):
                pid = line.split("=", 1)[1].strip()
                break
    return {
        "label": label,
        "plist_exists": target.is_file(),
        "plist_path": str(target),
        "loaded": loaded,
        "pid": pid,
    }
