use crate::config::{home_dir, DEFAULT_LAUNCHAGENT_LABEL};
use serde::Serialize;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn plist_path(label: &str) -> PathBuf {
    home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{label}.plist"))
}

pub fn daemon_log_dir() -> PathBuf {
    home_dir().join("Library").join("Logs").join("rmm-watch")
}

/// Stage the compiled binary outside ~/Documents so macOS TCC allows launchd execution.
pub fn runtime_install_dir() -> PathBuf {
    home_dir().join(".local").join("libexec").join("rmm-watch")
}

pub fn staged_binary_path() -> PathBuf {
    runtime_install_dir().join("rmm-watch")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn render_plist(binary: &Path, config_path: Option<&Path>, label: &str) -> String {
    let logs = daemon_log_dir();
    let mut args = vec![binary.display().to_string(), "watch".to_string()];
    if let Some(cfg) = config_path {
        args.push("--config".to_string());
        args.push(cfg.display().to_string());
    }

    let args_xml: String = args
        .iter()
        .map(|a| format!("    <string>{}</string>\n", xml_escape(a)))
        .collect();

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}  </array>
  <key>WorkingDirectory</key>
  <string>{workdir}</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>15</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>LowPriorityIO</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{stdout}</string>
  <key>StandardErrorPath</key>
  <string>{stderr}</string>
</dict>
</plist>
"#,
        label = xml_escape(label),
        args_xml = args_xml,
        workdir = xml_escape(&runtime_install_dir().display().to_string()),
        stdout = xml_escape(&logs.join("stdout.log").display().to_string()),
        stderr = xml_escape(&logs.join("stderr.log").display().to_string()),
    )
}

fn gui_domain() -> String {
    let uid = unsafe { libc::getuid() };
    format!("gui/{uid}")
}

pub fn stage_binary(source_binary: &Path) -> Result<PathBuf, String> {
    let dest_dir = runtime_install_dir();
    fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("Failed to create {}: {e}", dest_dir.display()))?;

    // Clean any legacy Python staging directory if present.
    let legacy_pkg = dest_dir.join("rmm_watch");
    if legacy_pkg.is_dir() {
        let _ = fs::remove_dir_all(&legacy_pkg);
    }

    let dest_bin = staged_binary_path();
    let tmp_bin = dest_dir.join("rmm-watch.new");
    fs::copy(source_binary, &tmp_bin)
        .map_err(|e| format!("Failed to copy {} to {}: {e}", source_binary.display(), tmp_bin.display()))?;
    fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("Failed to chmod {}: {e}", tmp_bin.display()))?;
    fs::rename(&tmp_bin, &dest_bin)
        .map_err(|e| format!("Failed to replace {}: {e}", dest_bin.display()))?;
    Ok(dest_bin)
}

pub fn install_agent(source_binary: &Path, config_path: Option<&Path>) -> Result<PathBuf, String> {
    let label = DEFAULT_LAUNCHAGENT_LABEL;
    let domain = gui_domain();

    // Stop any previous instance and wait briefly for launchd to finish teardown
    // (bootout is asynchronous and immediate bootstrap can fail with EIO 5).
    let service_target = format!("{domain}/{label}");
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &service_target])
        .output();
    for _ in 0..50 {
        let still_loaded = Command::new("/bin/launchctl")
            .args(["print", &service_target])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !still_loaded {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    let staged = stage_binary(source_binary)?;
    let target = plist_path(label);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;
    }
    fs::create_dir_all(daemon_log_dir())
        .map_err(|e| format!("Failed to create log dir: {e}"))?;

    let xml = render_plist(&staged, config_path, label);
    fs::write(&target, xml)
        .map_err(|e| format!("Failed to write {}: {e}", target.display()))?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Failed to chmod {}: {e}", target.display()))?;

    let out = Command::new("/bin/launchctl")
        .args(["bootstrap", &domain, &target.display().to_string()])
        .output()
        .map_err(|e| format!("Failed to invoke launchctl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "launchctl bootstrap failed ({:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    Ok(target)
}

pub fn uninstall_agent() -> Result<bool, String> {
    let label = DEFAULT_LAUNCHAGENT_LABEL;
    let domain = gui_domain();
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &format!("{domain}/{label}")])
        .output();

    let mut removed = false;
    let target = plist_path(label);
    if target.exists() {
        fs::remove_file(&target)
            .map_err(|e| format!("Failed to remove {}: {e}", target.display()))?;
        removed = true;
    }
    let runtime = runtime_install_dir();
    if runtime.exists() {
        let _ = fs::remove_dir_all(&runtime);
    }
    Ok(removed)
}

#[derive(Debug, Serialize)]
pub struct AgentStatus {
    pub label: String,
    pub plist_exists: bool,
    pub plist_path: String,
    pub binary_path: String,
    pub loaded: bool,
    pub pid: Option<String>,
}

pub fn agent_status() -> AgentStatus {
    let label = DEFAULT_LAUNCHAGENT_LABEL;
    let target = plist_path(label);
    let domain = gui_domain();

    let mut loaded = false;
    let mut pid = None;

    if let Ok(out) = Command::new("/bin/launchctl")
        .args(["print", &format!("{domain}/{label}")])
        .output()
    {
        if out.status.success() {
            loaded = true;
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("pid = ") {
                    pid = Some(rest.trim().to_string());
                    break;
                }
            }
        }
    }

    AgentStatus {
        label: label.to_string(),
        plist_exists: target.is_file(),
        plist_path: target.display().to_string(),
        binary_path: staged_binary_path().display().to_string(),
        loaded,
        pid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_sets_aqua_session_run_at_load_and_keep_alive() {
        let xml = render_plist(Path::new("/tmp/rmm-watch"), None, "local.rmm-watch");
        assert!(xml.contains("<key>LimitLoadToSessionType</key>\n  <string>Aqua</string>"));
        assert!(xml.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(xml.contains("<key>KeepAlive</key>\n  <true/>"));
    }
}
