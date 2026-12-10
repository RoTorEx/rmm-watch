use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_AGENT_DATA_DIR: &str = "/Applications/NinjaRMMAgent/programdata";
pub const DEFAULT_LAUNCHAGENT_LABEL: &str = "local.rmm-watch";

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub fn default_config_path() -> PathBuf {
    home_dir().join(".config").join("rmm-watch").join("config.json")
}

pub fn default_state_dir() -> PathBuf {
    home_dir().join(".local").join("state").join("rmm-watch")
}

pub fn expand_tilde(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    if s == "~" {
        return home_dir();
    }
    path.to_path_buf()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MorningDigestConfig {
    pub enabled: bool,
    pub after_hour: u32,
    pub max_idle_seconds: u64,
    pub lookback_hours: i64,
}

impl Default for MorningDigestConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            after_hour: 6,
            max_idle_seconds: 120,
            lookback_hours: 24,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchConfig {
    pub agent_data_dir: PathBuf,
    pub state_dir: PathBuf,
    pub allowlisted_script_ids: Vec<u64>,
    pub allowlisted_script_names: Vec<String>,
    pub poll_interval_seconds: f64,
    pub policy_poll_interval_seconds: u64,
    pub cooldown_seconds: u64,
    pub notify_sound: String,
    pub morning_digest: MorningDigestConfig,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            agent_data_dir: PathBuf::from(DEFAULT_AGENT_DATA_DIR),
            state_dir: default_state_dir(),
            allowlisted_script_ids: Vec::new(),
            allowlisted_script_names: Vec::new(),
            poll_interval_seconds: 1.5,
            policy_poll_interval_seconds: 15,
            cooldown_seconds: 60,
            notify_sound: "Submarine".to_string(),
            morning_digest: MorningDigestConfig::default(),
        }
    }
}

impl WatchConfig {
    pub fn logs_dir(&self) -> PathBuf {
        self.agent_data_dir.join("logs")
    }

    pub fn policy_dir(&self) -> PathBuf {
        self.agent_data_dir.join("policy")
    }

    pub fn scriptlib_dir(&self) -> PathBuf {
        self.agent_data_dir.join("scriptlib")
    }

    pub fn relay_logs_dir(&self) -> PathBuf {
        self.logs_dir().join("njrelay")
    }

    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    pub fn events_file(&self) -> PathBuf {
        self.state_dir.join("events.jsonl")
    }

    pub fn normalized(mut self) -> Self {
        self.agent_data_dir = expand_tilde(&self.agent_data_dir);
        self.state_dir = expand_tilde(&self.state_dir);
        let ids: BTreeSet<u64> = self.allowlisted_script_ids.into_iter().collect();
        self.allowlisted_script_ids = ids.into_iter().collect();
        let names: BTreeSet<String> = self
            .allowlisted_script_names
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.allowlisted_script_names = names.into_iter().collect();
        self
    }
}

pub fn load_config(path: Option<&Path>) -> Result<WatchConfig, String> {
    let cfg_path = path
        .map(expand_tilde)
        .unwrap_or_else(default_config_path);
    if !cfg_path.is_file() {
        return Ok(WatchConfig::default());
    }
    let raw = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("Failed to read config {}: {e}", cfg_path.display()))?;
    let cfg: WatchConfig = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid JSON in {}: {e}", cfg_path.display()))?;
    Ok(cfg.normalized())
}

pub fn save_config(cfg: &WatchConfig, path: Option<&Path>) -> Result<PathBuf, String> {
    let cfg_path = path
        .map(expand_tilde)
        .unwrap_or_else(default_config_path);
    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;
    }
    let normalized = cfg.clone().normalized();
    let json = serde_json::to_string_pretty(&normalized)
        .map_err(|e| format!("Failed to serialize config: {e}"))?;
    fs::write(&cfg_path, format!("{json}\n"))
        .map_err(|e| format!("Failed to write {}: {e}", cfg_path.display()))?;
    Ok(cfg_path)
}

/// Read currently cached NinjaRMM scriptlib entries to build a local allowlist.
pub fn discover_current_scripts(scriptlib_dir: &Path) -> (Vec<u64>, Vec<String>) {
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let entries = match fs::read_dir(scriptlib_dir) {
        Ok(rd) => rd,
        Err(_) => return (Vec::new(), Vec::new()),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        if let Ok(sid) = fname.parse::<u64>() {
            ids.insert(sid);
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                        let clean = name.trim();
                        if !clean.is_empty() {
                            names.insert(clean.to_string());
                            if !clean.starts_with("Run ") {
                                names.insert(format!("Run {clean}"));
                            }
                        }
                    }
                }
            }
        }
    }

    (ids.into_iter().collect(), names.into_iter().collect())
}
