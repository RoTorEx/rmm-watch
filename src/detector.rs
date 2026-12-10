use chrono::Local;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchEvent {
    pub timestamp: String,
    pub severity: String, // "critical" | "warning" | "info"
    pub category: String,
    pub title: String,
    pub detail: String,
    pub source: String,
    #[serde(default)]
    pub raw_line: String,
}

fn now_iso() -> String {
    Local::now().format("%Y-%m-%dT%H:%M:%S%:z").to_string()
}

pub fn normalize_script_name(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    if let Some(rest) = lower.strip_prefix("run ") {
        rest.trim().to_string()
    } else {
        lower
    }
}

fn is_routine_wamp(prefix: &str) -> bool {
    matches!(
        prefix,
        ".fetch:ACTIONSET_JOB"
            | ".fetch:ALL_CONFIG"
            | ".fetch:CUSTOMFIELDS_CONFIG"
            | ".fetch:ITAMTAGS_CONFIG"
            | ".fetch:CLIENTDOCUMENTATION_CONFIG"
            | ".fetch:UNMANAGEDDEVICES_CONFIG"
            | ".fetch:WIRELESSNETWORK_CONFIG"
            | ".fetch:ACTIONSETSCHEDULES_CONFIG"
            | ".fetch:SCHEDULEDTASK_CONFIG"
            | ".fetch:MAINTENANCEMODE_CONFIG"
            | ".fetch:CONDITIONS_CONFIG"
            | ".fetch:CONDITION_JOB"
            | ".fetch:PATCHMANAGEMENT_CONFIG"
            | ".fetch:SOFTWAREPATCHMANAGEMENT_CONFIG"
            | ".fetch:PATCH_MANAGEMENT_JOB"
            | ".fetch:SOFTWARE_PATCH_MANAGEMENT_JOB"
            | ".fetch:ANTIVIRUS_CONFIG"
            | ".fetch:GET_ANTIVIRUS_CONFIG"
            | ".fetch:ANTIVIRUS_JOB"
            | ".fetch:GRAVITYZONE_CONFIG"
            | ".fetch:CROWDSTRIKE_CONFIG"
            | ".fetch:SENTINELONE_CONFIG"
            | ".fetch:CONNECTWISE_CONFIG"
            | ".fetch:BACKUP_CONFIG"
            | ".fetch:LOCKHART_JOB"
            | ".fetch:LOCKHART_BACKUP_JOB"
            | ".ping"
            | ".status"
            | ".invalidate_dataspec"
    )
}

pub fn classify_wamp_invocation(prefix: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let clean = prefix.trim_end_matches(&['.', ',', ';', ':'][..]);
    if clean.is_empty() || is_routine_wamp(clean) {
        return None;
    }

    if clean == ".rtc.terminal.start" || clean.starts_with(".rtc.terminal.") {
        return Some(("critical", "remote_terminal", "Remote terminal session started"));
    }

    if clean == ".nc.start"
        || clean.starts_with(".nc.")
        || clean.starts_with(".splashtop.")
        || clean.starts_with(".teamviewer.")
    {
        return Some((
            "critical",
            "remote_screen",
            "Remote screen / desktop tool invoked",
        ));
    }

    if clean.starts_with(".rmm.xfer.") || clean.starts_with(".rmm.os.filesystem.") {
        return Some((
            "critical",
            "remote_files",
            "Remote file browser / transfer activity",
        ));
    }

    if clean.starts_with(".rmm.os.process.") || clean.starts_with(".rmm.os.service.") {
        return Some((
            "warning",
            "process_control",
            "Remote process or service control",
        ));
    }

    if matches!(clean, ".live.enable" | ".live.continue" | ".get_idle_time") {
        return Some(("warning", "live_session", "Live inspection session opened"));
    }

    if clean.starts_with(".rmm.chat.") {
        return Some(("warning", "remote_chat", "Remote chat session initiated"));
    }

    if matches!(clean, ".enable_debug" | ".restart_agent" | ".change_server") {
        return Some(("warning", "agent_control", "Remote agent control command"));
    }

    if matches!(
        clean,
        ".fetch:GET_NINJACONTROL_CONFIG"
            | ".fetch:GET_NINJAREMOTE_CONFIG"
            | ".fetch:SPLASHTOP_CONFIG"
            | ".fetch:TEAMVIEWER_CONFIG"
            | ".fetch:CHAT_CONFIG"
            | ".fetch:BINARY_METERING_CONFIG"
            | ".fetch:TRAYICON_CONFIG"
    ) {
        return Some((
            "warning",
            "policy_push",
            "Remote-access or metering policy update",
        ));
    }

    Some(("warning", "unknown_wamp", "Unrecognized remote WAMP command"))
}

struct Patterns {
    wamp_invocation: Regex,
    script_loaded: Regex,
    script_fetch: Regex,
    script_exec: Regex,
    ncpeer_enabled: Regex,
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| Patterns {
        wamp_invocation: Regex::new(r"Invocation added\s*:\s*([^\s,]+)").unwrap(),
        script_loaded: Regex::new(
            r"Loaded script version from cache\.\s*Name:\s*([^;]+?);\s*ScriptId:\s*(\d+)",
        )
        .unwrap(),
        script_fetch: Regex::new(r"Url\[https?://[^/\]]+/ws/agent/scripting/scripts/(\d+)")
            .unwrap(),
        script_exec: Regex::new(r"Executing script \(([^/]+?)\s*/").unwrap(),
        ncpeer_enabled: Regex::new(r"(?i)NCPeer:.*Enabled:\s*true").unwrap(),
    })
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

pub struct LogDetector {
    pub allowlisted_ids: HashSet<u64>,
    pub allowlisted_names: HashSet<String>,
}

impl LogDetector {
    pub fn new(script_ids: &[u64], script_names: &[String]) -> Self {
        Self {
            allowlisted_ids: script_ids.iter().copied().collect(),
            allowlisted_names: script_names
                .iter()
                .map(|s| normalize_script_name(s))
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }

    pub fn inspect_line(
        &self,
        line: &str,
        source: &str,
        timestamp: Option<&str>,
    ) -> Option<WatchEvent> {
        let stripped = line.trim();
        if stripped.is_empty() {
            return None;
        }

        // Ignore startup WAMP handler registration lines.
        if stripped.contains("Registered") && stripped.contains("WAMP handler") {
            return None;
        }

        let pats = patterns();
        let ts = || timestamp.map(str::to_string).unwrap_or_else(now_iso);

        // 1. WAMP remote invocations.
        if let Some(caps) = pats.wamp_invocation.captures(stripped) {
            let prefix = caps[1].trim_end_matches(&['.', ',', ';', ':'][..]);
            if let Some((severity, category, title)) = classify_wamp_invocation(prefix) {
                return Some(WatchEvent {
                    timestamp: ts(),
                    severity: severity.to_string(),
                    category: category.to_string(),
                    title: title.to_string(),
                    detail: format!("WAMP command: {prefix}"),
                    source: source.to_string(),
                    raw_line: truncate_str(stripped, 300),
                });
            }
            return None;
        }

        // 2. NinjaRemote / NCPeer becoming enabled in runtime logs.
        if pats.ncpeer_enabled.is_match(stripped) {
            return Some(WatchEvent {
                timestamp: ts(),
                severity: "critical".to_string(),
                category: "remote_screen".to_string(),
                title: "NinjaRemote / NCPeer enabled".to_string(),
                detail: "Agent logged NCPeer enabled=true".to_string(),
                source: source.to_string(),
                raw_line: truncate_str(stripped, 300),
            });
        }

        // 3. Cached script load with explicit ScriptId.
        if let Some(caps) = pats.script_loaded.captures(stripped) {
            let name = caps[1].trim();
            if let Ok(script_id) = caps[2].parse::<u64>() {
                if !self.allowlisted_ids.contains(&script_id)
                    && !self.allowlisted_names.contains(&normalize_script_name(name))
                {
                    return Some(WatchEvent {
                        timestamp: ts(),
                        severity: "critical".to_string(),
                        category: "unexpected_script".to_string(),
                        title: "Unexpected RMM script loaded".to_string(),
                        detail: format!("ScriptId {script_id} ({name})"),
                        source: source.to_string(),
                        raw_line: truncate_str(stripped, 300),
                    });
                }
            }
            return None;
        }

        // 4. Script fetch via HTTP API.
        if let Some(caps) = pats.script_fetch.captures(stripped) {
            if let Ok(script_id) = caps[1].parse::<u64>() {
                if !self.allowlisted_ids.contains(&script_id) {
                    return Some(WatchEvent {
                        timestamp: ts(),
                        severity: "critical".to_string(),
                        category: "unexpected_script".to_string(),
                        title: "Unexpected RMM script fetched".to_string(),
                        detail: format!("ScriptId {script_id}"),
                        source: source.to_string(),
                        raw_line: truncate_str(stripped, 300),
                    });
                }
            }
            return None;
        }

        // 5. Script execution line.
        if let Some(caps) = pats.script_exec.captures(stripped) {
            let name = caps[1].trim();
            if !self.allowlisted_names.contains(&normalize_script_name(name)) {
                return Some(WatchEvent {
                    timestamp: ts(),
                    severity: "critical".to_string(),
                    category: "unexpected_script".to_string(),
                    title: "Unexpected RMM script executed".to_string(),
                    detail: format!("Action: {name}"),
                    source: source.to_string(),
                    raw_line: truncate_str(stripped, 300),
                });
            }
            return None;
        }

        None
    }
}

pub fn snapshot_sensitive_policies(policy_dir: &Path) -> BTreeMap<String, bool> {
    let mut flags = BTreeMap::new();
    if !policy_dir.is_dir() {
        return flags;
    }

    let read_json = |fname: &str| -> Option<Value> {
        let raw = fs::read_to_string(policy_dir.join(fname)).ok()?;
        serde_json::from_str(&raw).ok()
    };

    if let Some(v) = read_json("ws.agent.config.splashtop.json") {
        flags.insert(
            "splashtop".to_string(),
            v.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        );
    }
    if let Some(v) = read_json("ws.agent.config.chat.json") {
        flags.insert(
            "chat".to_string(),
            v.get("general")
                .and_then(|g| g.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
    }
    if let Some(v) = read_json("ws.agent.config.binaryMetering.json") {
        flags.insert(
            "binary_metering".to_string(),
            v.get("general")
                .and_then(|g| g.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
    }
    if let Some(v) = read_json("ws.agent.config.teamviewer.json") {
        let enabled = v.get("enabled").and_then(Value::as_bool).unwrap_or(false)
            || v.get("resultCode").and_then(Value::as_str) == Some("SUCCESS");
        flags.insert("teamviewer".to_string(), enabled);
    }
    if let Some(v) = read_json("agent.config.trayicon.json") {
        let enabled = v.get("resultCode").and_then(Value::as_str) == Some("SUCCESS");
        flags.insert("tray_icon".to_string(), enabled);
    }

    flags
}

pub fn diff_policy_snapshots(
    previous: &BTreeMap<String, bool>,
    current: &BTreeMap<String, bool>,
    timestamp: Option<&str>,
) -> Vec<WatchEvent> {
    let mut events = Vec::new();
    let ts = timestamp.map(str::to_string).unwrap_or_else(now_iso);
    for (key, &enabled) in current {
        if enabled && !previous.get(key).copied().unwrap_or(false) {
            let sev = if key == "splashtop" || key == "teamviewer" {
                "critical"
            } else {
                "warning"
            };
            events.push(WatchEvent {
                timestamp: ts.clone(),
                severity: sev.to_string(),
                category: "policy_change".to_string(),
                title: format!("RMM module enabled: {key}"),
                detail: format!("Policy '{key}' changed to enabled=true"),
                source: "policy".to_string(),
                raw_line: String::new(),
            });
        }
    }
    events
}

pub fn scan_scriptlib_for_unknown(
    scriptlib_dir: &Path,
    allowlisted_ids: &HashSet<u64>,
    already_reported_ids: &HashSet<u64>,
    timestamp: Option<&str>,
) -> Vec<(u64, WatchEvent)> {
    let mut results = Vec::new();
    let entries = match fs::read_dir(scriptlib_dir) {
        Ok(rd) => rd,
        Err(_) => return results,
    };

    let mut files: Vec<(u64, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Ok(sid) = entry.file_name().to_string_lossy().parse::<u64>() {
            files.push((sid, path));
        }
    }
    files.sort_by_key(|(sid, _)| *sid);

    let ts = timestamp.map(str::to_string).unwrap_or_else(now_iso);
    for (sid, path) in files {
        if allowlisted_ids.contains(&sid) || already_reported_ids.contains(&sid) {
            continue;
        }
        let name = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.get("name").and_then(Value::as_str).map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());

        results.push((
            sid,
            WatchEvent {
                timestamp: ts.clone(),
                severity: "critical".to_string(),
                category: "unexpected_script".to_string(),
                title: "New script cached in scriptlib".to_string(),
                detail: format!("ScriptId {sid} ({name})"),
                source: path.display().to_string(),
                raw_line: String::new(),
            },
        ));
    }

    results
}

pub fn list_relay_files(relay_logs_dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(relay_logs_dir) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                out.insert(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_detector() -> LogDetector {
        LogDetector::new(
            &[101, 102],
            &[
                "Routine Health Check".to_string(),
                "Run Disk Report".to_string(),
            ],
        )
    }

    #[test]
    fn ignores_startup_wamp_registrations() {
        let det = sample_detector();
        let lines = [
            "00:24:02.387 I CLIWNG:5 [wampworkerng.cpp:92] Registered WAMP handler run on behalf worker: prefix <.rtc.terminal.start>, handler count=<1>",
            "00:24:02.385 I RFBWRK:17 [wampworkerng.cpp:112] Registered Qt async WAMP handler: prefix <.rmm.os.filesystem.deleteobject>, handler count=<1>",
            "00:24:02.386 I NJCTRL:15 [wampworkerng.cpp:92] Registered WAMP handler run on behalf worker: prefix <.nc.start>, handler count=<1>",
        ];
        for line in lines {
            assert!(det.inspect_line(line, "test.log", None).is_none());
        }
    }

    #[test]
    fn ignores_routine_wamp_and_allowlisted_scripts() {
        let det = sample_detector();
        let lines = [
            "19:40:03.615 I SCRWRK:18 [wampworkerng.h:87] Invocation added : .fetch:ACTIONSET_JOB. Total outstanding invocations: 1",
            "11:25:08.519 I CFIWRK:8 [wampworkerng.h:87] Invocation added : .fetch:CUSTOMFIELDS_CONFIG. Total outstanding invocations: 1",
            "16:25:32.585 I SCRWRK:18 [scriptinglibmanager.cpp:89] Loaded script version from cache. Name: Routine Health Check; ScriptId: 101",
            "16:25:32.622 I NETNGW:14 [netjob.cpp:40] MAINTH Url[https://agent-eu-central.ninjarmm.com:443/ws/agent/scripting/scripts/102?ccid=1]",
            "16:25:32.630 I SCRWRK:18 [scriptingworker.cpp:2801] Executing script (Run Routine Health Check / 00000000-0000-0000-0000-000000000000 / true)",
            "16:25:32.630 I SCRWRK:18 [scriptingworker.cpp:2801] Executing script (Disk Report / 00000000-0000-0000-0000-000000000000 / true)",
        ];
        for line in lines {
            assert!(
                det.inspect_line(line, "test.log", None).is_none(),
                "Unexpected match for: {line}"
            );
        }
    }

    #[test]
    fn detects_remote_terminal_screen_files_and_process() {
        let det = sample_detector();
        let cases = [
            (
                "12:00:01.000 I CLIWNG:5 [wampworkerng.h:87] Invocation added : .rtc.terminal.start. Total outstanding invocations: 1",
                "remote_terminal",
                "critical",
            ),
            (
                "12:00:02.000 I NJCTRL:15 [wampworkerng.h:87] Invocation added : .nc.start. Total outstanding invocations: 1",
                "remote_screen",
                "critical",
            ),
            (
                "12:00:03.000 I SPLWRK:22 [wampworkerng.h:87] Invocation added : .splashtop.get_suuid.",
                "remote_screen",
                "critical",
            ),
            (
                "12:00:04.000 I RFBWRK:17 [wampworkerng.h:87] Invocation added : .rmm.os.filesystem.dirlist.",
                "remote_files",
                "critical",
            ),
            (
                "12:00:05.000 I RFBWRK:17 [wampworkerng.h:87] Invocation added : .rmm.xfer.download.file.",
                "remote_files",
                "critical",
            ),
            (
                "12:00:06.000 I :11 [wampworkerng.h:87] Invocation added : .rmm.os.process.terminate.",
                "process_control",
                "warning",
            ),
            (
                "12:00:07.000 I :11 [wampworkerng.h:87] Invocation added : .live.enable.",
                "live_session",
                "warning",
            ),
            (
                "12:00:08.000 I CHATWR:4 [wampworkerng.h:87] Invocation added : .rmm.chat.new_session.",
                "remote_chat",
                "warning",
            ),
        ];
        for (line, expected_cat, expected_sev) in cases {
            let ev = det
                .inspect_line(line, "test.log", None)
                .unwrap_or_else(|| panic!("Failed to detect: {line}"));
            assert_eq!(ev.category, expected_cat);
            assert_eq!(ev.severity, expected_sev);
        }
    }

    #[test]
    fn detects_unexpected_scripts() {
        let det = sample_detector();
        let ev1 = det
            .inspect_line(
                "12:05:00.000 I SCRWRK:18 [scriptinglibmanager.cpp:89] Loaded script version from cache. Name: Ad Hoc Export; ScriptId: 999",
                "test.log",
                None,
            )
            .unwrap();
        assert_eq!(ev1.category, "unexpected_script");
        assert!(ev1.detail.contains("999"));

        let ev2 = det
            .inspect_line(
                "12:05:01.000 I NETNGW:14 [netjob.cpp:40] Url[https://agent-eu-central.ninjarmm.com:443/ws/agent/scripting/scripts/777?ccid=5]",
                "test.log",
                None,
            )
            .unwrap();
        assert_eq!(ev2.category, "unexpected_script");

        let ev3 = det
            .inspect_line(
                "12:05:02.000 I SCRWRK:18 [scriptingworker.cpp:2801] Executing script (Run Unplanned Audit / 1111 / true)",
                "test.log",
                None,
            )
            .unwrap();
        assert_eq!(ev3.category, "unexpected_script");
    }

    #[test]
    fn detects_policy_flips_and_new_scriptlib_entries() {
        let dir = tempdir().unwrap();
        let policy_dir = dir.path().join("policy");
        let scriptlib_dir = dir.path().join("scriptlib");
        fs::create_dir_all(&policy_dir).unwrap();
        fs::create_dir_all(&scriptlib_dir).unwrap();

        fs::write(
            policy_dir.join("ws.agent.config.splashtop.json"),
            r#"{"enabled": false}"#,
        )
        .unwrap();
        fs::write(
            policy_dir.join("ws.agent.config.chat.json"),
            r#"{"general": {"enabled": false}}"#,
        )
        .unwrap();

        let before = snapshot_sensitive_policies(&policy_dir);
        assert_eq!(before.get("splashtop"), Some(&false));

        fs::write(
            policy_dir.join("ws.agent.config.splashtop.json"),
            r#"{"enabled": true}"#,
        )
        .unwrap();
        let after = snapshot_sensitive_policies(&policy_dir);
        let events = diff_policy_snapshots(&before, &after, None);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].category, "policy_change");
        assert_eq!(events[0].severity, "critical");

        fs::write(scriptlib_dir.join("101"), r#"{"name": "Routine"}"#).unwrap();
        fs::write(scriptlib_dir.join("555"), r#"{"name": "New Script"}"#).unwrap();
        let allow: HashSet<u64> = [101].into_iter().collect();
        let reported = HashSet::new();
        let found = scan_scriptlib_for_unknown(&scriptlib_dir, &allow, &reported, None);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, 555);
        assert!(found[0].1.detail.contains("New Script"));
    }
}
