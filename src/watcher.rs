use crate::config::WatchConfig;
use crate::detector::{
    diff_policy_snapshots, list_relay_files, scan_scriptlib_for_unknown,
    snapshot_sensitive_policies, LogDetector, WatchEvent,
};
use crate::notifier::Notifier;
use chrono::{DateTime, Duration as ChronoDuration, Local, NaiveDateTime, Timelike};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    STOP_REQUESTED.store(false, Ordering::Relaxed);
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_stop_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_stop_signal as *const () as libc::sighandler_t,
        );
    }
}

fn agent_log_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^NinjaRMMAgent_(\d{8})T(\d{2}\.\d{2}\.\d{2})\.(\d+)\.log$").unwrap()
    })
}

fn line_time_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{2}:\d{2}:\d{2})").unwrap())
}

pub fn list_agent_logs(logs_dir: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    if !logs_dir.exists() {
        return Ok(Vec::new());
    }
    let re = agent_log_regex();
    let mut entries: Vec<(u64, String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(logs_dir)? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(caps) = re.captures(&name) {
            let seq: u64 = caps[3].parse().unwrap_or(0);
            let stamp = format!("{}{}", &caps[1], &caps[2]);
            entries.push((seq, stamp, path));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(entries.into_iter().map(|(_, _, p)| p).collect())
}

fn extract_log_timestamp(log_path: &Path, line: &str) -> Option<String> {
    let fname = log_path.file_name()?.to_string_lossy();
    let f_caps = agent_log_regex().captures(&fname)?;
    let t_caps = line_time_regex().captures(line)?;
    let d = &f_caps[1];
    Some(format!(
        "{}-{}-{}T{}",
        &d[0..4],
        &d[4..6],
        &d[6..8],
        &t_caps[1]
    ))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WatcherState {
    pub log_file: String,
    pub log_inode: u64,
    pub log_offset: u64,
    pub policies: BTreeMap<String, bool>,
    pub relay_files: Vec<String>,
    pub reported_script_ids: Vec<u64>,
    pub access_lost_notified: bool,
    pub last_digest_date: String,
}

pub fn load_state(state_file: &Path) -> (WatcherState, bool) {
    if !state_file.is_file() {
        return (WatcherState::default(), true);
    }
    match fs::read_to_string(state_file)
        .ok()
        .and_then(|raw| serde_json::from_str::<WatcherState>(&raw).ok())
    {
        Some(st) => (st, false),
        None => (WatcherState::default(), true),
    }
}

pub fn save_state(state_file: &Path, state: &WatcherState) {
    if let Some(parent) = state_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = state_file.with_extension("tmp");
    if let Ok(json) = serde_json::to_string_pretty(state) {
        if fs::write(&tmp, format!("{json}\n")).is_ok() {
            let _ = fs::rename(&tmp, state_file);
        }
    }
}

pub fn append_event(events_file: &Path, event: &WatchEvent) {
    if let Some(parent) = events_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(events_file) {
        if let Ok(line) = serde_json::to_string(event) {
            let _ = writeln!(fh, "{line}");
        }
    }
}

fn parse_event_local_dt(ts: &str) -> Option<NaiveDateTime> {
    if ts.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
        return Some(dt.with_timezone(&Local).naive_local());
    }
    NaiveDateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%S").ok()
}

pub fn read_events(events_file: &Path, since: Option<NaiveDateTime>) -> Vec<WatchEvent> {
    let raw = match fs::read_to_string(events_file) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: WatchEvent = match serde_json::from_str(trimmed) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if let Some(cutoff) = since {
            if let Some(ev_dt) = parse_event_local_dt(&ev.timestamp) {
                if ev_dt < cutoff {
                    continue;
                }
            }
        }
        out.push(ev);
    }
    out
}

pub fn scan_existing_logs(cfg: &WatchConfig) -> Result<Vec<WatchEvent>, String> {
    let detector = LogDetector::new(&cfg.allowlisted_script_ids, &cfg.allowlisted_script_names);
    let logs = list_agent_logs(&cfg.logs_dir())
        .map_err(|e| format!("Failed to read {}: {e}", cfg.logs_dir().display()))?;

    let mut findings = Vec::new();
    for log_path in logs {
        let fname = log_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let file = File::open(&log_path)
            .map_err(|e| format!("Failed to open {}: {e}", log_path.display()))?;
        let mut reader = BufReader::new(file);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf);
                    let ts = extract_log_timestamp(&log_path, &line);
                    if let Some(ev) = detector.inspect_line(&line, &fname, ts.as_deref()) {
                        findings.push(ev);
                    }
                }
                Err(_) => break,
            }
        }
    }
    Ok(findings)
}

pub fn build_digest_summary(events: &[WatchEvent], lookback_hours: i64) -> (String, String, String) {
    if events.is_empty() {
        return (
            "☀️ RMM Watch — Morning Digest".to_string(),
            format!("All quiet (last {lookback_hours}h)"),
            "No remote access, file, terminal, or unexpected script activity detected.".to_string(),
        );
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for ev in events {
        *counts.entry(ev.category.as_str()).or_insert(0) += 1;
    }
    let mut pairs: Vec<(&str, usize)> = counts.into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    let parts: Vec<String> = pairs
        .into_iter()
        .take(4)
        .map(|(cat, cnt)| format!("{cat}: {cnt}"))
        .collect();
    let last_ts = events.last().map(|e| e.timestamp.as_str()).unwrap_or("");
    (
        format!("🚨 RMM Watch — {} unusual event(s)!", events.len()),
        format!("Last {lookback_hours}h digest"),
        format!("{}. Latest: {last_ts}. See events.jsonl.", parts.join(", ")),
    )
}

pub struct RmmWatcher<N, FNow, FIdle>
where
    N: Notifier,
    FNow: Fn() -> NaiveDateTime,
    FIdle: Fn() -> Option<f64>,
{
    pub cfg: WatchConfig,
    pub state: WatcherState,
    detector: LogDetector,
    notifier: N,
    now_fn: FNow,
    idle_fn: FIdle,
    last_alert_at: HashMap<String, Instant>,
    last_policy_poll: Option<Instant>,
}

impl<N, FNow, FIdle> RmmWatcher<N, FNow, FIdle>
where
    N: Notifier,
    FNow: Fn() -> NaiveDateTime,
    FIdle: Fn() -> Option<f64>,
{
    pub fn new(cfg: WatchConfig, notifier: N, now_fn: FNow, idle_fn: FIdle) -> Self {
        let detector = LogDetector::new(&cfg.allowlisted_script_ids, &cfg.allowlisted_script_names);
        let (state, is_new) = load_state(&cfg.state_file());
        let mut watcher = Self {
            cfg,
            state,
            detector,
            notifier,
            now_fn,
            idle_fn,
            last_alert_at: HashMap::new(),
            last_policy_poll: None,
        };
        if is_new {
            watcher.initialize_state();
        }
        watcher
    }

    fn now_iso(&self) -> String {
        (self.now_fn)().format("%Y-%m-%dT%H:%M:%S").to_string()
    }

    fn initialize_state(&mut self) {
        let now = (self.now_fn)();
        if let Ok(logs) = list_agent_logs(&self.cfg.logs_dir()) {
            if let Some(latest) = logs.last() {
                if let Ok(meta) = fs::metadata(latest) {
                    self.state.log_file = latest
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    self.state.log_inode = meta.ino();
                    self.state.log_offset = meta.len();
                }
            }
        }

        self.state.policies = snapshot_sensitive_policies(&self.cfg.policy_dir());
        self.state.relay_files = list_relay_files(&self.cfg.relay_logs_dir())
            .into_iter()
            .collect();
        self.state.reported_script_ids.clear();
        self.state.access_lost_notified = false;

        // Avoid emitting a spurious "morning" digest when first installed after after_hour.
        if now.hour() >= self.cfg.morning_digest.after_hour {
            self.state.last_digest_date = now.format("%Y-%m-%d").to_string();
        } else {
            self.state.last_digest_date.clear();
        }
        save_state(&self.cfg.state_file(), &self.state);
    }

    fn emit_event(&mut self, event: &WatchEvent) {
        append_event(&self.cfg.events_file(), event);

        let key = format!("{}:{}", event.category, event.detail);
        let now_inst = Instant::now();
        if let Some(&prev) = self.last_alert_at.get(&key) {
            if now_inst.duration_since(prev) < Duration::from_secs(self.cfg.cooldown_seconds) {
                return;
            }
        }
        self.last_alert_at.insert(key, now_inst);

        let title = if event.severity == "critical" {
            "🚨 RMM Watch — ALERT"
        } else {
            "⚠️ RMM Watch — Notice"
        };
        self.notifier.send(title, &event.title, &event.detail, None);
    }

    fn poll_logs(&mut self) -> Vec<WatchEvent> {
        let mut events = Vec::new();
        let logs = match list_agent_logs(&self.cfg.logs_dir()) {
            Ok(list) => list,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                if !self.state.access_lost_notified {
                    self.state.access_lost_notified = true;
                    let ev = WatchEvent {
                        timestamp: self.now_iso(),
                        severity: "warning".to_string(),
                        category: "log_access_lost".to_string(),
                        title: "Cannot read NinjaRMM logs".to_string(),
                        detail: format!(
                            "Permission denied reading {}: {err}",
                            self.cfg.logs_dir().display()
                        ),
                        source: "watcher".to_string(),
                        raw_line: String::new(),
                    };
                    self.emit_event(&ev);
                    events.push(ev);
                }
                return events;
            }
            Err(_) => return events,
        };

        if self.state.access_lost_notified {
            self.state.access_lost_notified = false;
        }
        if logs.is_empty() {
            return events;
        }

        let prev_name = self.state.log_file.clone();
        let prev_inode = self.state.log_inode;
        let prev_offset = self.state.log_offset;

        let mut to_read: Vec<(PathBuf, u64)> = Vec::new();
        let mut found_prev = false;
        for path in &logs {
            let meta = match fs::metadata(path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let fname = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();

            if prev_inode != 0 && meta.ino() == prev_inode {
                found_prev = true;
                let start = if meta.len() >= prev_offset {
                    prev_offset
                } else {
                    0
                };
                to_read.push((path.clone(), start));
            } else if found_prev {
                to_read.push((path.clone(), 0));
            } else if !prev_name.is_empty() && fname == prev_name {
                found_prev = true;
                let start = if meta.len() >= prev_offset {
                    prev_offset
                } else {
                    0
                };
                to_read.push((path.clone(), start));
            }
        }

        if !found_prev {
            if let Some(latest) = logs.last() {
                let start = if !prev_name.is_empty() {
                    0
                } else {
                    fs::metadata(latest).map(|m| m.len()).unwrap_or(0)
                };
                to_read.push((latest.clone(), start));
            }
        }

        for (log_path, start_offset) in to_read {
            let fname = log_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let meta = match fs::metadata(&log_path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let mut file = match File::open(&log_path) {
                Ok(f) => f,
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    if !self.state.access_lost_notified {
                        self.state.access_lost_notified = true;
                        let ev = WatchEvent {
                            timestamp: self.now_iso(),
                            severity: "warning".to_string(),
                            category: "log_access_lost".to_string(),
                            title: "Cannot read NinjaRMM log file".to_string(),
                            detail: format!("Permission denied reading {fname}: {err}"),
                            source: "watcher".to_string(),
                            raw_line: String::new(),
                        };
                        self.emit_event(&ev);
                        events.push(ev);
                    }
                    break;
                }
                Err(_) => continue,
            };

            if file.seek(SeekFrom::Start(start_offset)).is_err() {
                continue;
            }
            let mut reader = BufReader::new(file);
            let mut offset = start_offset;
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if !buf.ends_with(b"\n") {
                            // Incomplete line still being flushed; retry on next tick.
                            break;
                        }
                        offset += n as u64;
                        let line = String::from_utf8_lossy(&buf);
                        let ts = self.now_iso();
                        if let Some(ev) = self.detector.inspect_line(&line, &fname, Some(&ts)) {
                            self.emit_event(&ev);
                            events.push(ev);
                        }
                    }
                    Err(_) => break,
                }
            }

            self.state.log_file = fname;
            self.state.log_inode = meta.ino();
            self.state.log_offset = offset;
        }

        events
    }

    fn poll_policies_and_files(&mut self, force: bool) -> Vec<WatchEvent> {
        let interval = Duration::from_secs(self.cfg.policy_poll_interval_seconds);
        let now_inst = Instant::now();
        if !force {
            if let Some(prev) = self.last_policy_poll {
                if now_inst.duration_since(prev) < interval {
                    return Vec::new();
                }
            }
        }
        self.last_policy_poll = Some(now_inst);

        let mut events = Vec::new();
        let ts = self.now_iso();

        // 1. Policy changes.
        let current_policies = snapshot_sensitive_policies(&self.cfg.policy_dir());
        for ev in diff_policy_snapshots(&self.state.policies, &current_policies, Some(&ts)) {
            self.emit_event(&ev);
            events.push(ev);
        }
        self.state.policies = current_policies;

        // 2. New unknown scripts cached in scriptlib/.
        let mut reported: HashSet<u64> = self.state.reported_script_ids.iter().copied().collect();
        for (sid, ev) in scan_scriptlib_for_unknown(
            &self.cfg.scriptlib_dir(),
            &self.detector.allowlisted_ids,
            &reported,
            Some(&ts),
        ) {
            reported.insert(sid);
            self.emit_event(&ev);
            events.push(ev);
        }
        let mut sorted_reported: Vec<u64> = reported.into_iter().collect();
        sorted_reported.sort_unstable();
        self.state.reported_script_ids = sorted_reported;

        // 3. New files appearing in logs/njrelay/.
        let prev_relay: HashSet<String> = self.state.relay_files.iter().cloned().collect();
        let curr_relay = list_relay_files(&self.cfg.relay_logs_dir());
        for fname in &curr_relay {
            if !prev_relay.contains(fname) {
                let ev = WatchEvent {
                    timestamp: ts.clone(),
                    severity: "critical".to_string(),
                    category: "remote_screen".to_string(),
                    title: "New NinjaRelay session log".to_string(),
                    detail: format!("File created in logs/njrelay/: {fname}"),
                    source: "njrelay".to_string(),
                    raw_line: String::new(),
                };
                self.emit_event(&ev);
                events.push(ev);
            }
        }
        self.state.relay_files = curr_relay.into_iter().collect();

        events
    }

    fn maybe_send_morning_digest(&mut self) -> bool {
        let md = &self.cfg.morning_digest;
        if !md.enabled {
            return false;
        }

        let now = (self.now_fn)();
        let today = now.format("%Y-%m-%d").to_string();
        if now.hour() < md.after_hour || self.state.last_digest_date == today {
            return false;
        }

        if let Some(idle_sec) = (self.idle_fn)() {
            if idle_sec > md.max_idle_seconds as f64 {
                return false;
            }
        }

        let since = now - ChronoDuration::hours(md.lookback_hours);
        let recent = read_events(&self.cfg.events_file(), Some(since));
        let (title, subtitle, body) = build_digest_summary(&recent, md.lookback_hours);
        let sound = if recent.is_empty() {
            Some("")
        } else {
            None
        };
        if self.notifier.send(&title, &subtitle, &body, sound) {
            self.state.last_digest_date = today;
            return true;
        }
        false
    }

    pub fn poll_once(&mut self, force_policy_scan: bool) -> Vec<WatchEvent> {
        let prev_snapshot = serde_json::to_string(&self.state).ok();
        let mut events = self.poll_logs();
        events.extend(self.poll_policies_and_files(force_policy_scan));
        self.maybe_send_morning_digest();
        let next_snapshot = serde_json::to_string(&self.state).ok();
        if prev_snapshot != next_snapshot {
            save_state(&self.cfg.state_file(), &self.state);
        }
        events
    }

    pub fn run_forever(&mut self) {
        install_signal_handlers();
        let mut ids = self.cfg.allowlisted_script_ids.clone();
        ids.sort_unstable();
        println!(
            "rmm-watch: watching {} (allowlisted script IDs: {:?})",
            self.cfg.logs_dir().display(),
            ids
        );
        let sleep_dur = Duration::from_secs_f64(self.cfg.poll_interval_seconds.max(0.25));
        while !STOP_REQUESTED.load(Ordering::Relaxed) {
            self.poll_once(false);
            thread::sleep(sleep_dur);
        }
        println!("rmm-watch: stopped cleanly.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MorningDigestConfig;
    use chrono::NaiveDate;
    use std::cell::RefCell;
    use std::rc::Rc;
    use tempfile::tempdir;

    #[derive(Clone, Default)]
    struct FakeNotifier {
        sent: Rc<RefCell<Vec<(String, String, String)>>>,
    }

    impl Notifier for FakeNotifier {
        fn send(&self, title: &str, subtitle: &str, message: &str, _sound: Option<&str>) -> bool {
            self.sent
                .borrow_mut()
                .push((title.to_string(), subtitle.to_string(), message.to_string()));
            true
        }
    }

    fn dt(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .and_hms_opt(h, min, s)
            .unwrap()
    }

    fn make_cfg(root: &Path) -> WatchConfig {
        let agent = root.join("programdata");
        fs::create_dir_all(agent.join("logs").join("njrelay")).unwrap();
        fs::create_dir_all(agent.join("policy")).unwrap();
        fs::create_dir_all(agent.join("scriptlib")).unwrap();
        WatchConfig {
            agent_data_dir: agent,
            state_dir: root.join("state"),
            allowlisted_script_ids: vec![101],
            allowlisted_script_names: vec!["Routine Check".to_string()],
            poll_interval_seconds: 1.5,
            policy_poll_interval_seconds: 15,
            cooldown_seconds: 60,
            notify_sound: String::new(),
            morning_digest: MorningDigestConfig {
                enabled: true,
                after_hour: 6,
                max_idle_seconds: 120,
                lookback_hours: 24,
            },
        }
    }

    #[test]
    fn tails_new_lines_and_handles_log_rotation() {
        let dir = tempdir().unwrap();
        let cfg = make_cfg(dir.path());
        let notifier = FakeNotifier::default();
        let clock = Rc::new(RefCell::new(dt(2026, 12, 10, 20, 0, 0)));

        let log1 = cfg.logs_dir().join("NinjaRMMAgent_20261210T16.00.00.115.log");
        fs::write(
            &log1,
            "19:59:00.000 I CLIWNG:5 [wampworkerng.h:87] Invocation added : .rtc.terminal.start.\n",
        )
        .unwrap();

        let clock_ref = Rc::clone(&clock);
        let mut watcher = RmmWatcher::new(
            cfg.clone(),
            notifier.clone(),
            move || *clock_ref.borrow(),
            || Some(5.0),
        );
        // Old lines before startup do not alert.
        assert_eq!(notifier.sent.borrow().len(), 0);

        // Append a remote file browser command to log1.
        let mut f = OpenOptions::new().append(true).open(&log1).unwrap();
        writeln!(
            f,
            "20:01:00.000 I RFBWRK:17 [wampworkerng.h:87] Invocation added : .rmm.os.filesystem.dirlist."
        )
        .unwrap();
        let events = watcher.poll_once(true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].category, "remote_files");
        assert_eq!(notifier.sent.borrow().len(), 1);

        // Rotate to log2 (.116) with a remote terminal event.
        let log2 = cfg.logs_dir().join("NinjaRMMAgent_20261211T00.00.01.116.log");
        fs::write(
            &log2,
            "00:05:00.000 I CLIWNG:5 [wampworkerng.h:87] Invocation added : .rtc.terminal.start.\n",
        )
        .unwrap();
        *clock.borrow_mut() = dt(2026, 12, 11, 0, 5, 1);
        let events2 = watcher.poll_once(true);
        assert_eq!(events2.len(), 1);
        assert_eq!(events2[0].category, "remote_terminal");
        assert_eq!(notifier.sent.borrow().len(), 2);

        assert_eq!(read_events(&cfg.events_file(), None).len(), 2);
    }

    #[test]
    fn cooldown_deduplicates_burst_alerts_but_logs_all() {
        let dir = tempdir().unwrap();
        let cfg = make_cfg(dir.path());
        let notifier = FakeNotifier::default();
        let log1 = cfg.logs_dir().join("NinjaRMMAgent_20261210T16.00.00.115.log");
        fs::write(&log1, "").unwrap();

        let mut watcher = RmmWatcher::new(
            cfg.clone(),
            notifier.clone(),
            || dt(2026, 12, 10, 20, 0, 0),
            || Some(5.0),
        );

        let mut f = OpenOptions::new().append(true).open(&log1).unwrap();
        for _ in 0..5 {
            writeln!(
                f,
                "20:02:00.000 I RFBWRK:17 [wampworkerng.h:87] Invocation added : .rmm.os.filesystem.dirlist."
            )
            .unwrap();
        }

        let events = watcher.poll_once(true);
        assert_eq!(events.len(), 5);
        assert_eq!(read_events(&cfg.events_file(), None).len(), 5);
        assert_eq!(notifier.sent.borrow().len(), 1);
    }

    #[test]
    fn morning_digest_waits_for_wake_and_fires_once_per_day() {
        let dir = tempdir().unwrap();
        let cfg = make_cfg(dir.path());
        let notifier = FakeNotifier::default();
        let clock = Rc::new(RefCell::new(dt(2026, 12, 10, 20, 0, 0)));
        let idle = Rc::new(RefCell::new(Some(0.0_f64)));

        let log1 = cfg.logs_dir().join("NinjaRMMAgent_20261210T16.00.00.115.log");
        fs::write(&log1, "").unwrap();

        let clock_ref = Rc::clone(&clock);
        let idle_ref = Rc::clone(&idle);
        let mut watcher = RmmWatcher::new(
            cfg,
            notifier.clone(),
            move || *clock_ref.borrow(),
            move || *idle_ref.borrow(),
        );

        // Evening of Dec 10 -> does not fire digest today.
        watcher.poll_once(true);
        assert_eq!(notifier.sent.borrow().len(), 0);

        // Next morning 05:30 (before after_hour=6) -> does not fire.
        *clock.borrow_mut() = dt(2026, 12, 11, 5, 30, 0);
        watcher.poll_once(true);
        assert_eq!(notifier.sent.borrow().len(), 0);

        // 07:00 but user still asleep (idle = 3600s > 120s) -> waits.
        *clock.borrow_mut() = dt(2026, 12, 11, 7, 0, 0);
        *idle.borrow_mut() = Some(3600.0);
        watcher.poll_once(true);
        assert_eq!(notifier.sent.borrow().len(), 0);

        // 08:45 user opens laptop and touches trackpad (idle = 2s) -> fires once!
        *clock.borrow_mut() = dt(2026, 12, 11, 8, 45, 0);
        *idle.borrow_mut() = Some(2.0);
        watcher.poll_once(true);
        assert_eq!(notifier.sent.borrow().len(), 1);
        assert!(notifier.sent.borrow()[0].0.starts_with("☀️ "));
        assert!(notifier.sent.borrow()[0].0.contains("Morning Digest"));
        assert!(notifier.sent.borrow()[0].1.contains("All quiet"));

        // Subsequent polls on the same day do not repeat.
        *clock.borrow_mut() = dt(2026, 12, 11, 9, 0, 0);
        watcher.poll_once(true);
        assert_eq!(notifier.sent.borrow().len(), 1);
    }

    #[test]
    fn retroactive_scan_and_relay_detection() {
        let dir = tempdir().unwrap();
        let cfg = make_cfg(dir.path());
        let notifier = FakeNotifier::default();

        let log1 = cfg.logs_dir().join("NinjaRMMAgent_20261210T16.00.00.115.log");
        fs::write(
            &log1,
            "16:25:32.585 I SCRWRK:18 [scriptinglibmanager.cpp:89] Loaded script version from cache. Name: Routine Check; ScriptId: 101\n\
             16:30:00.000 I NJCTRL:15 [wampworkerng.h:87] Invocation added : .nc.start.\n",
        )
        .unwrap();

        let found = scan_existing_logs(&cfg).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].category, "remote_screen");

        let mut watcher = RmmWatcher::new(
            cfg.clone(),
            notifier,
            || dt(2026, 12, 10, 20, 0, 0),
            || Some(1.0),
        );
        fs::write(cfg.relay_logs_dir().join("session_01.log"), "started").unwrap();
        let events = watcher.poll_once(true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].category, "remote_screen");
    }
}
