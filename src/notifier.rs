use regex::Regex;
use std::process::Command;
use std::sync::OnceLock;

const OSASCRIPT_BIN: &str = "/usr/bin/osascript";
const IOREG_BIN: &str = "/usr/sbin/ioreg";

pub trait Notifier {
    fn send(&self, title: &str, subtitle: &str, message: &str, sound: Option<&str>) -> bool;
}

fn escape_applescript(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

pub struct MacNotifier {
    pub default_sound: String,
    pub dry_run: bool,
}

impl MacNotifier {
    pub fn new(default_sound: String, dry_run: bool) -> Self {
        Self {
            default_sound,
            dry_run,
        }
    }
}

impl Notifier for MacNotifier {
    fn send(&self, title: &str, subtitle: &str, message: &str, sound: Option<&str>) -> bool {
        let chosen_sound = sound.unwrap_or(&self.default_sound);
        if self.dry_run {
            println!("[NOTIFY] {title} | {subtitle} | {message}");
            return true;
        }

        let mut script = format!(
            "display notification \"{}\" with title \"{}\"",
            escape_applescript(message),
            escape_applescript(title)
        );
        if !subtitle.is_empty() {
            script.push_str(&format!(" subtitle \"{}\"", escape_applescript(subtitle)));
        }
        if !chosen_sound.is_empty() {
            script.push_str(&format!(
                " sound name \"{}\"",
                escape_applescript(chosen_sound)
            ));
        }

        match Command::new(OSASCRIPT_BIN).arg("-e").arg(&script).output() {
            Ok(out) if out.status.success() => true,
            Ok(out) => {
                eprintln!(
                    "rmm-watch: osascript failed ({:?}): {}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                false
            }
            Err(err) => {
                eprintln!("rmm-watch: failed to run osascript: {err}");
                false
            }
        }
    }
}

/// Return macOS HIDIdleTime in seconds, or None if unavailable.
pub fn get_hid_idle_seconds() -> Option<f64> {
    static RE_HID: OnceLock<Regex> = OnceLock::new();
    let re = RE_HID.get_or_init(|| Regex::new(r#""HIDIdleTime"\s*=\s*(\d+)"#).unwrap());

    let out = Command::new(IOREG_BIN)
        .args(["-c", "IOHIDSystem"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let caps = re.captures(&stdout)?;
    let nanos: u64 = caps[1].parse().ok()?;
    Some((nanos as f64) / 1_000_000_000.0)
}
