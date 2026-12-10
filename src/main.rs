mod config;
mod detector;
mod launchagent;
mod notifier;
mod watcher;

use chrono::{Duration, Local};
use clap::{Parser, Subcommand};
use config::{
    default_config_path, discover_current_scripts, expand_tilde, load_config, save_config,
    WatchConfig,
};
use launchagent::{agent_status, install_agent, uninstall_agent};
use notifier::{get_hid_idle_seconds, MacNotifier, Notifier};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;
use watcher::{build_digest_summary, load_state, read_events, scan_existing_logs, RmmWatcher};

#[derive(Parser)]
#[command(
    name = "rmm-watch",
    version,
    about = "Lightweight read-only macOS watchdog for NinjaRMM / NinjaOne agent logs"
)]
struct Cli {
    /// Path to local config.json (default: ~/.config/rmm-watch/config.json)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create or update local ~/.config/rmm-watch/config.json
    InitConfig {
        /// Read current NinjaRMM scriptlib/ and add its script IDs and names to local allowlist
        #[arg(long)]
        allowlist_current: bool,
    },
    /// Run the live log watcher daemon
    Watch {
        /// Run a single poll tick and exit
        #[arg(long)]
        once: bool,
        /// Print notifications to stdout instead of invoking osascript
        #[arg(long)]
        dry_run: bool,
    },
    /// Retroactively scan all currently retained NinjaRMM logs
    Scan,
    /// Show (and optionally notify) summary of recent events
    Digest {
        /// Lookback window in hours (default from config)
        #[arg(long)]
        hours: Option<i64>,
        /// Also send a macOS notification
        #[arg(long)]
        notify: bool,
    },
    /// Send a test macOS notification
    TestNotify,
    /// Show daemon, config, and recent event status
    Status,
    /// Stage binary into ~/.local/libexec/rmm-watch and install ~/Library/LaunchAgents/local.rmm-watch.plist
    InstallAgent,
    /// Stop and remove the LaunchAgent and staged binary
    UninstallAgent,
}

fn run(cli: Cli) -> Result<(), String> {
    let cfg_path_opt = cli.config.as_deref();

    match cli.command {
        Commands::InitConfig { allowlist_current } => {
            let target = cfg_path_opt
                .map(expand_tilde)
                .unwrap_or_else(default_config_path);
            let mut cfg = if target.is_file() {
                load_config(Some(&target))?
            } else {
                WatchConfig::default()
            };

            if allowlist_current {
                let (ids, names) = discover_current_scripts(&cfg.scriptlib_dir());
                let merged_ids: BTreeSet<u64> = cfg
                    .allowlisted_script_ids
                    .into_iter()
                    .chain(ids)
                    .collect();
                let merged_names: BTreeSet<String> = cfg
                    .allowlisted_script_names
                    .into_iter()
                    .chain(names)
                    .collect();
                cfg.allowlisted_script_ids = merged_ids.into_iter().collect();
                cfg.allowlisted_script_names = merged_names.into_iter().collect();
            }

            let saved = save_config(&cfg, Some(&target))?;
            println!("Saved config: {}", saved.display());
            println!("Allowlisted script IDs: {:?}", cfg.allowlisted_script_ids);
            println!("Allowlisted script names: {:?}", cfg.allowlisted_script_names);
            Ok(())
        }
        Commands::Watch { once, dry_run } => {
            let cfg = load_config(cfg_path_opt)?;
            let notifier = MacNotifier::new(cfg.notify_sound.clone(), dry_run);
            let mut watcher = RmmWatcher::new(
                cfg,
                notifier,
                || Local::now().naive_local(),
                get_hid_idle_seconds,
            );
            if once {
                let events = watcher.poll_once(true);
                println!("Poll complete ({} event(s)).", events.len());
            } else {
                watcher.run_forever();
            }
            Ok(())
        }
        Commands::Scan => {
            let cfg = load_config(cfg_path_opt)?;
            let events = scan_existing_logs(&cfg)?;
            if events.is_empty() {
                println!(
                    "Clean: 0 unusual events found in {}",
                    cfg.logs_dir().display()
                );
                return Ok(());
            }
            println!(
                "Found {} unusual event(s) in {}:",
                events.len(),
                cfg.logs_dir().display()
            );
            for ev in events {
                println!(
                    "  [{}] ({}) {}: {} — {}",
                    ev.timestamp, ev.severity, ev.category, ev.title, ev.detail
                );
            }
            Ok(())
        }
        Commands::Digest { hours, notify } => {
            let cfg = load_config(cfg_path_opt)?;
            let lookback = hours.unwrap_or(cfg.morning_digest.lookback_hours);
            let since = Local::now().naive_local() - Duration::hours(lookback);
            let events = read_events(&cfg.events_file(), Some(since));
            let (title, subtitle, body) = build_digest_summary(&events, lookback);
            println!("{title}\n{subtitle}\n{body}");
            if notify {
                let notifier = MacNotifier::new(cfg.notify_sound.clone(), false);
                let sound = if events.is_empty() { Some("") } else { None };
                notifier.send(&title, &subtitle, &body, sound);
            }
            Ok(())
        }
        Commands::TestNotify => {
            let cfg = load_config(cfg_path_opt)?;
            let notifier = MacNotifier::new(cfg.notify_sound, false);
            if notifier.send(
                "✅ RMM Watch — Test Notification",
                "Notifications are working",
                "You will be alerted here on any non-routine RMM activity.",
                None,
            ) {
                Ok(())
            } else {
                Err("Failed to deliver macOS notification".to_string())
            }
        }
        Commands::Status => {
            let target = cfg_path_opt
                .map(expand_tilde)
                .unwrap_or_else(default_config_path);
            let cfg = load_config(Some(&target))?;
            let (state, is_new) = load_state(&cfg.state_file());
            let la = agent_status();
            let since = Local::now().naive_local() - Duration::hours(24);
            let recent = read_events(&cfg.events_file(), Some(since));
            let summary = json!({
                "version": env!("CARGO_PKG_VERSION"),
                "config_path": target.display().to_string(),
                "config_exists": target.is_file(),
                "allowlisted_script_ids": cfg.allowlisted_script_ids,
                "launchagent": la,
                "state_initialized": !is_new,
                "current_log_file": state.log_file,
                "last_digest_date": state.last_digest_date,
                "events_last_24h": recent.len(),
                "events_file": cfg.events_file().display().to_string(),
            });
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            Ok(())
        }
        Commands::InstallAgent => {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Failed to locate current executable: {e}"))?;
            let target = install_agent(&exe, cfg_path_opt)?;
            println!("Installed and loaded LaunchAgent: {}", target.display());
            Ok(())
        }
        Commands::UninstallAgent => {
            let removed = uninstall_agent()?;
            if removed {
                println!("Uninstalled LaunchAgent.");
            } else {
                println!("LaunchAgent was not installed.");
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("rmm-watch: {err}");
            ExitCode::FAILURE
        }
    }
}
