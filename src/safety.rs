//! The rule that does not move: the adapter goes back to managed mode.
//!
//! This module is what makes that structural instead of remembered. The state
//! that has to be undone sits in one global, the panic hook and the signal
//! handler both read it, and every exit path runs the same plan. The commands
//! are built by a pure function so the order can be tested without a radio.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restore {
    pub mon: Option<String>,
    pub iface: Option<String>,
    pub nm_released: bool,
    pub simulated: bool,
    /// The session log, so the restore leaves a line the next run can read
    /// even when the app is gone.
    pub log: Option<PathBuf>,
}

impl Restore {
    pub fn needed(&self) -> bool {
        self.mon.is_some()
    }

    /// airmon-ng first, then the network manager: the interface name is the
    /// monitor one until airmon-ng has stopped it.
    pub fn commands(&self) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        if let Some(mon) = &self.mon {
            out.push(vec!["airmon-ng".into(), "stop".into(), mon.clone()]);
        }
        if self.nm_released {
            if let Some(iface) = &self.iface {
                out.push(vec![
                    "nmcli".into(),
                    "device".into(),
                    "set".into(),
                    iface.clone(),
                    "managed".into(),
                    "yes".into(),
                ]);
            }
        }
        out
    }

    pub fn summary(&self) -> String {
        match (&self.mon, self.nm_released, &self.iface) {
            (None, _, _) => "nothing to restore: the adapter was never put in monitor mode".to_string(),
            (Some(mon), true, Some(iface)) => {
                format!("airmon-ng stop {mon}, then {iface} handed back to NetworkManager")
            }
            (Some(mon), _, _) => format!("airmon-ng stop {mon}"),
        }
    }
}

static STATE: OnceLock<Mutex<Restore>> = OnceLock::new();
static TERMINATE: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static RESTORING: AtomicBool = AtomicBool::new(false);

fn state() -> &'static Mutex<Restore> {
    STATE.get_or_init(|| Mutex::new(Restore::default()))
}

fn terminate_flag() -> &'static Arc<AtomicBool> {
    TERMINATE.get_or_init(|| Arc::new(AtomicBool::new(false)))
}

pub fn arm(restore: Restore) {
    if let Ok(mut slot) = state().lock() {
        *slot = restore;
    }
}

pub fn disarm() {
    arm(Restore::default());
}

pub fn current() -> Restore {
    state().lock().map(|slot| slot.clone()).unwrap_or_default()
}

pub fn terminate_requested() -> bool {
    terminate_flag().load(Ordering::Relaxed)
}

/// SIGINT, SIGTERM and SIGHUP set a flag; the run loop reads it and leaves
/// through the normal shutdown, which is the same path the escape key takes.
pub fn install_signals() -> std::io::Result<()> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register(signal, Arc::clone(terminate_flag()))?;
    }
    Ok(())
}

/// A panic runs the plan before the default hook prints anything: a panic is
/// not a reason to leave a card in monitor mode.
pub fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !RESTORING.swap(true, Ordering::SeqCst) {
            let restore = current();
            if restore.needed() {
                let log = restore.log.clone();
                let ok = run(&restore, |line, ok| append(&log, "restore", line, ok));
                append(
                    &restore.log,
                    "restore",
                    &format!("{}: {}", if ok { "adapter restored" } else { "restore incomplete" }, restore.summary()),
                    ok,
                );
                eprintln!("shabaka: a panic stopped the run; {}", restore.summary());
            }
            disarm();
        }
        default(info);
    }));
}

/// Runs the plan. Every command is logged with what happened to it.
pub fn run(restore: &Restore, mut log: impl FnMut(&str, bool)) -> bool {
    if !restore.needed() {
        return true;
    }
    let mut ok = true;
    for command in restore.commands() {
        let line = command.join(" ");
        if restore.simulated {
            log(&format!("(simulated) {line}"), true);
            continue;
        }
        match std::process::Command::new(&command[0])
            .args(&command[1..])
            .output()
        {
            Ok(out) if out.status.success() => log(&line, true),
            Ok(out) => {
                ok = false;
                let tail = String::from_utf8_lossy(&out.stderr).trim().to_string();
                log(&format!("{line} failed: {tail}"), false);
            }
            Err(e) => {
                ok = false;
                log(&format!("{line} could not run: {e}"), false);
            }
        }
    }
    ok
}

/// Appends one line to the session log without needing the session object,
/// which is what the panic hook has to do.
pub fn append(log: &Option<PathBuf>, step: &str, detail: &str, ok: bool) {
    let Some(path) = log else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let entry = serde_json::json!({
        "ts": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "step": step,
        "detail": detail,
        "ok": ok,
        "backend": "crash",
    });
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{entry}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor_on() -> Restore {
        Restore {
            mon: Some("wlan0mon".into()),
            iface: Some("wlan0".into()),
            nm_released: true,
            simulated: true,
            log: None,
        }
    }

    #[test]
    fn the_plan_stops_the_monitor_interface_then_hands_the_card_back() {
        let commands = monitor_on().commands();
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0], vec!["airmon-ng", "stop", "wlan0mon"]);
        assert_eq!(commands[1], vec!["nmcli", "device", "set", "wlan0", "managed", "yes"]);
    }

    #[test]
    fn a_card_that_was_never_released_only_needs_airmon() {
        let mut restore = monitor_on();
        restore.nm_released = false;
        let commands = restore.commands();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0][1], "stop");
    }

    #[test]
    fn nothing_is_run_when_monitor_mode_was_never_on() {
        let restore = Restore::default();
        assert!(!restore.needed());
        assert!(restore.commands().is_empty());
        assert!(restore.summary().contains("never put in monitor mode"));
    }

    #[test]
    fn the_summary_names_the_interface_and_the_manager() {
        let summary = monitor_on().summary();
        assert!(summary.contains("wlan0mon"));
        assert!(summary.contains("NetworkManager"));
    }

    #[test]
    fn running_the_plan_reports_each_step() {
        let mut lines = Vec::new();
        let ok = run(&monitor_on(), |line, ok| lines.push((line.to_string(), ok)));
        assert!(ok);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].0.contains("(simulated) airmon-ng stop wlan0mon"));
        assert!(lines[1].0.contains("nmcli"));
    }

    #[test]
    fn a_crash_line_lands_in_the_session_log() {
        let dir = std::env::temp_dir().join(format!("shabaka-safety-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.jsonl");
        let _ = std::fs::remove_file(&path);
        append(&Some(path.clone()), "restore", "adapter restored", true);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"step\":\"restore\""));
        assert!(text.contains("\"ok\":true"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
