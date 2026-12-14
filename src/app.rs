//! Application state, the step gates, and key handling.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crossterm::event::{KeyCode, KeyModifiers};
use ratatui::widgets::ListState;

use crate::attacks::{Rogue, Wpa3Mode, WpsAttempt, WpsMode};
use crate::auto::{Action as AutoAction, Auto, Facts};
use crate::engine::{Engine, Job};
use crate::capture::{Pmf, Verify};
use crate::enterprise::{self, Capture};
use crate::safety;
use crate::audit;
use crate::baseline;
use crate::devices::{self, Device};
use crate::model::{Ap, Report, WpsRow};
use crate::plan::{Action, CaptureRun};
use crate::probe::Probe;
use crate::session::Session;
use crate::tools::{self, ToolStatus};
use crate::wordlist::{self, BuildSpec, Mutation, Plan, Profile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Menu,
    Auto,
    Preflight,
    Adapters,
    Monitor,
    Scan,
    Target,
    Capture,
    Deauth,
    Pmkid,
    Wps,
    Wpa3,
    Wep,
    Enterprise,
    Rogue,
    Portal,
    Wordlist,
    Builder,
    Tools,
    Devices,
    Coverage,
    Report,
    Cards,
    Settings,
    Paths,
}

pub struct Entry {
    pub key: char,
    pub label: &'static str,
    pub note: &'static str,
}

pub const MENU: &[Entry] = &[
    Entry { key: 'A', label: "Auto test", note: "pick one, then the whole run" },
    Entry { key: 'p', label: "Preflight", note: "adapters, capabilities, toolchain" },
    Entry { key: 'a', label: "Adapters", note: "pick the card" },
    Entry { key: 'm', label: "Monitor mode", note: "on, and always back to managed" },
    Entry { key: 's', label: "Scan", note: "BSSID, channel, encryption, clients" },
    Entry { key: 't', label: "Target", note: "pick one, lock the channel" },
    Entry { key: 'h', label: "Handshake", note: "capture, then check the capture" },
    Entry { key: 'd', label: "Deauth", note: "bounded frames, own network only" },
    Entry { key: 'k', label: "PMKID", note: "no client needed" },
    Entry { key: 'w', label: "WPS", note: "check, then pixiedust or pin" },
    Entry { key: '3', label: "WPA3", note: "SAE, transition mode, what it means" },
    Entry { key: 'e', label: "WEP", note: "old access points, and why the key is moot" },
    Entry { key: 'x', label: "Enterprise", note: "rogue RADIUS twin: off until confirmed" },
    Entry { key: 'g', label: "Rogue AP", note: "lookalike names, and a portal login page" },
    Entry { key: 'c', label: "Portal test", note: "lookalike page: who reaches it, who types" },
    Entry { key: 'l', label: "Wordlist", note: "run a list, export for hashcat" },
    Entry { key: 'b', label: "Builder", note: "download, merge, mutate, count first" },
    Entry { key: 'o', label: "Tools", note: "what is missing, and the apt line" },
    Entry { key: 'n', label: "Devices", note: "who is on the network, what they expose" },
    Entry { key: 'v', label: "Coverage", note: "signal per network over time" },
    Entry { key: 'r', label: "Report", note: "the session, written down" },
    Entry { key: 'u', label: "Cards", note: "will this adapter work, and where that comes from" },
    Entry { key: 'S', label: "Settings", note: "the two toggles: passive mode, ask before deauth" },
    Entry { key: 'i', label: "Paths", note: "four ways to run it, and what each one uses" },
];

/// One letter per screen, so the menu does not depend on the arrow keys alone.
pub fn shortcut(key: char) -> Option<usize> {
    let index = match key {
        'A' => 0,
        'p' => 1,
        'a' => 2,
        'm' => 3,
        's' => 4,
        't' => 5,
        'h' => 6,
        'd' => 7,
        'k' => 8,
        'w' => 9,
        '3' => 10,
        'e' => 11,
        'x' => 12,
        'g' => 13,
        'c' => 14,
        'l' => 15,
        'b' => 16,
        'o' => 17,
        'n' => 18,
        'v' => 19,
        'r' => 20,
        'u' => 21,
        'S' => 22,
        'i' => 23,
        _ => return None,
    };
    Some(index)
}

pub fn screen_for(index: usize) -> Screen {
    match index {
        0 => Screen::Auto,
        1 => Screen::Preflight,
        2 => Screen::Adapters,
        3 => Screen::Monitor,
        4 => Screen::Scan,
        5 => Screen::Target,
        6 => Screen::Capture,
        7 => Screen::Deauth,
        8 => Screen::Pmkid,
        9 => Screen::Wps,
        10 => Screen::Wpa3,
        11 => Screen::Wep,
        12 => Screen::Enterprise,
        13 => Screen::Rogue,
        14 => Screen::Portal,
        15 => Screen::Wordlist,
        16 => Screen::Builder,
        17 => Screen::Tools,
        18 => Screen::Devices,
        19 => Screen::Coverage,
        20 => Screen::Report,
        21 => Screen::Cards,
        22 => Screen::Settings,
        _ => Screen::Paths,
    }
}

#[derive(Default)]
pub struct Input {
    pub buf: String,
}

impl Input {
    pub fn push(&mut self, c: char) {
        if self.buf.chars().count() < 48 {
            self.buf.push(c);
        }
    }
    pub fn backspace(&mut self) {
        self.buf.pop();
    }
    pub fn clear(&mut self) {
        self.buf.clear();
    }
    pub fn take(&mut self) -> String {
        let out = self.buf.clone();
        self.buf.clear();
        out
    }
}

#[derive(Clone)]
pub struct ListEntry {
    pub label: String,
    pub path: PathBuf,
    pub entries: usize,
    pub origin: String,
}

pub struct BuilderState {
    pub profile: Profile,
    pub sources: Vec<&'static str>,
    pub mutations: Vec<Mutation>,
    pub row: usize,
    pub sizes: Vec<(&'static str, Option<u64>, bool)>,
    pub plan: Option<Plan>,
    pub note: Option<String>,
    pub job: Option<Job>,
    pub slot: Arc<Mutex<Option<Result<Plan, String>>>>,
    pub built: Option<PathBuf>,
    /// Set while the size and the destinations are on screen waiting for one
    /// confirmation. Nothing is downloaded until Enter.
    pub pending_set: Option<wordlist::FetchPlan>,
    /// What each source ended up as, for the summary line.
    pub fetched: Vec<String>,
}

impl BuilderState {
    fn new() -> Self {
        let spec = BuildSpec::default();
        BuilderState {
            profile: spec.profile,
            sources: spec.sources.clone(),
            mutations: spec.mutations.clone(),
            row: 0,
            sizes: wordlist::SOURCES.iter().map(|s| (s.id, None, false)).collect(),
            plan: None,
            note: None,
            job: None,
            slot: Arc::new(Mutex::new(None)),
            built: None,
            pending_set: None,
            fetched: Vec::new(),
        }
    }
    pub fn spec(&self, ssid: String) -> BuildSpec {
        BuildSpec {
            profile: self.profile,
            sources: self.sources.clone(),
            use_starter: true,
            use_ssid: true,
            ssid,
            mutations: self.mutations.clone(),
            max_entries: 2_000_000,
        }
    }
    pub fn has_source(&self, id: &str) -> bool {
        self.sources.iter().any(|s| *s == id)
    }
}

/// The enterprise screen's own state. `armed_for` is the ssid that was typed
/// back on this run; anything else leaves the twin off.
pub struct EntState {
    pub confirm: Input,
    pub armed_for: Option<String>,
    pub running: bool,
    pub captures: Vec<Capture>,
    pub tail: Vec<String>,
    pub note: Option<String>,
    pub crack_job: Option<Job>,
    pub cracked: Option<String>,
    pub conf: Option<PathBuf>,
}

impl EntState {
    fn new() -> Self {
        EntState {
            confirm: Input::default(),
            armed_for: None,
            running: false,
            captures: Vec::new(),
            tail: Vec::new(),
            note: None,
            crack_job: None,
            cracked: None,
            conf: None,
        }
    }
}

/// The rows the builder screen has: the profile row, one per source, one per
/// mutation. The cursor used to stop at row 3 of 9.
pub const BUILDER_ROWS: usize = 1 + crate::wordlist::SOURCES.len() + crate::wordlist::MUTATIONS.len();

pub struct App {
    pub probe: Probe,
    pub session: Session,
    pub engine: Engine,
    pub screen: Screen,
    pub menu: ListState,
    pub iface: Option<String>,
    pub adapter_sel: usize,
    pub mon: Option<String>,
    pub nm_released: bool,
    pub aps: Vec<Ap>,
    pub scanning: bool,
    pub target: Option<Ap>,
    pub capturing: bool,
    pub packets: u64,
    pub handshakes: u32,
    /// Tick at which the capture was first seen with zero packets, so the
    /// warning is said once per run rather than every tick.
    pub capture_zero_warned: Option<u64>,
    /// Stations the scan has reported, so a change can be logged.
    pub stations_seen: usize,
    /// The channel-locked client pass: when it started, whether it finished,
    /// and what it came to.
    pub client_check: Option<std::time::Instant>,
    pub client_check_done: bool,
    pub client_check_note: Option<String>,
    pub deauth_frames: u32,
    pub deauth_sel: usize,
    pub deauth_job: Option<Job>,
    pub deauth_note: Option<String>,
    pub pmkid_job: Option<Job>,
    /// The self-update job, and what it said. The binary is replaced on disk;
    /// the running build keeps running until the next start.
    pub update_job: Option<Job>,
    pub update_note: Option<String>,
    pub pmkid_note: Option<String>,
    pub pmkid_verified: bool,
    pub wps_job: Option<Job>,
    pub wps_rows: Vec<WpsRow>,
    pub wps_sel: usize,
    pub wps_attack_job: Option<Job>,
    pub wps_attempt: WpsAttempt,
    pub wps_history: Vec<String>,
    pub wps_won: Option<WpsAttempt>,
    pub wps_fallback: bool,
    pub wpa3_mode: Option<Wpa3Mode>,
    pub wpa3_note: Option<String>,
    pub wep_running: bool,
    pub wep_phase: Option<String>,
    pub wep_ivs: u64,
    pub wep_key: Option<String>,
    pub wep_note: Option<String>,
    pub auto: Auto,
    pub auto_sel: usize,
    pub auto_prompt: bool,
    pub ent: EntState,
    pub rogue: Vec<Rogue>,
    pub rogue_note: Option<String>,
    pub rogue_portal: Option<String>,
    pub portal_armed: Option<String>,
    pub portal_confirm: Input,
    pub portal_running: bool,
    pub portal_hits: Vec<crate::portal::Hit>,
    pub portal_note: Option<String>,
    pub portal_url: Option<String>,
    pub lists: Vec<ListEntry>,
    pub list_sel: usize,
    pub crack_job: Option<Job>,
    pub crack_note: Option<String>,
    pub crack_secs: f64,
    pub found: Option<String>,
    pub export_note: Option<String>,
    pub builder: BuilderState,
    pub tools: Vec<ToolStatus>,
    pub tools_sel: usize,
    pub tools_pending: Option<usize>,
    pub tools_input: Input,
    pub tools_note: Option<String>,
    pub devices: Vec<Device>,
    pub devices_job: Option<Job>,
    pub devices_sel: usize,
    pub devices_note: Option<String>,
    pub devices_slot: Arc<Mutex<Option<Vec<Device>>>>,
    pub drift: Vec<String>,
    pub twins: Vec<String>,
    pub signal_history: Vec<i32>,
    pub pass_input: Option<Input>,
    pub coverage: Vec<(String, String, Vec<i32>)>,
    pub report_text: String,
    pub help_open: bool,
    pub passive: bool,
    pub cards_sel: usize,
    pub auto_ask_deauth: bool,
    /// Off by default: the auto run decides about deauth itself and does not
    /// stop to ask. A person who wants the question back turns this on.
    pub ask_before_deauth: bool,
    pub settings_sel: usize,
    /// The batch install, waiting for the one confirmation.
    pub install_all_pending: Option<Vec<&'static str>>,
    /// The SecLists clone, waiting for its one confirmation.
    pub clone_pending: bool,
    pub path_sel: usize,
    pub active_path: Option<&'static str>,
    pub report_scroll: usize,
    pub export_input: Option<Input>,
    pub full_note: Option<String>,
    pub export_path: Option<PathBuf>,
    pub report_path: Option<PathBuf>,
    pub run: CaptureRun,
    pub restored: bool,
    pub should_quit: bool,
    pub message: Option<String>,
    ticks: u64,
    logged_handshake: bool,
}

impl App {
    pub fn new(probe: Probe, session: Session, engine: Engine) -> Self {
        let mut menu = ListState::default();
        menu.select(Some(0));
        let sim = engine.simulated();
        // one shared folder for every session, so a list is downloaded once
        let shared = wordlist::ensure_shared().unwrap_or_else(|_| wordlist::shared_dir());
        let starter = shared.join("starter.txt");
        if !starter.exists() {
            let _ = std::fs::write(&starter, wordlist::starter_text());
        }
        let mut lists: Vec<ListEntry> = wordlist::installed(&shared)
            .into_iter()
            .map(|list| ListEntry {
                label: format!("{} ({} lines, {})", list.name, list.lines, crate::wordlist::human_size(list.bytes)),
                path: list.path,
                entries: list.lines as usize,
                origin: if list.name == "starter.txt" {
                    "shipped".to_string()
                } else {
                    "shared wordlist folder".to_string()
                },
            })
            .collect();
        if lists.is_empty() {
            lists.push(ListEntry {
                label: format!("starter list ({})", wordlist::count_lines(&starter)),
                path: starter.clone(),
                entries: wordlist::count_lines(&starter),
                origin: "shipped".to_string(),
            });
        }
        let tools = tools::detect();
        let mut app = App {
            probe,
            session,
            engine,
            screen: Screen::Menu,
            menu,
            iface: None,
            adapter_sel: 0,
            mon: None,
            nm_released: false,
            aps: Vec::new(),
            scanning: false,
            target: None,
            capturing: false,
            packets: 0,
            handshakes: 0,
            capture_zero_warned: None,
            stations_seen: 0,
            client_check: None,
            client_check_done: false,
            client_check_note: None,
            deauth_frames: 64,
            deauth_sel: 0,
            deauth_job: None,
            deauth_note: None,
            pmkid_job: None,
            update_job: None,
            update_note: None,
            pmkid_note: None,
            pmkid_verified: false,
            wps_job: None,
            wps_rows: Vec::new(),
            wps_sel: 0,
            wps_attack_job: None,
            wps_attempt: WpsAttempt::default(),
            wps_history: Vec::new(),
            wps_won: None,
            wps_fallback: false,
            wpa3_mode: None,
            wpa3_note: None,
            wep_running: false,
            wep_phase: None,
            wep_ivs: 0,
            wep_key: None,
            wep_note: None,
            auto: Auto::new(),
            auto_sel: 0,
            auto_prompt: false,
            ent: EntState::new(),
            rogue: Vec::new(),
            rogue_note: None,
            rogue_portal: None,
            portal_armed: None,
            portal_confirm: Input::default(),
            portal_running: false,
            portal_hits: Vec::new(),
            portal_note: None,
            portal_url: None,
            lists,
            list_sel: 0,
            crack_job: None,
            crack_note: None,
            crack_secs: 0.0,
            found: None,
            export_note: None,
            builder: BuilderState::new(),
            tools,
            tools_sel: 0,
            tools_pending: None,
            tools_input: Input::default(),
            tools_note: None,
            devices: Vec::new(),
            devices_job: None,
            devices_sel: 0,
            devices_note: None,
            devices_slot: Arc::new(Mutex::new(None)),
            drift: Vec::new(),
            twins: Vec::new(),
            signal_history: Vec::new(),
            pass_input: None,
            coverage: Vec::new(),
            report_text: String::new(),
            help_open: false,
            passive: false,
            cards_sel: 0,
            auto_ask_deauth: true,
            ask_before_deauth: false,
            settings_sel: 0,
            install_all_pending: None,
            clone_pending: false,
            path_sel: 0,
            active_path: None,
            report_scroll: 0,
            export_input: None,
            full_note: None,
            export_path: None,
            report_path: None,
            run: CaptureRun::new(),
            restored: false,
            should_quit: false,
            message: None,
            ticks: 0,
            logged_handshake: false,
        };
        if sim {
            app.probe.adapters.push(crate::probe::Adapter {
                name: "wlan0".to_string(),
                driver: Some("simulated".to_string()),
                monitor: crate::probe::Monitor::Supported,
                card: None,
            });
            app.probe
                .notes
                .insert(0, "(simulated) the adapter and toolchain on this screen are synthetic".to_string());
            app.message = Some("demo mode: no radio is touched, every number is generated".to_string());
        }
        app
    }

    pub fn selected(&self) -> usize {
        self.menu.selected().unwrap_or(0)
    }

    pub fn simulated(&self) -> bool {
        self.engine.simulated()
    }

    /// The interface a real tool may be given: one that is in monitor mode
    /// right now. None when there is not one, with the reason on the message
    /// line, so a tool is never handed the managed interface and left to fail
    /// with an ioctl error that reads like a tool problem.
    /// One radio cannot be owned twice. Stop our own scan and capture, and any
    /// other airodump-ng on this interface, before a tool that wants the whole
    /// radio starts. A second owner is how a capture runs and records nothing.
    fn free_the_radio(&mut self, iface: &str, what: &str) {
        if self.scanning {
            self.stop_scan();
            self.log(
                "radio",
                format!("stopped the scan before {what}: one radio cannot do both"),
                true,
            );
        }
        if self.capturing {
            self.stop_capture();
            self.log(
                "radio",
                format!("stopped the capture before {what}: one radio cannot do both"),
                true,
            );
        }
        if !self.simulated() {
            for note in self.engine.free_radio(iface) {
                self.log("radio", note, true);
            }
        }
    }

    /// Whether the app may move the card's channel itself. A running capture
    /// holds the channel: airodump-ng was started with -c, and `iw dev set
    /// channel` under it fights the lock the capture depends on, so the app does
    /// not claim to set it and does not try.
    fn may_set_channel(&self) -> bool {
        !self.capturing
    }

    fn monitor_for(&mut self, step: &str, action: &str) -> Option<String> {
        if self.simulated() {
            return self.mon.clone().or_else(|| self.iface.clone());
        }
        let mon = match self.mon.clone() {
            Some(m) => m,
            None => {
                self.message = Some(format!(
                    "{action} needs a monitor interface: turn monitor mode on first (m)"
                ));
                return None;
            }
        };
        let state = crate::probe::interface_state(&mon);
        if state.is_monitor() {
            return Some(mon);
        }
        let why = format!(
            "{mon} {}: {action} needs a monitor interface, so nothing was started",
            state.label()
        );
        self.log(step, why.clone(), false);
        self.message = Some(why);
        None
    }

    fn move_in(&self, len: usize, current: usize, delta: isize) -> usize {
        if len == 0 {
            return 0;
        }
        let mut idx = current as isize + delta;
        if idx < 0 {
            idx = len as isize - 1;
        }
        if idx >= len as isize {
            idx = 0;
        }
        idx as usize
    }


    fn log(&mut self, step: &str, detail: impl Into<String>, ok: bool) {
        self.session.log(step, detail, ok);
    }

    // ---- actions -------------------------------------------------------

    /// Check the latest release and, when it is newer, replace this binary.
    /// It runs as a job so the screen keeps drawing while curl works.
    pub fn check_for_update(&mut self) {
        if self.update_job.is_some() {
            return;
        }
        if self.simulated() {
            self.update_note = Some("(simulated) the update check needs the network".to_string());
            return;
        }
        self.log(
            "update",
            format!("checking for a newer release than {}", env!("CARGO_PKG_VERSION")),
            true,
        );
        self.update_note = Some("checking the latest release".to_string());
        self.update_job = Some(Job::spawn(|tx| {
            let mut said = |line: &str| {
                let _ = tx.send(crate::engine::JobEvent::Line(line.to_string()));
            };
            crate::update::run(&mut said)
        }));
    }

    pub fn enable_monitor(&mut self) {
        let iface = match self.iface.clone() {
            Some(i) => i,
            None => {
                self.message = Some("pick an adapter first".to_string());
                return;
            }
        };
        let simulated = self.simulated();
        let mon = if simulated { format!("{iface}mon") } else { iface.clone() };
        self.log("monitor", format!("enable on {iface}"), true);
        if !simulated {
            // airmon-ng renames the adapter on rt2800usb, so the normal state
            // on Kali is that a monitor interface already exists and the card
            // is no longer there under its old name. Use it rather than
            // trying to build a second one from a monitor interface.
            if let Some(existing) = crate::probe::monitor_of(&iface) {
                self.log(
                    "monitor",
                    format!("{iface} is already in monitor mode as {existing}, using it"),
                    true,
                );
                self.mon = Some(existing.clone());
                self.message = Some(format!("using the existing monitor interface {existing}"));
                safety::arm(safety::Restore {
                    mon: self.mon.clone(),
                    iface: self.iface.clone(),
                    nm_released: self.nm_released,
                    simulated: self.simulated(),
                    log: Some(self.session.log_path()),
                });
                return;
            }
            if let Some(path) = crate::probe::which("nmcli") {
                let out = std::process::Command::new(path)
                    .args(["device", "set", &iface, "managed", "no"])
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        self.nm_released = true;
                        self.log("network-manager", format!("{iface} set unmanaged"), true);
                    }
                    Ok(o) => self.log(
                        "network-manager",
                        format!("could not release {iface}: {}", String::from_utf8_lossy(&o.stderr).trim()),
                        false,
                    ),
                    Err(e) => self.explain_failure("network-manager", &e.to_string()),
                }
            }
            // Releasing the adapter from NetworkManager is not enough: the
            // daemons keep running and put the card back into managed mode
            // seconds after the monitor interface appears. airmon-ng's own
            // advice is check kill, so that is what runs first.
            let holders = crate::probe::managers();
            if !holders.is_empty() {
                self.log(
                    "monitor",
                    format!(
                        "{} is holding the adapter: running airmon-ng check kill (the machine's own network connection will drop)",
                        holders.join(", ")
                    ),
                    true,
                );
                match std::process::Command::new("airmon-ng").args(["check", "kill"]).output() {
                    Ok(o) if o.status.success() => self.log(
                        "monitor",
                        "airmon-ng check kill: the holders above are stopped, and the machine's own wifi connection is now down".to_string(),
                        true,
                    ),
                    Ok(o) => {
                        let text = format!(
                            "{}{}",
                            String::from_utf8_lossy(&o.stdout),
                            String::from_utf8_lossy(&o.stderr)
                        );
                        let tail: String = text.lines().rev().take(2).collect::<Vec<_>>().join(" | ");
                        self.log(
                            "monitor",
                            format!("airmon-ng check kill did not succeed: {tail}"),
                            false,
                        );
                    }
                    Err(e) => self.explain_failure("monitor", &e.to_string()),
                }
            }
            match std::process::Command::new("airmon-ng").args(["start", &iface]).output() {
                Ok(o) => {
                    let text = format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                    if o.status.success() {
                        let parsed = crate::parse::parse_airmon_start(&text).unwrap_or(iface.clone());
                        // airmon-ng's exit status is not evidence that the
                        // interface is there. Ask the system, and report what
                        // it says rather than the name we hoped for.
                        let state = crate::probe::interface_state(&parsed);
                        if state.is_monitor() {
                            self.log("monitor", format!("airmon-ng start {iface} -> {parsed} (verified: monitor)"), true);
                            self.mon = Some(parsed);
                        } else {
                            self.mon = None;
                            let tail: String =
                                text.lines().rev().take(2).collect::<Vec<_>>().join(" | ");
                            let why = format!(
                                "airmon-ng reported success but {parsed} {}: monitor mode is not on. airmon-ng said: {tail}",
                                state.label()
                            );
                            self.explain_failure("monitor", &why);
                        }
                    } else {
                        let tail: String = text.lines().rev().take(2).collect::<Vec<_>>().join(" | ");
                        self.explain_failure("monitor", &tail);
                    }
                }
                Err(e) => self.explain_failure("monitor", &e.to_string()),
            }
        } else {
            self.mon = Some(mon.clone());
            self.log("monitor", format!("(simulated) monitor interface {mon}"), true);
        }
        safety::arm(safety::Restore {
            mon: self.mon.clone(),
            iface: self.iface.clone(),
            nm_released: self.nm_released,
            simulated: self.simulated(),
            log: Some(self.session.log_path()),
        });
    }

    pub fn disable_monitor(&mut self) {
        if let Some(mon) = self.mon.clone() {
            let simulated = self.simulated();
            if simulated {
                self.log("monitor", format!("(simulated) airmon-ng stop {mon}"), true);
            } else {
                // airmon-ng's exit status is not the claim. Ask the system what
                // the interface is now, and say that instead of "stopped".
                let out = std::process::Command::new("airmon-ng").args(["stop", &mon]).output();
                let tail = match &out {
                    Ok(o) => format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    ),
                    Err(e) => e.to_string(),
                };
                let after = crate::probe::interface_state(&mon);
                let (message, ok) = handback_message(&mon, &after, &tail);
                self.log("monitor", message, ok);
            }
            if self.nm_released {
                if let Some(iface) = self.iface.clone() {
                    if !simulated {
                        let out = std::process::Command::new("nmcli")
                            .args(["device", "set", &iface, "managed", "yes"])
                            .output();
                        let ok = matches!(&out, Ok(o) if o.status.success());
                        self.log(
                            "network-manager",
                            if ok {
                                format!("nmcli reports {iface} handed back to NetworkManager")
                            } else {
                                format!("nmcli could not hand {iface} back: run sudo nmcli device set {iface} managed yes")
                            },
                            ok,
                        );
                    } else {
                        self.log("network-manager", format!("(simulated) {iface} handed back"), true);
                    }
                    self.nm_released = false;
                }
            }
        }
        self.mon = None;
        self.restored = true;
        safety::disarm();
    }

    pub fn start_scan(&mut self) {
        let iface = match self.mon.clone().or_else(|| self.iface.clone()) {
            Some(i) => i,
            None => {
                self.message = Some("pick an adapter and turn monitor mode on first".to_string());
                return;
            }
        };
        if !self.simulated() {
            let state = crate::probe::interface_state(&iface);
            if state == crate::probe::InterfaceState::Missing {
                let plain = format!(
                    "{iface} does not exist on this machine, so the scan did not start: press m to put the adapter in monitor mode again, then scan"
                );
                self.log("scan", plain.clone(), false);
                self.message = Some(plain);
                return;
            }
            if self.mon.is_none() || !state.is_monitor() {
                let plain = format!(
                    "{iface} is {} and not in monitor mode, so the scan did not start: press m, then scan",
                    state.label()
                );
                self.log("scan", plain.clone(), false);
                self.message = Some(plain);
                return;
            }
        }
        let dir = self.session.dir.clone();
        match self.engine.start_scan(&iface, None, &dir) {
            Ok(()) => {
                self.scanning = true;
                self.log("scan", format!("scan started on {iface}"), true);
            }
            Err(e) => {
                self.scanning = false;
                self.log("scan", format!("could not start: {e}"), false);
                self.message = Some(e);
            }
        }
    }

    pub fn stop_scan(&mut self) {
        if self.scanning {
            self.engine.stop_scan();
            self.scanning = false;
            self.log("scan", format!("stopped after {} networks", self.aps.len()), true);
        }
    }

    pub fn lock_target(&mut self, index: usize) {
        if let Some(ap) = self.aps.get(index).cloned() {
            self.log(
                "target",
                format!("{} {} channel {} {}", ap.ssid, ap.bssid, ap.channel, ap.encryption()),
                true,
            );
            self.target = Some(ap);
            self.ent.armed_for = None;
            self.ent.note = None;
            self.portal_armed = None;
            self.wpa3_mode = None;
            self.wpa3_note = None;
            self.stop_scan();
            self.message = Some("target locked, channel set".to_string());
        }
    }

    /// The locked client pass. airodump-ng hops channels by default, so a
    /// station only shows up in the instant a hop lands on its access point's
    /// channel: the wide scan's station table reads empty for a phone that is
    /// plainly connected. Ten seconds on one channel and one BSSID is the pass
    /// that can be believed.
    pub fn begin_client_check(&mut self) {
        let target = match self.target.clone() {
            Some(t) => t,
            None => return,
        };
        let iface = match self.mon.clone().or_else(|| self.iface.clone()) {
            Some(i) => i,
            None => return,
        };
        self.stop_scan();
        for note in self.engine.free_radio(&iface) {
            self.log("capture", note, true);
        }
        let dir = self.session.dir.clone();
        match self.engine.start_scan_target(&iface, target.channel, &target.bssid, &dir) {
            Ok(()) => {
                self.client_check = Some(std::time::Instant::now());
                self.log(
                    "capture",
                    format!(
                        "client check: locking the radio on channel {} against {} for 10s, because a hopping scan cannot see a client",
                        target.channel, target.bssid
                    ),
                    true,
                );
                self.message = Some(format!(
                    "checking for a client on channel {} with the radio locked",
                    target.channel
                ));
            }
            Err(e) => {
                self.log("capture", format!("client check could not start: {e}"), false);
                self.client_check_done = true;
                self.client_check_note = Some(format!("the locked pass could not start: {e}"));
            }
        }
    }

    /// Called every tick: reads the locked scan while it runs, and says what it
    /// found when the window ends.
    pub fn poll_client_check(&mut self) {
        let Some(started) = self.client_check else { return };
        if let Some(why) = self.engine.scan_exit() {
            self.client_check = None;
            self.client_check_done = true;
            let note = format!("the locked pass died: {why}");
            self.log("capture", note.clone(), false);
            self.client_check_note = Some(note);
            return;
        }
        let _ = self.engine.poll_scan();
        if started.elapsed() < std::time::Duration::from_secs(10) {
            return;
        }
        let clients = self.engine.clients().len();
        self.engine.stop_scan();
        self.client_check = None;
        self.client_check_done = true;
        let note = format!(
            "client check: 10s with the radio locked on channel {} saw {} station(s)",
            self.target.as_ref().map(|t| t.channel).unwrap_or(0),
            clients
        );
        self.log("capture", note.clone(), clients > 0);
        self.client_check_note = Some(note.clone());
        self.auto.steps.push(note.clone());
        self.message = Some(note);
    }

    pub fn start_capture(&mut self) {
        let target = match self.target.clone() {
            Some(t) => t,
            None => {
                self.message = Some("pick a target first".to_string());
                return;
            }
        };
        let iface = match self.mon.clone().or_else(|| self.iface.clone()) {
            Some(i) => i,
            None => return,
        };
        let pmf = if self.simulated() {
            target.pmf
        } else {
            let scan_cap = self
                .engine
                .scan_file()
                .unwrap_or_else(|| self.session.path("scan/scan-01.csv"));
            let scan_cap = scan_cap.with_extension("cap");
            crate::capture::pmf(&scan_cap, &target.bssid).unwrap_or(Pmf::Unknown)
        };
        if !self.simulated() {
            // say it before spending three rounds, not after
            if !target.known_wpa() {
                let why = if target.known_open() {
                    format!(
                        "{} is open, so there is no handshake to capture: pick a WPA or WPA2 network",
                        target.ssid
                    )
                } else {
                    format!(
                        "no beacon was seen for {}, so its encryption is unknown: rescan and pick it again before capturing",
                        target.bssid
                    )
                };
                self.log("capture", why.clone(), false);
                self.message = Some(why);
                return;
            }
        }
        let client = self.best_client(&target.bssid);
        if client.is_none() && !self.simulated() {
            let elsewhere = self.clients_on_ssid(&target.ssid);
            if !elsewhere.is_empty() {
                let where_to = elsewhere
                    .iter()
                    .map(|(mac, bssid)| format!("{mac} on {bssid}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                self.log(
                    "capture",
                    format!(
                        "no client on {} ({}), but the scan sees {} on the same network name: that is a different radio of the same network, so pick that access point to capture from it",
                        target.bssid, target.ssid, where_to
                    ),
                    false,
                );
            }
        }
        if client.is_none() && !self.simulated() {
            self.log(
                "capture",
                format!(
                    "no client is visible for {}, so there is no four-way handshake to capture: press k for PMKID, which needs no client at all",
                    target.ssid
                ),
                false,
            );
        }
        // airodump-ng hops channels unless it is told one, and a hopping
        // capture is how a run records nothing on a network that is right in
        // front of it. The capture always gets -c, and a channel of 0 is not a
        // channel: that means the scan never read one, so it is not guessed.
        if !self.simulated() && target.channel == 0 {
            let why = format!(
                "the scan recorded no channel for {}, so the radio cannot be locked on it and a hopping capture records nothing: rescan and pick it again",
                target.ssid
            );
            self.log("capture", why.clone(), false);
            self.message = Some(why);
            return;
        }
        // the wide scan hops, so its station table is not evidence: one locked
        // pass on the target channel decides whether a client is really there
        if !self.simulated() && !self.client_check_done {
            if self.client_check.is_some() {
                self.message = Some(
                    "checking for a client with the radio locked on the target channel: the capture starts when that pass ends"
                        .to_string(),
                );
                return;
            }
            self.begin_client_check();
            return;
        }
        self.log(
            "capture",
            format!("{}; client {}", pmf.label(), client.clone().unwrap_or_else(|| "none visible".into())),
            true,
        );
        self.run.begin(pmf, client);
        // airodump-ng cannot run twice on one interface: the scan holds it, so
        // the capture's own airodump dies at once and records nothing. That is
        // what his "0 packets" was.
        if self.scanning {
            self.stop_scan();
            self.log(
                "capture",
                "stopped the scan first: one interface cannot be captured and scanned at once".to_string(),
                true,
            );
        }
        // anything else holding the radio records nothing and leaves the
        // capture alive with zero frames, which is the fault he saw
        if !self.simulated() {
            for note in self.engine.free_radio(&iface) {
                self.log("capture", note, true);
            }
        }
        let dir = self.session.dir.clone();
        match self.engine.start_capture(&iface, &target.bssid, target.channel, &dir) {
            Ok(()) => {
                self.capturing = true;
                if let Some(line) = self.engine.capture_cmdline() {
                    self.log("capture", format!("ran: {line}"), true);
                }
                self.log(
                    "capture",
                    format!(
                        "capturing {} on channel {} (radio locked, it cannot hop)",
                        target.ssid, target.channel
                    ),
                    true,
                );
            }
            Err(e) => {
                self.log("capture", format!("could not start: {e}"), false);
                self.message = Some(e);
            }
        }
    }

    pub fn stop_capture(&mut self) {
        if self.capturing {
            self.engine.stop_capture();
            self.capturing = false;
            self.log("capture", format!("stopped, {} handshake(s)", self.handshakes), true);
            self.run.reset();
        }
    }

    pub fn send_deauth(&mut self) {
        if self.passive_stop(crate::passive::Action::Deauth) {
            return;
        }
        // During a run the frames go to the run's target. Taking the row the
        // deauth screen happens to have highlighted is how a periodic round in
        // the wait window could knock a different network entirely, move the
        // card to its channel, and overwrite the target.
        let picked = self.aps.get(self.deauth_sel).cloned();
        let target = match App::deauth_target(self.target.as_ref(), picked.as_ref(), self.auto.running) {
            Ok(t) => t.clone(),
            Err(why) => {
                self.message = Some(why);
                return;
            }
        };
        if !self.auto.running {
            self.target = Some(target.clone());
        }
        let Some(iface) = self.monitor_for("deauth", "sending deauth frames") else {
            return;
        };
        // aireplay-ng exits 1 without sending when the card is not on the
        // target channel, so set it first and say whether that worked. Not while
        // a capture is running: airodump-ng holds the channel, and moving it
        // under the capture breaks the lock that keeps the capture on the target.
        if self.capturing && !self.simulated() {
            self.log(
                "deauth",
                format!(
                    "the capture holds {iface} on channel {}: the deauth goes out on that channel",
                    target.channel
                ),
                true,
            );
        }
        if !self.simulated() && self.may_set_channel() {
            match std::process::Command::new("iw")
                .args(["dev", &iface, "set", "channel", &target.channel.to_string()])
                .output()
            {
                Ok(o) if o.status.success() => {
                    self.log("deauth", format!("{iface} set to channel {}", target.channel), true)
                }
                Ok(o) => {
                    let why = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    self.log(
                        "deauth",
                        format!(
                            "could not set {iface} to channel {}: {}",
                            target.channel,
                            if why.is_empty() { "iw said nothing".to_string() } else { why }
                        ),
                        false,
                    );
                }
                Err(e) => self.explain_failure("deauth", &e.to_string()),
            }
        }
        self.log(
            "deauth",
            format!("{} frames at {} ({})", self.deauth_frames, target.bssid, target.ssid),
            true,
        );
        self.deauth_note = Some(format!("sending {} frames", self.deauth_frames));
        self.deauth_job = Some(self.engine.deauth(&iface, &target.bssid, &target.ssid, None, self.deauth_frames));
    }

    pub fn run_pmkid(&mut self) {
        if self.passive_stop(crate::passive::Action::Pmkid) {
            return;
        }
        let Some(iface) = self.monitor_for("pmkid", "the PMKID capture") else {
            return;
        };
        self.free_the_radio(&iface, "the PMKID capture");
        let dir = self.session.dir.clone();
        self.log("pmkid", format!("hcxdumptool on {iface}"), true);
        self.pmkid_note = Some("listening".to_string());
        let job = self.engine.pmkid(&iface, &dir);
        self.pmkid_job = Some(job);
    }

    pub fn run_wps(&mut self) {
        let Some(iface) = self.monitor_for("wps", "the WPS check") else {
            return;
        };
        self.free_the_radio(&iface, "the WPS check");
        self.log("wps", format!("wash on {iface}"), true);
        self.wps_job = Some(self.engine.wps(&iface));
    }

    // ---- the auto test -------------------------------------------------

    /// One pick, then the chain runs itself. The target comes from the scanned
    /// list, the same way the deauth screen picks one.
    /// A field is taking keys: `q` is a letter there, not a command.
    fn typing(&self) -> bool {
        self.pass_input.is_some()
            || self.export_input.is_some()
            || self.tools_pending.is_some()
            || self.install_all_pending.is_some()
            || self.builder.pending_set.is_some()
            || self.clone_pending
    }

    /// Everything a run owns, back to zero. A second run in one session used
    /// to inherit the first run's handshakes, report and PMKID verdict, which
    /// made it hang or report the previous network's result.
    fn reset_run_state(&mut self) {
        self.handshakes = 0;
        self.packets = 0;
        self.found = None;
        self.crack_note = None;
        self.crack_secs = 0.0;
        self.report_text.clear();
        self.report_path = None;
        self.pmkid_verified = false;
        self.pmkid_note = None;
        self.deauth_note = None;
        self.client_check = None;
        self.client_check_done = false;
        self.client_check_note = None;
        self.stations_seen = 0;
        self.wps_rows.clear();
        self.capture_zero_warned = None;
        self.auto.steps.clear();
        self.auto.wait_verdict = None;
        self.auto.no_frames_told = false;
    }

    pub fn auto_start(&mut self) {
        let ap = match self.aps.get(self.auto_sel).cloned() {
            Some(ap) => ap,
            None => {
                // Cold start: the auto run does the work it says it does
                // rather than sending the user to the manual steps first.
                if auto_need(self.aps.is_empty(), self.mon.is_some(), self.scanning)
                    == AutoNeed::Monitor
                {
                    self.log("auto", "cold start: putting the adapter in monitor mode".to_string(), true);
                    self.enable_monitor();
                    if self.mon.is_none() {
                        self.message = Some(
                            "auto could not put the adapter in monitor mode: the monitor screen says why"
                                .to_string(),
                        );
                        return;
                    }
                }
                if !self.scanning && self.aps.is_empty() {
                    self.log("auto", "cold start: scanning for networks".to_string(), true);
                    self.start_scan();
                }
                self.message = Some(
                    "auto is scanning: pick your network from the list, then enter and the rest runs on its own"
                        .to_string(),
                );
                return;
            }
        };
        if self.iface.is_none() {
            let pick = self.probe.recommended().map(|a| a.name.clone());
            if let Some(name) = pick {
                self.iface = Some(name);
            }
        }
        self.reset_run_state();
        self.target = Some(ap.clone());
        // The target is set here, so LockTarget is skipped and the scan would
        // keep hopping on the same radio while hcxdumptool tries to own it.
        if self.scanning {
            self.stop_scan();
            self.log(
                "auto",
                "stopped the scan before the run: one radio cannot scan and capture at once".to_string(),
                true,
            );
        }
        let baseline = self.auto_facts();
        self.auto.begin(&ap.ssid, &ap.bssid, baseline);
        self.auto_prompt = false;
        self.log("auto", format!("started on {} {}", ap.ssid, ap.bssid), true);

        // the strategy comes from evidence, and says why it chose what it chose
        let clients = self
            .engine
            .clients()
            .iter()
            .filter(|c| c.bssid.eq_ignore_ascii_case(&ap.bssid))
            .count();
        let card_24_only = self
            .probe
            .adapters
            .first()
            .and_then(|a| a.driver.as_deref())
            .and_then(crate::cards::lookup)
            .map(|card| card.bands.contains("2.4") && card.bands.contains("only"))
            .unwrap_or(false);
        let plan = crate::strategy::plan(&crate::strategy::Evidence {
            pmf: ap.pmf,
            clients,
            card_24_only,
        });
        self.auto_ask_deauth = plan.ask_deauth;
        self.log("auto", format!("strategy: {}", plan.reason), true);
        if plan.scan == crate::strategy::Band::Only24 {
            self.log("scan", "2.4 GHz only card: the scan is filtered to 2.4".to_string(), true);
        }
        self.message = Some(format!("auto test: {}", ap.ssid));
    }

    pub fn auto_facts_public(&self) -> Facts {
        self.auto_facts()
    }

    /// The one question in the chain, answered from the keyboard or from the
    /// headless self test.
    pub fn answer_deauth(&mut self, yes: bool) {
        self.auto_prompt = false;
        self.auto.deauth_asked = true;
        self.auto.deauth_ok = yes;
        if yes {
            self.send_deauth();
        } else {
            self.auto
                .steps
                .push("deauth: skipped, waiting for a natural reconnect".to_string());
        }
    }

    fn auto_facts(&self) -> Facts {
        Facts {
            monitor_on: self.mon.is_some(),
            client_checked: self.client_check_done || self.simulated(),
            restored: self.restored || self.mon.is_none(),
            clients: usize::from(self.best_client(&self.auto.bssid).is_some()),
            scanning: self.scanning,
            aps: self.aps.len(),
            target_locked: self.target.is_some(),
            capturing: self.capturing,
            handshakes: self.handshakes,
            cracked: self.crack_note.is_some() && self.crack_job.is_none(),
            reported: !self.report_text.is_empty(),
        }
    }

    fn auto_step(&mut self) {
        if !self.auto.running || self.auto_prompt {
            return;
        }
        let action: AutoAction = self.auto.next(&self.auto_facts());
        let label = action.label().to_string();
        let repeat_ok = !(action == AutoAction::RunWps && self.auto.wps_checking);
        if self.auto.steps.last() != Some(&label) && repeat_ok {
            self.auto.steps.push(label);
            if self.auto.steps.len() > 40 {
                self.auto.steps.remove(0);
            }
        }
        match action {
            AutoAction::Prepare => {
                if !self.auto.prepared {
                    let missing = self.probe.missing_count();
                    let mut installed = false;
                    if self.simulated() {
                        self.auto.steps.push("(simulated) preparation: nothing installed".to_string());
                    } else if missing > 0 {
                        self.log("auto", format!("preparation: {missing} tool(s) missing, installing"), true);
                        self.apt_update_with_retry();
                        // the set has to be filled before the install runs: the
                        // install takes it from here, and with it empty it did
                        // nothing while the step said the tools were installed
                        self.install_all_pending = Some(tools::missing_packages(&self.tools));
                        installed = self.install_all_now();
                        self.probe = crate::probe::Probe::run();
                    }
                    let queued = if self.simulated() {
                        0
                    } else {
                        let root = wordlist::shared_dir();
                        let missing_lists: Vec<&'static wordlist::Source> = wordlist::default_set()
                            .into_iter()
                            .filter(|l| !root.join(format!("downloads/{}.txt", l.id)).exists())
                            .collect();
                        if missing_lists.is_empty() {
                            0
                        } else {
                            self.log(
                                "auto",
                                format!("preparation: {} wordlist(s) missing, downloading", missing_lists.len()),
                                true,
                            );
                            self.builder.pending_set = Some(wordlist::fetch_plan(missing_lists));
                            self.download_pending_set()
                        }
                    };
                    for line in App::prepare_steps(installed, missing, self.probe.missing_count(), queued) {
                        self.auto.steps.push(line);
                    }
                    self.auto.prepared = true;
                }
            }
            AutoAction::EnableMonitor => {
                if self.mon.is_none() {
                    self.enable_monitor();
                    if self.mon.is_none() {
                        self.auto.stop_with("monitor mode did not come on");
                    }
                }
            }
            AutoAction::StartScan => {
                self.start_scan();
                if !self.scanning {
                    self.auto.stop_with("the scan would not start");
                }
            }
            AutoAction::WaitScan => {}
            AutoAction::LockTarget => {
                let bssid = self.auto.bssid.clone();
                match self.aps.iter().position(|a| a.bssid == bssid) {
                    Some(index) => self.lock_target(index),
                    None => self.auto.stop_with("the network he picked is not in the scan any more"),
                }
            }
            AutoAction::RunPmkid => {
                // PMKID first: no client needed, nothing sent at the network.
                if self.simulated() {
                    // nothing is captured in a simulated run, so the stage
                    // reports at once instead of waiting on a job
                    if !self.auto.pmkid_done {
                        self.auto.pmkid_done = true;
                        self.auto.pmkid_found = false;
                        self.auto.steps.push(
                            "(simulated) PMKID: nothing found, so the capture follows".to_string(),
                        );
                    }
                } else if self.pmkid_job.is_none() && !self.auto.pmkid_done {
                    self.run_pmkid();
                    if self.pmkid_job.is_none() {
                        self.auto.pmkid_done = true;
                        self.auto.pmkid_found = false;
                        self.log(
                            "auto",
                            "PMKID could not be started; going on with what the evidence allows"
                                .to_string(),
                            false,
                        );
                    }
                }
            }
            AutoAction::CheckClient => {
                if !self.client_check_done {
                    if self.client_check.is_none() {
                        self.begin_client_check();
                    }
                    if self.client_check.is_none() && !self.client_check_done {
                        self.auto.stop_with("the locked client check would not start");
                    }
                }
            }
            AutoAction::StartCapture => {
                self.start_capture();
                // the client pass runs inside start_capture, so a capture that
                // has not started yet is not a failure while it is going on
                if !self.capturing && self.client_check.is_none() && self.client_check_done {
                    self.auto.stop_with("the capture would not start");
                }
            }
            AutoAction::AskDeauth => {
                if !self.auto_ask_deauth {
                    // the strategy decided frames would not help
                    self.auto.deauth_asked = true;
                    self.auto.deauth_ok = false;
                    self.log(
                        "auto",
                        "no deauth: the strategy says frames would not help here".to_string(),
                        true,
                    );
                } else if self.passive {
                    // nothing is transmitted, so there is no question to ask
                    self.auto.deauth_asked = true;
                    self.auto.deauth_ok = false;
                    self.log(
                        "passive",
                        "no deauth frames sent: waiting for a natural reconnect".to_string(),
                        true,
                    );
                } else if self.ask_before_deauth {
                    self.auto_prompt = true;
                } else {
                    // hands-off: the strategy decided frames are worth sending,
                    // so they go, and the log says so with the reason
                    self.log(
                        "auto",
                        "sending the frames without asking: the strategy decided, and ask-before-deauth is off".to_string(),
                        true,
                    );
                    self.answer_deauth(true);
                }
            }
            AutoAction::WaitCapture => {
                // a capture that died leaves a window that can only come to
                // nothing: say what airodump-ng said and stop waiting
                if !self.simulated() {
                    if let Some(why) = self.engine.capture_exit() {
                        let why = self.with_manager_hint(why);
                        self.capturing = false;
                        self.log("capture", format!("failed: {why}"), false);
                        self.message = Some(why.clone());
                        self.auto.steps.push(format!("handshake: the capture process died: {why}"));
                        self.auto.stop_with("the capture process died before the window ended");
                        return;
                    }
                }
                // the real clock, not a per-tick counter
                self.auto.wait_elapsed();
                // A handshake exists only at the moment a client associates, so
                // the capture has to be running while that happens, and he has
                // to be told to make it happen.
                if !self.auto.told_to_reconnect {
                    self.auto.told_to_reconnect = true;
                    self.log(
                        "auto",
                        "the capture is running: reconnect a device to this network now, that is when the handshake happens".to_string(),
                        true,
                    );
                    self.message = Some(
                        "capture running: reconnect a device to the network now to make the handshake"
                            .to_string(),
                    );
                }
                // a client is visible: keep knocking so it re-associates inside
                // the window, whatever the strategy's first choice was
                let secs = self.auto.waited.as_secs();
                if secs > 0 && secs % 30 == 0 && self.auto.last_deauth_round != Some(secs) {
                    self.auto.last_deauth_round = Some(secs);
                    self.send_deauth();
                }
                // show the window, so a person can act inside it, and the
                // frames recorded so far, read from the capture file itself
                let left = 120u64.saturating_sub(secs);
                let (frames, _) = self.engine.poll_capture();
                self.message = Some(format!(
                    "capture running: reconnect a device now. waiting {secs}s of 120s, {left}s left, {frames} frame(s) recorded"
                ));
                // an empty capture is diagnosable before the window ends: say
                // what the radio is doing and what airodump-ng itself said
                if secs >= 15 && self.auto.no_frames_told == false && !self.simulated() {
                    let (packets, _) = self.engine.poll_capture();
                    if packets == 0 {
                        self.auto.no_frames_told = true;
                        let iface = self.engine.capture_iface().unwrap_or_default();
                        let words = self
                            .engine
                            .capture_words()
                            .unwrap_or_else(|| "it has printed nothing".to_string());
                        let line = format!(
                            "capture: 0 packets after 15s on {iface} (channel {}); airodump-ng itself says: {words}",
                            self.target.as_ref().map(|t| t.channel).unwrap_or(0)
                        );
                        self.log("capture", line.clone(), false);
                        self.auto.steps.push(line);
                    }
                }
                // zero frames and no EAPOL are different faults; say which
                if secs >= 120 && self.auto.wait_verdict.is_none() {
                    let (packets, _) = self.engine.poll_capture();
                    let verdict = if packets == 0 {
                        let command = self
                            .engine
                            .capture_cmdline()
                            .unwrap_or_else(|| "airodump-ng (its command line was not recorded)".to_string());
                        format!(
                            "the capture recorded no frames at all during the wait: the adapter was not capturing. it ran: {command}"
                        )
                    } else {
                        format!("the capture recorded {packets} packets and no EAPOL in them: the client did not re-associate inside the window")
                    };
                    self.auto.steps.push(format!("handshake: {verdict}"));
                    self.log("auto", verdict.clone(), false);
                    self.auto.wait_verdict = Some(verdict);
                }
            }
            AutoAction::RunWps => {
                // the window never opened: say which of the two it was, so the
                // missing countdown is never a guess
                if !self.auto.skip_told && self.auto.wait_started.is_none() && !self.simulated() {
                    self.auto.skip_told = true;
                    let clients = self
                        .engine
                        .clients()
                        .iter()
                        .filter(|c| c.bssid.eq_ignore_ascii_case(&self.auto.bssid))
                        .count();
                    let channel = self.target.as_ref().map(|t| t.channel).unwrap_or(0);
                    let line = if clients == 0 {
                        format!(
                            "handshake: the locked check on channel {channel} saw no client, so there was nothing to wait for and the two-minute window did not open"
                        )
                    } else {
                        format!(
                            "handshake: the window was skipped with {clients} client(s) visible on channel {channel}"
                        )
                    };
                    self.log("auto", line.clone(), false);
                    self.auto.steps.push(line);
                }
                if !self.auto.wps_done {
                    // The scan does not carry a WPS flag, so the stage asks the
                    // access point itself with wash and decides on that answer.
                    let known = self
                        .wps_rows
                        .iter()
                        .any(|r| r.bssid.eq_ignore_ascii_case(&self.auto.bssid));
                    if known {
                        self.auto.steps
                            .push("WPS: the check found this access point offering WPS".to_string());
                        self.auto.wps_done = true;
                        self.auto.wps_found = false;
                    } else if self.simulated() {
                        self.auto.steps.push(
                            "(simulated) WPS: the check needs a radio, so this leg is skipped in a simulated run"
                                .to_string(),
                        );
                        self.auto.wps_done = true;
                        self.auto.wps_found = false;
                    } else if self.auto.wps_checked {
                        self.auto.wps_done = true;
                        self.auto.wps_found = false;
                        self.auto.steps.push(
                            "WPS: skipped, the check found the access point does not offer WPS"
                                .to_string(),
                        );
                    } else if !self.auto.wps_checking && self.wps_job.is_none() {
                        self.log("auto", "WPS: checking the target with wash".to_string(), true);
                        self.auto.steps.push(
                            "WPS: checking whether the access point offers it (wash)".to_string(),
                        );
                        self.run_wps();
                        self.auto.wps_checking = true;
                    }
                }
            }
            AutoAction::RunWordlist => {
                // only start it once: the chain asks again every tick until the
                // job reports back, and a second start would throw the first away
                if self.crack_job.is_none() && self.crack_note.is_none() {
                    self.run_crack();
                    if self.crack_job.is_none() {
                        self.auto.stop_with("no wordlist to run");
                    }
                }
            }
            AutoAction::WriteReport => {
                if !self.report_text.is_empty() {
                    return;
                }
                self.write_report();
                if self.report_text.is_empty() {
                    self.auto.stop_with("the report could not be written");
                    return;
                }
                // the run is finished only once the adapter is back and the
                // report exists, and both have happened by now
                let facts = self.auto_facts();
                let handshakes_now = facts.handshakes.saturating_sub(self.auto.baseline.handshakes);
                if facts.restored {
                    self.auto.finish();
                    self.log(
                        "auto",
                        format!(
                            "finished: adapter restored, report written, {handshakes_now} handshake(s) captured in this run"
                        ),
                        true,
                    );
                    if handshakes_now == 0 {
                        self.auto.steps.push(
                            "handshake: none captured in this run; the report says what that means"
                                .to_string(),
                        );
                        self.message = Some(
                            "auto finished: no handshake this run, report written, adapter back in managed mode"
                                .to_string(),
                        );
                    } else {
                        self.message =
                            Some("auto finished, adapter back in managed mode".to_string());
                    }
                }
            }
            AutoAction::Restore => {
                // Hand the adapter back first: the report is written after this
                // and has to be able to say the adapter is out of monitor mode.
                self.stop_capture();
                if self.mon.is_some() {
                    self.disable_monitor();
                }
                self.restored = self.mon.is_none();
                self.log(
                    "auto",
                    format!(
                        "adapter handed back: monitor mode {}",
                        if self.restored { "off" } else { "still on" }
                    ),
                    self.restored,
                );
                if self.auto.steps.last().map(|s| s.as_str()) != Some("hand the adapter back") {
                    self.auto.steps.push("hand the adapter back".to_string());
                }
            }
            AutoAction::Done => {
                // "finished" is a claim about this run, and it is checked here,
                // after both the restore and the report have had their turn.
                let facts = self.auto_facts();
                let reported_now = facts.reported && !self.auto.baseline.reported;
                if !reported_now {
                    self.auto.stop_with("the run ended without a report written in it");
                    self.log("auto", "stopped: the run ended without a report written in it", false);
                    self.message =
                        Some("auto stopped: the run ended without a report written in it".into());
                }
            }
        }
    }

    // ---- the paths beyond the handshake --------------------------------

    /// PixieDust first, PIN as the fallback, against one row of the wash list.
    pub fn wps_attack(&mut self, mode: WpsMode) {
        if self.passive_stop(crate::passive::Action::WpsAttack) {
            return;
        }
        if self.wps_attack_job.is_some() {
            return;
        }
        let row = match self.wps_rows.get(self.wps_sel).cloned() {
            Some(row) => row,
            None => {
                self.message = Some("run the check first: the access point comes from the wash list".to_string());
                return;
            }
        };
        let Some(iface) = self.monitor_for("wps", "the WPS attack") else {
            return;
        };
        // The channel comes from the wash row that was picked: wash prints it,
        // and it is the channel the access point was actually heard on. Guessing
        // 6 when it was not in the scan list sent reaver to the wrong channel,
        // and the empty result read as "WPS is not exploitable".
        let channel = if row.channel > 0 {
            row.channel
        } else {
            match self.aps.iter().find(|a| a.bssid.eq_ignore_ascii_case(&row.bssid)) {
                Some(a) => a.channel,
                None => {
                    let why = format!(
                        "the channel {} was heard on is not known, so nothing was sent: run the wash check again",
                        row.bssid
                    );
                    self.log("wps", why.clone(), false);
                    self.message = Some(why);
                    return;
                }
            }
        };
        self.wps_attempt = WpsAttempt { mode: Some(mode), locked: row.locked, ..Default::default() };
        self.log(
            "wps",
            format!("{} against {} ({})", mode.label(), row.bssid, row.ssid),
            true,
        );
        self.wps_attack_job = Some(self.engine.wps_attack(&iface, &row.bssid, channel, mode));
    }

    /// The RSN element out of the scan capture, which is what separates WPA3
    /// from WPA2 and SAE-only from a transition mode.
    pub fn read_wpa3(&mut self) {
        let target = match self.target.clone() {
            Some(t) => t,
            None => {
                self.message = Some("pick a target first".to_string());
                return;
            }
        };
        let mode = if self.simulated() {
            Wpa3Mode::of(&target)
        } else {
            let cap = self
                .engine
                .scan_file()
                .unwrap_or_else(|| self.session.path("scan/scan-01.csv"))
                .with_extension("cap");
            match crate::capture::rsn(&cap, &target.bssid) {
                Ok(Some(rsn)) => {
                    let mut ap = target.clone();
                    ap.rsn = rsn;
                    Wpa3Mode::of(&ap)
                }
                Ok(None) => Wpa3Mode::of(&target),
                Err(e) => {
                    self.message = Some(e);
                    Wpa3Mode::of(&target)
                }
            }
        };
        self.log(
            "wpa3",
            format!("{} on channel {}: {}", target.ssid, target.channel, mode.label()),
            mode != Wpa3Mode::Unknown,
        );
        self.wpa3_mode = Some(mode);
        self.wpa3_note = Some(mode.means().to_string());
    }

    pub fn start_wep(&mut self) {
        if self.passive_stop(crate::passive::Action::Wep) {
            return;
        }
        if self.wep_running {
            return;
        }
        let target = match self.target.clone() {
            Some(t) => t,
            None => {
                self.message = Some("pick a target first".to_string());
                return;
            }
        };
        if !target.encryption().to_ascii_uppercase().contains("WEP") {
            self.message = Some("this target is not WEP: that path is only for old access points".to_string());
            return;
        }
        let iface = match self.mon.clone().or_else(|| self.iface.clone()) {
            Some(i) => i,
            None => {
                self.message = Some("turn monitor mode on first".to_string());
                return;
            }
        };
        let dir = self.session.dir.clone();
        match self.engine.start_wep(&iface, &target.bssid, target.channel, &dir) {
            Ok(()) => {
                self.wep_running = true;
                self.wep_phase = Some("starting".to_string());
                self.wep_ivs = 0;
                self.wep_key = None;
                self.wep_note = None;
                self.log(
                    "wep",
                    format!("{} {} channel {}", target.ssid, target.bssid, target.channel),
                    true,
                );
            }
            Err(e) => {
                self.log("wep", format!("could not start: {e}"), false);
                self.message = Some(e);
            }
        }
    }

    pub fn stop_wep(&mut self) {
        if self.wep_running {
            self.engine.stop_wep();
            self.wep_running = false;
            self.log("wep", "stopped by hand", true);
        }
    }

    /// The typed name has to match the target. Nothing is written and nothing
    /// starts until it does.
    pub fn ent_arm(&mut self) {
        let target = match self.target.clone() {
            Some(t) => t,
            None => {
                self.message = Some("pick a target first".to_string());
                return;
            }
        };
        if enterprise::confirmation_ok(&self.ent.confirm.buf, &target.ssid) {
            self.ent.armed_for = Some(target.ssid.clone());
            self.ent.confirm.clear();
            self.ent.note = Some(format!("armed for {} only, this run only", target.ssid));
            self.log("enterprise", format!("armed for {}", target.ssid), true);
        } else {
            self.ent.note = Some("the name typed is not the target: nothing was armed".to_string());
            self.ent.confirm.clear();
        }
    }

    pub fn ent_start(&mut self) {
        if self.passive_stop(crate::passive::Action::EnterpriseTwin) {
            return;
        }
        let target = match self.target.clone() {
            Some(t) => t,
            None => return,
        };
        if self.ent.armed_for.as_deref() != Some(target.ssid.as_str()) {
            self.message = Some("type the ssid back first: this one stays off until it is confirmed".to_string());
            return;
        }
        let iface = self.mon.clone().or_else(|| self.iface.clone()).unwrap_or_default();
        let conf = enterprise::Config::new(&target.ssid, target.channel, &iface);
        let body = match std::fs::read_to_string("/etc/hostapd-wpe/hostapd-wpe.conf") {
            Ok(packaged) => enterprise::rewrite(&packaged, &conf),
            Err(_) => enterprise::template(&conf),
        };
        let slug: String = target
            .ssid
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let rel = format!("enterprise/hostapd-wpe-{slug}.conf");
        match self.session.write_text(&rel, &body) {
            Ok(path) => {
                self.log(
                    "enterprise",
                    format!("twin of {} on channel {} ({})", target.ssid, target.channel, iface),
                    true,
                );
                match self.engine.start_enterprise(&path) {
                    Ok(()) => {
                        self.ent.running = true;
                        self.ent.conf = Some(path);
                        self.ent.note = Some("twin up: waiting for a client to ask for EAP".to_string());
                    }
                    Err(e) => {
                        self.ent.note = Some(e.clone());
                        self.message = Some(e);
                    }
                }
            }
            Err(e) => {
                self.ent.note = Some(e.to_string());
                self.message = Some(e.to_string());
            }
        }
    }

    pub fn ent_stop(&mut self) {
        if self.ent.running {
            self.engine.stop_enterprise();
            self.ent.running = false;
            self.ent.note = Some("twin stopped".to_string());
            self.log("enterprise", "twin stopped", true);
        }
    }

    pub fn ent_crack(&mut self) {
        if self.ent.crack_job.is_some() {
            return;
        }
        let capture = match self.ent.captures.last().cloned() {
            Some(c) => c,
            None => {
                self.ent.note = Some("no mschapv2 exchange captured yet".to_string());
                return;
            }
        };
        let list = match self.lists.get(self.list_sel) {
            Some(l) => l.clone(),
            None => return,
        };
        self.log(
            "enterprise",
            format!("asleap on {} with {}", capture.username, list.label),
            true,
        );
        self.ent.note = Some(format!("asleap: {} against {}", capture.username, list.label));
        self.ent.crack_job = Some(self.engine.asleap(&capture, &list.path));
    }

    /// The awareness test stays off until the target's name is typed back,
    /// the same gate as the enterprise twin.
    pub fn portal_arm(&mut self) {
        let target = match self.target.clone() {
            Some(t) => t,
            None => {
                self.message = Some("pick a target first".to_string());
                return;
            }
        };
        if enterprise::confirmation_ok(&self.portal_confirm.buf, &target.ssid) {
            self.portal_armed = Some(target.ssid.clone());
            self.portal_confirm.clear();
            self.portal_note = Some(format!("armed for {} only, this run only", target.ssid));
            self.log("portal", format!("awareness test armed for {}", target.ssid), true);
        } else {
            self.portal_note = Some("the name typed is not the target: nothing was armed".to_string());
            self.portal_confirm.clear();
        }
    }

    pub fn portal_start(&mut self) {
        if self.passive_stop(crate::passive::Action::PortalPage) {
            return;
        }
        let target = match self.target.clone() {
            Some(t) => t,
            None => return,
        };
        if self.portal_armed.as_deref() != Some(target.ssid.as_str()) {
            self.message = Some("type the ssid back first: this one stays off until it is confirmed".to_string());
            return;
        }
        let iface = self.mon.clone().or_else(|| self.iface.clone()).unwrap_or_default();
        let dir = self.session.dir.clone();
        self.log(
            "portal",
            format!("lookalike of {} on channel {}, page on port 80", target.ssid, target.channel),
            true,
        );
        match self.engine.start_portal(&target.ssid, target.channel, &iface, &dir) {
            Ok(()) => {
                self.portal_running = true;
                self.portal_hits.clear();
                self.portal_note = Some("lookalike up: the page counts who reaches it".to_string());
            }
            Err(e) => {
                self.portal_note = Some(e.clone());
                self.message = Some(e);
            }
        }
    }

    pub fn portal_stop(&mut self) {
        if self.portal_running {
            self.engine.stop_portal();
            self.portal_running = false;
            let (devices, submissions) = crate::portal::tally(&self.portal_hits);
            self.portal_note = Some(format!(
                "stopped: {devices} device(s) reached the page, {submissions} typed something"
            ));
            self.log("portal", format!("stopped: {devices} device(s), {submissions} submission(s)"), true);
        }
    }

    /// Detection only: lookalike names, an open twin of a secured network, and
    /// one unauthenticated GET to this machine's own gateway to see whether it
    /// answers with a login page.
    pub fn run_rogue(&mut self) {
        let mut known: Vec<String> = Vec::new();
        if let Some(snapshot) = baseline::load() {
            for row in snapshot.aps {
                if !row.ssid.is_empty() && !known.contains(&row.ssid) {
                    known.push(row.ssid);
                }
            }
        }
        for ap in &self.aps {
            if !ap.ssid.is_empty() && !known.contains(&ap.ssid) {
                known.push(ap.ssid.clone());
            }
        }
        let found = crate::attacks::rogues(&self.aps, &known);
        for rogue in &found {
            self.log(
                "rogue",
                rogue.what.clone(),
                rogue.severity != crate::attacks::Severity::High,
            );
        }
        self.rogue_note = Some(format!("{} finding(s) in the scan", found.len()));
        self.rogue = found;
        let portal = if self.simulated() {
            Some("the gateway at 192.168.1.1 answers HTTP with a login page (status 302, redirect to http://192.168.1.1/login.html) (simulated)".to_string())
        } else {
            match crate::attacks::default_gateway() {
                Some(gateway) => match crate::attacks::portal_probe(&gateway) {
                    Ok(portal) => Some(portal.summary()),
                    Err(e) => Some(e),
                },
                None => Some("no default gateway: the portal check needs a network this machine is on".to_string()),
            }
        };
        if let Some(note) = &portal {
            self.log("rogue", format!("portal check: {note}"), true);
        }
        self.rogue_portal = portal;
    }

    pub fn add_generated_list(&mut self) {
        let ssid = self.target.as_ref().map(|t| t.ssid.clone()).unwrap_or_default();
        if ssid.is_empty() {
            self.message = Some("pick a target first".to_string());
            return;
        }
        let profile = self.builder.profile;
        let words = wordlist::generate_from_ssid(&ssid, profile);
        let path = wordlist::shared_dir().join(format!("targeted-{ssid}.txt"));
        let body = words.join("\n");
        match std::fs::write(&path, &body) {
            Ok(()) => {
                self.log("wordlist", format!("targeted list for {ssid}: {} entries", words.len()), true);
                self.lists.push(ListEntry {
                    label: format!("targeted {ssid} ({} / {})", words.len(), profile.label()),
                    path: path.clone(),
                    entries: words.len(),
                    origin: "generated".to_string(),
                });
                self.list_sel = self.lists.len() - 1;
            }
            Err(e) => self.message = Some(e.to_string()),
        }
    }

    pub fn run_crack(&mut self) {
        let target = match self.target.clone() {
            Some(t) => t,
            None => {
                self.message = Some("pick a target first".to_string());
                return;
            }
        };
        let list = match self.lists.get(self.list_sel) {
            Some(l) => l.clone(),
            None => return,
        };
        // A PMKID is a 22000 hash, not a capture: aircrack-ng cannot read it,
        // and the old code pointed aircrack-ng at handshake-01.cap, which does
        // not exist on that path at all.
        let pmkid_file = self.session.path("captures/pmkid.22000");
        let use_pmkid = self.pmkid_verified && pmkid_file.exists() && self.handshakes == 0;
        if self.handshakes == 0 && !use_pmkid {
            self.message = Some(
                "no handshake and no PMKID to run the list against: capture one first".to_string(),
            );
            return;
        }
        self.found = None;
        self.crack_secs = 0.0;
        self.crack_note = Some("running".to_string());
        if use_pmkid {
            self.log(
                "crack",
                format!(
                    "{} ({} entries) against the PMKID with hashcat -m 22000",
                    list.label, list.entries
                ),
                true,
            );
            let dir = self.session.dir.clone();
            self.crack_job = Some(self.engine.crack_hashcat(&pmkid_file, &list.path, &dir));
        } else {
            let cap = self.capture_cap();
            self.log(
                "crack",
                format!("{} ({} entries) against {}", list.label, list.entries, target.ssid),
                true,
            );
            self.crack_job = Some(self.engine.crack(&cap, &target.bssid, &list.path));
        }
    }

    /// What 'y' puts on the clipboard for the screen he is on: the recovered
    /// passphrase, the hashcat line, the BSSID of the network he picked, or the
    /// report itself. None means this screen has no result yet.
    /// A failure, said in plain words with the next step attached. Used at
    /// every place a command's error would otherwise go straight to the screen.
    fn explain_failure(&mut self, step: &str, detail: &str) {
        match crate::trouble::explain(step, detail) {
            Some(trouble) => {
                let line = trouble.line();
                self.log(step, line.clone(), false);
                self.message = Some(line);
            }
            None => {
                self.log(step, format!("failed: {detail}"), false);
                self.message = Some(format!("{step} failed: {detail}"));
            }
        }
    }

    /// True when passive mode stopped this action; the message is already set.
    fn passive_stop(&mut self, action: crate::passive::Action) -> bool {
        match crate::passive::refusal(self.passive, action) {
            Some(why) => {
                self.log("passive", why.clone(), false);
                self.message = Some(why);
                true
            }
            None => false,
        }
    }

    pub fn toggle_passive(&mut self) {
        self.passive = !self.passive;
        let note = if self.passive {
            for action in crate::passive::Action::ALL {
                self.log("passive", format!("blocked: {}", action.label()), true);
            }
            "passive mode on: nothing is transmitted until P is pressed again"
        } else {
            "passive mode off: the steps that send frames are allowed again"
        };
        self.log("passive", note.to_string(), true);
        self.message = Some(note.to_string());
    }

    pub fn copy_text(&self) -> Option<String> {
        let hashcat_line = || {
            let path = self.session.path("captures/handshake.22000");
            std::fs::read_to_string(path)
                .ok()
                .and_then(|text| text.lines().find(|l| l.starts_with("WPA*")).map(|l| l.trim().to_string()))
        };
        match self.screen {
            Screen::Wordlist => self.found.clone().or_else(hashcat_line),
            Screen::Capture | Screen::Pmkid => hashcat_line(),
            Screen::Scan | Screen::Target | Screen::Deauth => {
                self.target.as_ref().map(|ap| ap.bssid.clone())
            }
            Screen::Report => {
                if self.report_text.trim().is_empty() {
                    None
                } else {
                    Some(self.report_text.clone())
                }
            }
            _ => None,
        }
    }

    pub fn copy_result(&mut self) {
        let Some(text) = self.copy_text() else {
            self.message = Some("nothing to copy on this screen yet".to_string());
            return;
        };
        match crate::clipboard::copy(&text) {
            Ok(tool) => {
                self.log("clipboard", format!("copied with {tool}"), true);
                self.message = Some(format!("copied with {tool}"));
            }
            Err(why) => {
                self.log("clipboard", why.clone(), false);
                self.message = Some(why);
            }
        }
    }

    pub fn export_hashcat(&mut self) {
        let cap = self.capture_cap();
        let out = self.session.path("captures/handshake.22000");
        self.log("export", "hashcat 22000 export", true);
        self.export_note = Some("exporting".to_string());
        self.crack_job = Some(self.engine.export_hashcat(&cap, &out));
    }

    pub fn build_plan(&mut self) {
        if self.builder.job.is_some() {
            return;
        }
        let ssid = self.target.as_ref().map(|t| t.ssid.clone()).unwrap_or_default();
        let spec = self.builder.spec(ssid);
        let dir = wordlist::shared_dir();
        let slot = Arc::clone(&self.builder.slot);
        *slot.lock().unwrap() = None;
        self.builder.note = Some("counting".to_string());
        self.builder.job = Some(Job::spawn(move |_tx| {
            let outcome = wordlist::plan(&spec, &dir, |_| {});
            let text = match &outcome {
                Ok(p) => p.summary(),
                Err(e) => e.clone(),
            };
            *slot.lock().unwrap() = Some(outcome);
            Ok(text)
        }));
    }

    pub fn commit_plan(&mut self) {
        let plan = match self.builder.plan.take() {
            Some(p) => p,
            None => {
                self.builder.note = Some("compute the plan first".to_string());
                return;
            }
        };
        let path = wordlist::shared_dir().join("built.txt");
        match wordlist::commit(&plan, &path) {
            Ok(()) => {
                self.log("builder", format!("built {} entries -> {}", plan.entries, path.display()), true);
                self.lists.push(ListEntry {
                    label: format!("built list ({} entries)", plan.entries),
                    path: path.clone(),
                    entries: plan.entries,
                    origin: "builder".to_string(),
                });
                self.list_sel = self.lists.len() - 1;
                self.builder.built = Some(path);
                self.builder.note = Some(format!("built: {}", plan.summary()));
            }
            Err(e) => self.builder.note = Some(e),
        }
    }

    /// Ask once for a whole set: the real total size, the destinations, and
    /// nothing downloaded until Enter.
    pub fn ask_download_set(&mut self, everything: bool) {
        if self.builder.job.is_some() {
            return;
        }
        let sources = if everything {
            let mut all = wordlist::default_set();
            all.extend(wordlist::optional_set());
            all
        } else {
            wordlist::default_set()
        };
        let plan = wordlist::fetch_plan(sources);
        self.builder.note = Some(format!(
            "about to download {} into {} - enter to start, esc to cancel",
            plan.size_line(),
            wordlist::shared_dir().display()
        ));
        self.builder.pending_set = Some(plan);
    }

    /// Enter after the question: download each source in turn, keep going when
    /// one fails, and end with a line per source saying what it is.
    /// Returns how many sources were queued. Zero means nothing was started,
    /// and the caller may not say a wordlist was downloaded.
    pub fn download_pending_set(&mut self) -> usize {
        let Some(plan) = self.builder.pending_set.take() else { return 0 };
        if self.builder.job.is_some() {
            return 0;
        }
        // the builder reads dir/downloads/<id>.txt, so the download has to write
        // there: it used to write beside the folder and the files were never
        // found again
        let dir = wordlist::shared_dir().join("downloads");
        let _ = std::fs::create_dir_all(&dir);
        let sources: Vec<(&'static wordlist::Source, String)> = plan
            .sources
            .iter()
            .map(|s| (*s, format!("{}.txt", s.id)))
            .collect();
        let queued = sources.len();
        self.builder.note = Some(format!("downloading {}", plan.size_line()));
        self.builder.fetched.clear();
        self.builder.job = Some(Job::spawn(move |tx| {
            let mut summary: Vec<String> = Vec::new();
            for (source, file) in sources {
                let dest = dir.join(&file);
                let _ = tx.send(crate::engine::JobEvent::Line(format!("downloading {}", source.label)));
                // a file inside a repository is resolved at the pinned commit,
                // and skipped rather than substituted when it is not there
                let url = match &source.pinned {
                    Some(pin) => match wordlist::resolve_pinned(pin.repo, pin.dir, pin.file, pin.sha) {
                        Ok(url) => url,
                        Err(e) => {
                            summary.push(format!("{}: skipped - {e}", source.label));
                            continue;
                        }
                    },
                    None => source.url.to_string(),
                };
                // if the first route fails, try the other one and record which
                // route the bytes actually came from
                let mut attempts: Vec<(String, String)> = vec![(url.clone(), "primary".to_string())];
                if let Some(pin) = &source.pinned {
                    attempts.push((source.url.to_string(), "plain url".to_string()));
                    if let Ok(alt) = wordlist::resolve_pinned(pin.repo, pin.dir, pin.file, pin.sha) {
                        if alt != url {
                            attempts.push((alt, "pinned commit".to_string()));
                        }
                    }
                }
                let mut done: Option<(u64, String, String)> = None;
                for (try_url, how) in &attempts {
                    match wordlist::download_with_hash(try_url, &dest, source.bytes) {
                        Ok((size, hash)) => {
                            done = Some((size, hash, how.clone()));
                            break;
                        }
                        Err(_) => {}
                    }
                }
                if let Some((size, hash, how)) = done {
                    summary.push(format!("{}: {size} bytes via {how}, sha256 {hash}", source.label));
                    continue;
                }
                match wordlist::download_with_hash(&url, &dest, source.bytes) {
                    Ok((size, hash)) => summary.push(format!(
                        "{}: {} sha256 {} - {}",
                        source.label,
                        wordlist::human_bytes(size),
                        &hash[..hash.len().min(16)],
                        source.integrity.says()
                    )),
                    Err(e) => summary.push(format!("{}: failed - {e}", source.label)),
                }
            }
            Ok(summary.join("\n"))
        }));
        queued
    }

    pub fn refresh_sizes(&mut self) {
        if self.builder.job.is_some() {
            return;
        }
        self.builder.job = Some(Job::spawn(move |tx| {
            let mut parts = Vec::new();
            for src in wordlist::SOURCES {
                let size = wordlist::head_size(src.url);
                let _ = tx.send(crate::engine::JobEvent::Line(format!(
                    "{}|{}",
                    src.id,
                    size.map(|s| s.to_string()).unwrap_or_else(|| "?".to_string())
                )));
                parts.push(src.id);
            }
            Ok(format!("checked {} sources", parts.len()))
        }));
    }

    /// Take the path under the cursor. Quick and Full go straight to the auto
    /// screen with what that path needs turned on; Manual goes to the menu.
    pub fn choose_path(&mut self) {
        let Some(spec) = crate::paths::PATHS.get(self.path_sel) else { return };
        let installed = |tool: &str| self.tools.iter().any(|t| t.spec.bin == tool && t.present());
        match crate::paths::availability(spec, &installed) {
            crate::paths::Availability::Missing { tools, instead } => {
                let fallback = crate::paths::path(instead).map(|p| p.label).unwrap_or("Manual");
                let line = format!(
                    "{} needs {} which is not installed. choose {} instead, or press o then i to install everything missing",
                    spec.label,
                    tools.join(", "),
                    fallback
                );
                self.log("paths", line.clone(), false);
                self.message = Some(line);
            }
            crate::paths::Availability::Ready => {
                self.active_path = Some(spec.id);
                let engines = crate::paths::engine_line(spec);
                match spec.id {
                    "quick" => {
                        if !self.passive {
                            self.toggle_passive();
                        }
                        self.screen = Screen::Auto;
                        self.message = Some(format!("quick check: {} - pick a network and press enter", engines));
                    }
                    "full" => {
                        self.screen = Screen::Auto;
                        self.message = Some(format!("full audit: {} - pick a network and press enter", engines));
                    }
                    "manual" => {
                        self.screen = Screen::Menu;
                        self.message = Some("manual: every screen, in your own order".to_string());
                    }
                    _ => {
                        // the modern engines are not wired into the steps yet
                        let line = format!(
                            "{}: {} - those engines are not wired into the steps yet, so it would run on the aircrack-ng path. choose Full audit for the same result today",
                            spec.label, engines
                        );
                        self.log("paths", line.clone(), false);
                        self.message = Some(line);
                    }
                }
            }
        }
    }

    /// First press: print the whole apt command and ask once. Nothing runs yet.
    /// Clone-SecLists is a separate, explicit choice: 3.6 GB stated up front.
    pub fn ask_clone_seclists(&mut self) {
        if self.builder.job.is_some() {
            return;
        }
        self.builder.note = Some(format!(
            "about to clone SecLists at the pinned commit: about 3.6 GB into {} - enter starts it, esc cancels",
            wordlist::shared_dir().join("seclists").display()
        ));
        self.clone_pending = true;
    }

    pub fn clone_seclists_now(&mut self) {
        if !self.clone_pending {
            return;
        }
        self.clone_pending = false;
        if self.builder.job.is_some() {
            return;
        }
        let dir = wordlist::shared_dir().join("seclists");
        self.builder.note = Some("cloning SecLists, this takes a while".to_string());
        self.builder.job = Some(Job::spawn(move |tx| {
            let _ = tx.send(crate::engine::JobEvent::Line("git init, fetch one commit, checkout".to_string()));
            wordlist::clone_pinned(&dir, "https://github.com/danielmiessler/SecLists", "b4f3f3a96fb3")
        }));
    }

    pub fn ask_install_all(&mut self) {
        let packages = tools::missing_packages(&self.tools);
        let command = tools::batch_command(&packages);
        self.tools_note = Some(format!("{command} - enter runs it, esc cancels"));
        self.install_all_pending = Some(packages);
    }

    /// Enter after the question: one apt call for the set, then detection
    /// again, then a line per tool that is still missing.
    /// apt update, dropping a dead mirror and retrying with the rest. One bad
    /// source fails the whole update, and that is what he read as the tool
    /// being broken. Capped at three rounds so it cannot loop.
    fn apt_update_with_retry(&mut self) {
        for round in 1..=3 {
            let out = std::process::Command::new("apt-get").arg("update").output();
            let text = match &out {
                Ok(o) => format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
                Err(e) => {
                    self.log("prepare", format!("apt update could not run: {e}"), false);
                    return;
                }
            };
            if matches!(&out, Ok(o) if o.status.success()) {
                self.log("prepare", "apt update finished cleanly".to_string(), true);
                return;
            }
            let bad = tools::bad_mirrors(&text);
            if bad.is_empty() {
                self.log(
                    "prepare",
                    "apt update failed and no single source could be identified as the cause; going on with the tools that are installed".to_string(),
                    false,
                );
                return;
            }
            let changed = tools::disable_hosts(&bad);
            if changed.is_empty() {
                self.log(
                    "prepare",
                    format!(
                        "apt update failed on {} and the source line could not be commented out; going on with what is installed",
                        bad.join(", ")
                    ),
                    false,
                );
                return;
            }
            self.log(
                "prepare",
                format!(
                    "round {round}: dropped {} (commented out in {}) and retrying the rest",
                    bad.join(", "),
                    changed.join(", ")
                ),
                true,
            );
        }
        self.log(
            "prepare",
            "three rounds of apt update and sources are still failing: continuing with the tools already installed".to_string(),
            false,
        );
    }

    /// Returns whether apt was actually run. The caller may only claim what
    /// this returns, which is the bug that had the log saying the tools were
    /// installed when nothing had been started.
    pub fn install_all_now(&mut self) -> bool {
        let Some(packages) = self.install_all_pending.take() else { return false };
        if packages.is_empty() {
            self.tools_note = Some("nothing to install: every tool in the list is there".to_string());
            return false;
        }
        self.log("tools", format!("install everything missing: {}", tools::batch_command(&packages)), true);
        match tools::install_batch(&packages) {
            Ok(msg) => {
                self.tools = tools::detect();
                let still = tools::batch_summary(&self.tools);
                self.tools_note = Some(if still.is_empty() {
                    format!("{msg}; every tool in the list is there now")
                } else {
                    format!("{msg}; {}", still.join(" / "))
                });
            }
            Err(e) => {
                self.tools = tools::detect();
                self.tools_note = Some(e);
            }
        }
        true
    }

    pub fn install_tool(&mut self, index: usize) {
        let spec = match self.tools.get(index) {
            Some(t) => t.spec,
            None => return,
        };
        let typed = self.tools_input.take();
        if typed.trim().to_lowercase() != "yes" {
            self.tools_note = Some("not installed: type yes to confirm".to_string());
            return;
        }
        self.log("tools", format!("install {}", spec.pkg), true);
        match tools::install(spec) {
            Ok(msg) => {
                self.tools_note = Some(msg);
                self.tools = tools::detect();
            }
            Err(e) => self.tools_note = Some(e),
        }
        self.tools_pending = None;
    }

    pub fn scan_devices(&mut self) {
        if self.devices_job.is_some() {
            return;
        }
        let simulated = self.simulated();
        let slot = Arc::clone(&self.devices_slot);
        *slot.lock().unwrap() = None;
        self.devices_note = Some("reading the neighbour table and probing ports".to_string());
        self.log("devices", "scan started (discovery and port check only)", true);
        self.devices_job = Some(Job::spawn(move |tx| {
            let devices = if simulated {
                crate::devices::simulated()
            } else {
                let arp = crate::devices::arp_table();
                let _ = tx.send(crate::engine::JobEvent::Line(format!("{} neighbours in the arp table", arp.len())));
                crate::devices::scan(arp)
            };
            let count = devices.len();
            *slot.lock().unwrap() = Some(devices);
            Ok(format!("{count} device(s)"))
        }));
    }

    pub fn remember_device(&mut self) {
        if let Some(device) = self.devices.get(self.devices_sel).cloned() {
            match devices::remember(&device.mac) {
                Ok(()) => {
                    self.log("devices", format!("{} {} added to the allowlist", device.ip, device.mac), true);
                    if let Some(d) = self.devices.get_mut(self.devices_sel) {
                        d.known = true;
                    }
                    self.devices_note = Some(format!("{} is on the allowlist now", device.mac));
                }
                Err(e) => self.devices_note = Some(e),
            }
        }
    }

    pub fn forget_device(&mut self) {
        if let Some(device) = self.devices.get(self.devices_sel).cloned() {
            match devices::forget(&device.mac) {
                Ok(()) => {
                    self.log("devices", format!("{} {} removed from the allowlist", device.ip, device.mac), true);
                    if let Some(d) = self.devices.get_mut(self.devices_sel) {
                        d.known = false;
                    }
                    self.devices_note = Some(format!("{} is no longer on the allowlist", device.mac));
                }
                Err(e) => self.devices_note = Some(e),
            }
        }
    }

    pub fn check_passphrase(&mut self, candidate: String) {
        let Some(list) = self.lists.get(self.list_sel) else { return };
        let result = audit::check_candidate(&candidate, &list.path);
        let note = match result.rank {
            Some(rank) => format!(
                "\"{candidate}\" is entry {rank} of {} in {}: it falls in about {}. {}",
                result.entries,
                list.label,
                wordlist::human_secs(result.est_secs),
                if result.patterns.is_empty() { String::new() } else { format!("weak because: {}.", result.patterns.join(", ")) }
            ),
            None => format!(
                "\"{candidate}\" is not in {} ({} entries). {}",
                list.label,
                result.entries,
                if result.patterns.is_empty() {
                    "no common pattern spotted, but this list is not the world".to_string()
                } else {
                    format!("still weak because: {}", result.patterns.join(", "))
                }
            ),
        };
        self.log("passphrase", note.clone(), result.rank.is_none());
        self.crack_note = Some(note);
    }

    pub fn build_report(&self) -> Report {
        let target = self.target.clone().unwrap_or_default();
        Report {
            ssid: target.ssid.clone(),
            bssid: target.bssid.clone(),
            channel: target.channel,
            encryption: target.encryption(),
            handshake: self.handshakes > 0,
            handshakes: self.handshakes,
            pmkid: self.pmkid_verified,
            wps: if self.wps_rows.is_empty() {
                String::new()
            } else {
                format!("{} access point(s) answer WPS", self.wps_rows.len())
            },
            wordlist_label: self.lists.get(self.list_sel).map(|l| l.label.clone()).unwrap_or_default(),
            wordlist_entries: self.lists.get(self.list_sel).map(|l| l.entries).unwrap_or(0),
            password: self.found.clone(),
            exported: self.export_note.clone(),
            started: self.session.started.clone(),
            elapsed_secs: self.session.elapsed_secs(),
            restored: self.restored || self.mon.is_none(),
            backend: if self.simulated() { "simulated".to_string() } else { "real".to_string() },
            session_dir: self.session.dir.display().to_string(),
            pmf: self.run.pmf,
            deauth_accepted: self.deauth_note.as_deref().map(|n| !n.contains("refused") && !n.contains("failed")),
            deauth_frames: self.deauth_frames,
            wps_count: self.wps_rows.len(),
            crack_secs: self.crack_secs,
            wps_path: match &self.wps_won {
                Some(a) => a.mode.map(|m| m.label().to_string()).unwrap_or_default(),
                None => String::new(),
            },
            wps_secs: self.wps_won.as_ref().map(|a| a.secs).unwrap_or(0.0),
            wps_psk: self.wps_won.as_ref().and_then(|a| a.psk.clone()),
            wpa3: Wpa3Mode::of(&target).label().to_string(),
            wpa3_note: {
                let mode = Wpa3Mode::of(&target);
                if self.wpa3_mode == Some(mode) {
                    mode.downgrade_note().map(|n| n.to_string()).unwrap_or_default()
                } else {
                    String::new()
                }
            },
            wep_key: self.wep_key.clone(),
            ent_captures: self.ent.captures.len(),
            ent_password: self.ent.cracked.clone(),
            rogue: self
                .rogue
                .iter()
                .map(|r| format!("{}: {}", r.severity.label(), r.what))
                .collect(),
            portal_devices: crate::portal::tally(&self.portal_hits).0,
            portal_submissions: crate::portal::tally(&self.portal_hits).1,
            capture_cmdline: self.engine.capture_cmdline().unwrap_or_default(),
            capture_iface: self.engine.capture_iface().unwrap_or_default(),
            capture_packets: self.packets,
            capture_note: self
                .auto
                .wait_verdict
                .clone()
                .or_else(|| self.client_check_note.clone())
                .unwrap_or_default(),
            capture_words: self.engine.capture_words().unwrap_or_default(),
        }
    }

    pub fn write_report(&mut self) {
        let report = self.build_report();
        let body = report.markdown();
        match self.session.write_text("report.md", &body) {
            Ok(path) => {
                self.log("report", format!("written to {}", path.display()), true);
                self.report_path = Some(path);
                self.report_text = body;
            }
            Err(e) => self.explain_failure("report", &e.to_string()),
        }
    }

    /// The full-evidence export is the only place the plaintext is written.
    /// It needs a file name typed by hand, and that typed name is the
    /// confirmation: nothing is written without it.
    pub fn write_full_export(&mut self) {
        let typed = match self.export_input.take() {
            Some(input) => input.buf.trim().to_string(),
            None => String::new(),
        };
        if typed.is_empty() {
            self.full_note = Some("no file name typed: nothing was written".to_string());
            return;
        }
        let target = if let Some(rest) = typed.strip_prefix("~/") {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(rest)
        } else {
            PathBuf::from(&typed)
        };
        let report = self.build_report();
        let body = report.full_evidence();
        match write_private(&target, &body) {
            Ok(()) => {
                self.log(
                    "export",
                    format!("full evidence report written to {}", target.display()),
                    true,
                );
                self.export_path = Some(target.clone());
                self.full_note = Some(format!(
                    "written: {} (the plaintext is in this file only)",
                    target.display()
                ));
            }
            Err(e) => {
                self.log("export", format!("could not write {}: {e}", target.display()), false);
                self.full_note = Some(format!("could not write {}: {e}", target.display()));
            }
        }
    }

    pub fn shutdown(&mut self) {
        self.stop_scan();
        self.stop_capture();
        self.stop_wep();
        self.ent_stop();
        self.portal_stop();
        if self.mon.is_some() {
            self.disable_monitor();
        }
        self.log("session", format!("ended after {}s", self.session.elapsed_secs()), true);
    }

    // ---- periodic work -------------------------------------------------

    /// A failure from an external tool plus, when one is running, the process
    /// that usually caused it and the command that fixes it.
    fn with_manager_hint(&self, why: String) -> String {
        let managers = crate::probe::managers();
        if managers.is_empty() {
            return why;
        }
        format!(
            "{why} - {} is running and may be holding the adapter: sudo airmon-ng check kill, then m and try again",
            managers.join(", ")
        )
    }

    pub fn tick(&mut self) {
        self.ticks += 1;
        self.poll_client_check();
        self.auto_step();

        if self.scanning {
            if let Some(why) = self.engine.scan_exit() {
                let why = self.with_manager_hint(why);
                self.log("scan", format!("failed: {why}"), false);
                self.message = Some(why);
                self.scanning = false;
            }
        }
        if self.capturing {
            if let Some(why) = self.engine.capture_exit() {
                let why = self.with_manager_hint(why);
                self.log("capture", format!("failed: {why}"), false);
                self.message = Some(why);
                self.capturing = false;
            }
        }
        if self.scanning {
            let aps = self.engine.poll_scan();
            // a station count that never moves is the difference between "no
            // clients on this network" and "the stations are not being read"
            let stations = self.engine.clients().len();
            if self.stations_seen != stations {
                self.stations_seen = stations;
                self.log("scan", format!("{stations} station(s) seen in the scan"), stations > 0);
            }
            if !aps.is_empty() {
                self.aps = aps;
                let twins = audit::twins(&self.aps);
                if twins.len() > self.twins.len() {
                    for note in &twins[self.twins.len()..] {
                        self.log("evil-twin", note.clone(), false);
                    }
                }
                self.twins = twins;
                for ap in &self.aps {
                    match self.coverage.iter_mut().find(|(bssid, _, _)| *bssid == ap.bssid) {
                        Some((_, _, samples)) => {
                            samples.push(ap.signal);
                            if samples.len() > 120 {
                                samples.remove(0);
                            }
                        }
                        None => {
                            self.coverage
                                .push((ap.bssid.clone(), ap.ssid.clone(), vec![ap.signal]));
                        }
                    }
                }
                if let Some(target) = &self.target {
                    if let Some(seen) = self.aps.iter().find(|a| a.bssid == target.bssid) {
                        self.signal_history.push(seen.signal);
                        if self.signal_history.len() > 60 {
                            self.signal_history.remove(0);
                        }
                    }
                }
            }
        }
        if self.capturing {
            let (packets, handshakes) = self.engine.poll_capture();
            if packets == 0 && self.capture_zero_warned.is_none() {
                self.capture_zero_warned = Some(self.ticks);
                self.log(
                    "capture",
                    "the capture recorded no frames at all - the adapter was not capturing".to_string(),
                    false,
                );
                self.message = Some(
                    "the capture recorded no frames at all: the adapter was not capturing".to_string(),
                );
            }
            self.packets = packets;
            self.handshakes = handshakes;
            if handshakes > 0 && !self.logged_handshake {
                self.logged_handshake = true;
                self.log("capture", format!("{handshakes} handshake(s) in the file"), true);
            }
            let waited = self.run.waited();
            match self.run.decide(handshakes, waited) {
                Action::Deauth { frames, client } => {
                    if let Some(target) = self.target.clone() {
                        let iface = self.mon.clone().or_else(|| self.iface.clone()).unwrap_or_default();
                        self.log(
                            "deauth",
                            format!(
                                "round {} of {}: {frames} frames at {} only",
                                self.run.rounds,
                                self.run.max_rounds,
                                client.clone().unwrap_or_else(|| "any client".into())
                            ),
                            true,
                        );
                        self.deauth_job =
                            Some(self.engine.deauth(&iface, &target.bssid, &target.ssid, client, frames));
                    }
                }
                Action::Verify => {
                    let verify = self.verify_capture();
                    if verify.eapol == 0 {
                        let path = self.capture_cap();
                        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                        let trouble = if size == 0 {
                            crate::trouble::Trouble::CaptureEmpty {
                                step: "capture".to_string(),
                                path: path.display().to_string(),
                            }
                        } else {
                            crate::trouble::Trouble::CaptureNoEapol {
                                step: "capture".to_string(),
                                path: path.display().to_string(),
                            }
                        };
                        let line = trouble.line();
                        self.log("capture", line.clone(), false);
                        self.message = Some(line);
                    }
                    self.log("capture", format!("verified: {}", verify.summary()), verify.complete());
                    let mut missing = Vec::new();
                    if verify.m1 == 0 {
                        missing.push("M1");
                    }
                    if verify.m2 == 0 {
                        missing.push("M2");
                    }
                    if verify.m3 == 0 {
                        missing.push("M3");
                    }
                    if verify.m4 == 0 {
                        missing.push("M4");
                    }
                    if let Some(advice) = crate::strategy::after_capture(&missing.join(", ")) {
                        self.log("capture", advice, false);
                    }
                    self.run.mark_verified(verify);
                }
                Action::None => {}
            }
        }

        if let Some(job) = self.deauth_job.as_mut() {
            job.poll();
            if let Some(result) = job.result.clone() {
                let sent = crate::parse::parse_aireplay_sent(&job.text());
                self.log("deauth", format!("{sent} frames sent: {:?}", result), result.is_ok());
                self.deauth_note = Some(match result {
                    Ok(m) => format!("{sent} frames sent ({m})"),
                    Err(e) => {
                        // aireplay-ng waits on the channel the card is on and
                        // says "No such BSSID available" when the target is
                        // somewhere else. Name the mismatch in plain words.
                        let hint = match (
                            self.mon.clone().or_else(|| self.iface.clone()),
                            self.target.clone(),
                        ) {
                            (Some(iface), Some(target)) => match crate::probe::channel_of(&iface) {
                                Some(ch) if ch != target.channel => format!(
                                    " - the card was on channel {ch} and the target is on channel {}",
                                    target.channel
                                ),
                                Some(_) => String::new(),
                                None => " - could not read which channel the card is on".to_string(),
                            },
                            _ => String::new(),
                        };
                        let full = format!("{e}{hint}");
                        self.explain_failure("deauth", &full);
                        format!("failed: {full}")
                    }
                });
                self.deauth_job = None;
                if self.capturing {
                    self.run.mark_deauth_done();
                    // put the card back on the channel the run needs, and say
                    // so: a card left on another channel is what made the
                    // capture record nothing. Not while the capture is running:
                    // it holds the channel itself.
                    if !self.simulated() && self.may_set_channel() {
                        if let (Some(iface), Some(target)) = (
                            self.mon.clone().or_else(|| self.iface.clone()),
                            self.target.clone(),
                        ) {
                            let out = std::process::Command::new("iw")
                                .args(["dev", &iface, "set", "channel", &target.channel.to_string()])
                                .output();
                            let ok = matches!(&out, Ok(o) if o.status.success());
                            self.log(
                                "deauth",
                                if ok {
                                    format!(
                                        "channel set back to {} on {iface} for the capture",
                                        target.channel
                                    )
                                } else {
                                    format!(
                                        "could not put {iface} back on channel {}: the capture may record nothing",
                                        target.channel
                                    )
                                },
                                ok,
                            );
                        }
                    }
                }
            }
        }
        if let Some(job) = self.update_job.as_mut() {
            job.poll();
            if let Some(result) = job.result.clone() {
                let ok = result.is_ok();
                let note = match result {
                    Ok(m) => m,
                    Err(e) => e,
                };
                self.log("update", note.clone(), ok);
                self.update_note = Some(note);
                self.update_job = None;
            }
        }
        if let Some(job) = self.pmkid_job.as_mut() {
            job.poll();
            if let Some(result) = job.result.clone() {
                if self.auto.running {
                    self.auto.pmkid_done = true;
                    self.auto.pmkid_found = result.is_ok();
                    self.auto.steps.push(if result.is_ok() {
                        "PMKID: found, so the wordlist is next".to_string()
                    } else {
                        "PMKID: nothing found".to_string()
                    });
                }
                self.pmkid_note = Some(match result {
                    Ok(m) => m,
                    Err(e) => {
                        self.explain_failure("pmkid", &e);
                        format!("no PMKID: {e}")
                    }
                });
                let note = self.pmkid_note.clone().unwrap_or_default();
                self.pmkid_verified = note.contains("verified");
                self.log("pmkid", note.clone(), self.pmkid_verified);
                self.pmkid_job = None;
            }
        }
        if let Some(job) = self.wps_job.as_mut() {
            job.poll();
            if let Some(result) = job.result.clone() {
                self.wps_rows = Engine::wps_rows(job);
                self.log("wps", format!("{} access point(s)", self.wps_rows.len()), result.is_ok());
                self.wps_job = None;
                if self.auto.wps_checking {
                    self.auto.wps_checking = false;
                    self.auto.wps_checked = true;
                }
            }
        }
        let mut wps_done: Option<(String, f64)> = None;
        if let Some(job) = self.wps_attack_job.as_mut() {
            job.poll();
            if job.result.is_some() {
                wps_done = Some((job.text(), job.started.elapsed().as_secs_f64()));
            }
        }
        if let Some((text, wall)) = wps_done {
            let parsed = crate::parse::parse_reaver(&text);
            let mut attempt = self.wps_attempt.clone();
            attempt.secs = parsed.secs.map(|s| s as f64).unwrap_or(wall);
            attempt.pin = parsed.pin.clone();
            attempt.psk = parsed.psk.clone();
            attempt.locked = parsed.locked || attempt.locked;
            if attempt.pin.is_none() && attempt.psk.is_none() {
                attempt.note = text
                    .lines()
                    .rev()
                    .find(|l| l.contains("[!]"))
                    .map(|l| l.trim_start_matches("[!] ").trim().to_string())
                    .unwrap_or_else(|| "nothing came back".to_string());
            }
            let summary = attempt.summary();
            let worked = attempt.worked();
            let retry = !worked && attempt.mode == Some(WpsMode::PixieDust) && !attempt.locked;
            self.log("wps", summary.clone(), worked);
            self.wps_history.push(summary);
            if worked {
                self.wps_won = Some(attempt.clone());
            }
            self.wps_attempt = attempt;
            self.wps_attack_job = None;
            if retry {
                self.wps_fallback = true;
            }
        }
        if self.wps_fallback && self.wps_attack_job.is_none() {
            self.wps_fallback = false;
            self.log("wps", "pixiedust found nothing: the pin path is the fallback", true);
            self.wps_attack(WpsMode::Pin);
        }
        if self.wep_running {
            if let Some(status) = self.engine.poll_wep() {
                self.wep_phase = Some(status.phase.clone());
                self.wep_ivs = status.ivs;
                if status.key.is_some() {
                    self.wep_key = status.key.clone();
                }
                if status.done {
                    self.wep_running = false;
                    self.wep_note = Some(if status.note.is_empty() { "done".to_string() } else { status.note.clone() });
                    let note = format!("{} IVs, key {:?}", status.ivs, status.key);
                    let ok = status.key.is_some();
                    self.log("wep", note, ok);
                }
            }
        }
        if self.ent.running {
            let status = self.engine.poll_enterprise();
            self.ent.running = status.running;
            self.ent.tail = status.tail;
            if !status.captures.is_empty() && status.captures.len() != self.ent.captures.len() {
                self.log(
                    "enterprise",
                    format!("{} mschapv2 exchange(s) captured", status.captures.len()),
                    true,
                );
                self.ent.captures = status.captures;
            }
            if self.ent.note.as_deref() != Some(status.note.as_str()) {
                self.ent.note = Some(status.note);
            }
        }
        if self.portal_running {
            let status = self.engine.poll_portal();
            self.portal_running = status.running;
            self.portal_hits = status.hits;
            if self.portal_url.as_deref() != Some(status.url.as_str()) {
                self.portal_url = Some(status.url);
            }
            if self.portal_note.as_deref() != Some(status.note.as_str()) {
                self.portal_note = Some(status.note);
            }
        }
        let mut ent_done: Option<String> = None;
        if let Some(job) = self.ent.crack_job.as_mut() {
            job.poll();
            if job.result.is_some() {
                ent_done = Some(job.text());
            }
        }
        if let Some(text) = ent_done {
            self.ent.crack_job = None;
            match crate::enterprise::parse_asleap(&text) {
                Some(password) => {
                    self.log("enterprise", format!("mschapv2 password: {password}"), true);
                    self.ent.note = Some(format!("password: {password}"));
                    self.ent.cracked = Some(password);
                }
                None => {
                    self.log("enterprise", "asleap found no match in that list", false);
                    self.ent.note = Some("asleap found no match in that list".to_string());
                }
            }
        }
        if let Some(job) = self.crack_job.as_mut() {
            job.poll();
            if let Some(result) = job.result.clone() {
                let text = job.text();
                self.crack_secs = job.started.elapsed().as_secs_f64();
                if let Some(found) = crate::parse::parse_aircrack_found(&text) {
                    self.found = Some(found.clone());
                    self.log("crack", format!("passphrase found: {found}"), true);
                    self.crack_note = Some(format!("passphrase: {found}"));
                } else if text.contains("hcxpcapngtool") || text.contains("placeholder") {
                    self.export_note = Some(match &result {
                        Ok(m) => m.clone(),
                        Err(e) => e.clone(),
                    });
                    self.crack_note = self.export_note.clone();
                } else {
                    if let Some(advice) =
                        crate::strategy::after_crack(false, self.lists.get(self.list_sel).map(|l| l.entries as u64).unwrap_or(0))
                    {
                        self.log("crack", advice, false);
                    }
                    self.log("crack", format!("finished: {:?}", result), result.is_ok());
                    self.crack_note = Some(match result {
                        Ok(m) => m,
                        Err(e) => e,
                    });
                }
                self.crack_job = None;
            }
        }
        if self.devices_job.is_some() {
            let mut done = false;
            if let Some(job) = self.devices_job.as_mut() {
                job.poll();
                done = job.result.is_some();
            }
            if done {
                let result = self.devices_job.take().and_then(|j| j.result.clone());
                let slot = Arc::clone(&self.devices_slot);
                let taken = slot.lock().unwrap().take();
                if let Some(list) = taken {
                    let strangers = list.iter().filter(|d| !d.known).count();
                    let total = list.len();
                    self.devices = list;
                    self.devices_sel = 0;
                    self.devices_note = Some(format!("{total} device(s), {strangers} not on the allowlist"));
                    self.log("devices", format!("{total} device(s), {strangers} stranger(s)"), strangers == 0);
                    let fresh = baseline::snapshot(&self.devices, &self.aps, chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
                    match baseline::load() {
                        Some(old) => {
                            let changes = baseline::diff(&old, &fresh);
                            for change in &changes {
                                self.log("drift", change.clone(), false);
                            }
                            self.drift = changes;
                            let _ = baseline::save(&fresh);
                        }
                        None => {
                            let _ = baseline::save(&fresh);
                            self.drift = vec!["first snapshot stored as the baseline".to_string()];
                            self.log("baseline", "first snapshot stored", true);
                        }
                    }
                } else if let Some(Ok(text)) = result {
                    self.devices_note = Some(text);
                }
            }
        }
        if self.builder.job.is_some() {
            let mut done = false;
            if let Some(job) = self.builder.job.as_mut() {
                job.poll();
                for line in job.lines.clone() {
                    if let Some((id, size)) = line.split_once('|') {
                        if let Some(entry) = self.builder.sizes.iter_mut().find(|(sid, _, _)| *sid == id) {
                            entry.1 = size.parse::<u64>().ok();
                            entry.2 = true;
                        }
                    }
                }
                done = job.result.is_some();
            }
            if done {
                let result = self.builder.job.take().map(|j| j.result.clone()).flatten();
                if let Some(slot) = self.builder.slot.lock().unwrap().take() {
                    match slot {
                        Ok(plan) => {
                            self.builder.note = Some(plan.summary());
                            self.builder.plan = Some(plan);
                        }
                        Err(e) => self.builder.note = Some(e),
                    }
                } else if let Some(Ok(text)) = result {
                    self.builder.note = Some(text);
                }
            }
        }
    }

    // ---- keys ----------------------------------------------------------

    pub fn handle_key(&mut self, code: KeyCode, mods: KeyModifiers) {
        if mods.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }
        // the overlay takes every key while it is open, so a stray enter does
        // not start something behind it
        if self.help_open {
            match code {
                KeyCode::Char('?') | KeyCode::Esc => self.help_open = false,
                _ => {}
            }
            return;
        }
        // '?' asks for the key list, unless the screen is taking text
        let typing = self.pass_input.is_some() || self.export_input.is_some() || self.tools_pending.is_some();
        if code == KeyCode::Char('P') && !typing {
            self.toggle_passive();
            return;
        }
        if code == KeyCode::Char('?') && !typing {
            self.help_open = true;
            return;
        }

        if self.screen == Screen::Menu {
            match code {
                KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
                // the letter beside a step comes first: 'k' is also the key for
                // the PMKID screen, and the arrows do the moving
                KeyCode::Char(c) if shortcut(c).is_some() => {
                    let index = shortcut(c).unwrap();
                    self.menu.select(Some(index));
                    self.screen = screen_for(index);
                    if self.screen == Screen::Deauth {
                        self.deauth_sel = self.target_index();
                        self.deauth_note = None;
                    }
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    let idx = self.move_in(MENU.len(), self.selected(), -1);
                    self.menu.select(Some(idx));
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let idx = self.move_in(MENU.len(), self.selected(), 1);
                    self.menu.select(Some(idx));
                }
                KeyCode::Enter => {
                    self.screen = screen_for(self.selected());
                    if self.screen == Screen::Deauth {
                        self.deauth_sel = self.target_index();
                        self.deauth_note = None;
                    }
                }
                _ => {}
            }
            return;
        }
        if code == KeyCode::Esc {
            self.screen = Screen::Menu;
            return;
        }
        // the auto test's one question: one Enter sends frames at his own
        // network, escape skips it and the chain waits for a natural reconnect
        if self.screen == Screen::Auto && self.auto_prompt {
            match code {
                KeyCode::Enter => self.answer_deauth(true),
                KeyCode::Esc => self.answer_deauth(false),
                _ => {}
            }
            return;
        }

        // the enterprise twin stays off until the target's name is typed back,
        // so on that screen the keys belong to the field first
        if self.screen == Screen::Report && self.export_input.is_some() {
            match code {
                KeyCode::Enter => self.write_full_export(),
                KeyCode::Esc => {
                    self.export_input = None;
                    self.full_note = Some("export cancelled: nothing was written".to_string());
                }
                KeyCode::Backspace => {
                    if let Some(input) = self.export_input.as_mut() {
                        input.backspace();
                    }
                }
                KeyCode::Char(c) => {
                    if let Some(input) = self.export_input.as_mut() {
                        input.push(c);
                    }
                }
                _ => {}
            }
            return;
        }

        if self.screen == Screen::Portal && !self.portal_running && self.portal_armed.is_none() {
            match code {
                KeyCode::Enter => self.portal_arm(),
                KeyCode::Backspace => self.portal_confirm.backspace(),
                KeyCode::Char(c) => self.portal_confirm.push(c),
                _ => {}
            }
            return;
        }

        if self.screen == Screen::Enterprise && !self.ent.running && self.ent.armed_for.is_none() {
            match code {
                KeyCode::Enter => self.ent_arm(),
                KeyCode::Backspace => self.ent.confirm.backspace(),
                KeyCode::Char(c) => self.ent.confirm.push(c),
                _ => {}
            }
            return;
        }

        if code == KeyCode::Char('q') && !self.typing() {
            self.should_quit = true;
            return;
        }

        // while a candidate passphrase is being typed, every key goes to it
        if self.screen == Screen::Wordlist && self.pass_input.is_some() {
            match code {
                KeyCode::Esc => {
                    self.pass_input = None;
                    self.crack_note = None;
                }
                KeyCode::Backspace => {
                    if let Some(input) = self.pass_input.as_mut() {
                        input.backspace();
                    }
                }
                KeyCode::Enter => {
                    if let Some(input) = self.pass_input.take() {
                        let candidate = input.buf.trim().to_string();
                        if !candidate.is_empty() {
                            self.check_passphrase(candidate);
                        }
                    }
                }
                KeyCode::Char(c) => {
                    if let Some(input) = self.pass_input.as_mut() {
                        input.push(c);
                    }
                }
                _ => {}
            }
            return;
        }

        // 'y' copies whatever result the screen is showing. Tools is the one
        // screen with a free-text field of its own, so it keeps its keys.
        if code == KeyCode::Char('y') && self.screen != Screen::Tools {
            self.copy_result();
            return;
        }

        match self.screen {
            Screen::Adapters => match code {
                KeyCode::Up => {
                    self.adapter_sel = self.move_in(self.probe.adapters.len(), self.adapter_sel, -1)
                }
                KeyCode::Down => {
                    self.adapter_sel = self.move_in(self.probe.adapters.len(), self.adapter_sel, 1)
                }
                KeyCode::Enter => {
                    let picked = self
                        .probe
                        .adapters
                        .get(self.adapter_sel)
                        .map(|a| (a.name.clone(), a.cannot_inject()));
                    if let Some((name, cannot_inject)) = picked {
                        self.iface = Some(name.clone());
                        self.log("adapter", format!("selected {}", name), true);
                        if !self.simulated() && crate::probe::interface_state(&name).is_monitor() {
                            self.log(
                                "adapter",
                                format!("{name} is already a monitor interface, so monitor mode is on"),
                                true,
                            );
                            self.mon = Some(name.clone());
                            self.message = Some(format!("{name} is already in monitor mode"));
                            return;
                        }
                        if cannot_inject {
                            let better = self
                                .probe
                                .recommended()
                                .map(|a| format!(" use {} instead", a.name))
                                .unwrap_or_else(|| {
                                    " plug in a USB adapter that can inject".to_string()
                                });
                            self.log(
                                "adapter",
                                format!(
                                    "{} cannot inject frames: the scan and a passive capture work, deauth, WPS, PMKID and the enterprise twin will fail on it.{}",
                                    name, better
                                ),
                                false,
                            );
                            self.message = Some(format!(
                                "{} is listening only: it cannot inject frames.{}",
                                name, better
                            ));
                        }
                    } else {
                        self.message = Some("no wireless adapter to select".to_string());
                    }
                }
                _ => {}
            },
            Screen::Monitor => match code {
                KeyCode::Enter => {
                    if self.mon.is_some() {
                        self.disable_monitor();
                    } else {
                        self.enable_monitor();
                    }
                }
                _ => {}
            },
            Screen::Scan => match code {
                KeyCode::Enter => {
                    if self.scanning {
                        self.stop_scan();
                    } else {
                        self.start_scan();
                    }
                }
                KeyCode::Up | KeyCode::Down => {}
                _ => {}
            },
            Screen::Target => match code {
                KeyCode::Up => {
                    if !self.aps.is_empty() {
                        let cur = self.target_index();
                        let idx = self.move_in(self.aps.len(), cur, -1);
                        self.target = Some(self.aps[idx].clone());
                    }
                }
                KeyCode::Down => {
                    if !self.aps.is_empty() {
                        let cur = self.target_index();
                        let idx = self.move_in(self.aps.len(), cur, 1);
                        self.target = Some(self.aps[idx].clone());
                    }
                }
                KeyCode::Enter => {
                    let idx = self.target_index();
                    self.lock_target(idx);
                }
                _ => {}
            },
            Screen::Capture => match code {
                KeyCode::Enter => {
                    if self.capturing {
                        self.stop_capture();
                    } else {
                        self.start_capture();
                    }
                }
                _ => {}
            },
            Screen::Deauth => match code {
                KeyCode::Char('+') | KeyCode::Char('=') => self.deauth_frames = (self.deauth_frames + 16).min(512),
                KeyCode::Char('-') => self.deauth_frames = self.deauth_frames.saturating_sub(16).max(8),
                KeyCode::Up => self.deauth_sel = self.move_in(self.aps.len(), self.deauth_sel, -1),
                KeyCode::Down => self.deauth_sel = self.move_in(self.aps.len(), self.deauth_sel, 1),
                KeyCode::Enter => self.send_deauth(),
                _ => {}
            },
            Screen::Pmkid => match code {
                KeyCode::Enter => self.run_pmkid(),
                _ => {}
            },
            Screen::Wps => match code {
                KeyCode::Enter => self.run_wps(),
                KeyCode::Up => self.wps_sel = self.move_in(self.wps_rows.len(), self.wps_sel, -1),
                KeyCode::Down => self.wps_sel = self.move_in(self.wps_rows.len(), self.wps_sel, 1),
                KeyCode::Char('p') => self.wps_attack(WpsMode::PixieDust),
                KeyCode::Char('i') => self.wps_attack(WpsMode::Pin),
                _ => {}
            },
            Screen::Auto => match code {
                KeyCode::Up => self.auto_sel = self.move_in(self.aps.len(), self.auto_sel, -1),
                KeyCode::Down => self.auto_sel = self.move_in(self.aps.len(), self.auto_sel, 1),
                KeyCode::Enter => {
                    if !self.auto.running {
                        self.auto_start();
                    }
                }
                KeyCode::Char('s') => {
                    if self.auto.running {
                        self.auto.stop_with("stopped by hand");
                        self.stop_capture();
                        if self.mon.is_some() {
                            self.disable_monitor();
                        }
                    }
                }
                _ => {}
            },
            Screen::Wpa3 => match code {
                KeyCode::Enter => self.read_wpa3(),
                _ => {}
            },
            Screen::Wep => match code {
                KeyCode::Enter => {
                    if self.wep_running {
                        self.stop_wep();
                    } else {
                        self.start_wep();
                    }
                }
                _ => {}
            },
            Screen::Enterprise => match code {
                KeyCode::Enter => {
                    if self.ent.running {
                        self.ent_stop();
                    } else if self.ent.armed_for.is_some() {
                        self.ent_start();
                    } else {
                        self.ent_arm();
                    }
                }
                KeyCode::Char('c') => self.ent_crack(),
                _ => {}
            },
            Screen::Rogue => match code {
                KeyCode::Enter => self.run_rogue(),
                _ => {}
            },
            Screen::Portal => match code {
                KeyCode::Enter => {
                    if self.portal_running {
                        self.portal_stop();
                    } else if self.portal_armed.is_some() {
                        self.portal_start();
                    } else {
                        self.portal_arm();
                    }
                }
                _ => {}
            },
            Screen::Wordlist => match code {
                KeyCode::Up => {
                    self.list_sel = self.move_in(self.lists.len(), self.list_sel, -1);
                }
                KeyCode::Down => {
                    self.list_sel = self.move_in(self.lists.len(), self.list_sel, 1);
                }
                KeyCode::Enter => {
                    if let Some(input) = self.pass_input.take() {
                        if !input.buf.trim().is_empty() {
                            self.check_passphrase(input.buf.trim().to_string());
                        }
                    } else {
                        self.run_crack();
                    }
                }
                KeyCode::Char('g') => self.add_generated_list(),
                KeyCode::Char('e') => self.export_hashcat(),
                KeyCode::Char('c') => {
                    self.pass_input = Some(Input::default());
                    self.crack_note = Some("type a candidate passphrase, enter to check it".to_string());
                }
                KeyCode::Backspace => {
                    if let Some(input) = self.pass_input.as_mut() {
                        input.backspace();
                    }
                }
                KeyCode::Char(c) => {
                    if let Some(input) = self.pass_input.as_mut() {
                        input.push(c);
                    }
                }
                _ => {}
            },
            Screen::Builder => match code {
                KeyCode::Up => self.builder.row = self.builder.row.saturating_sub(1),
                KeyCode::Down => self.builder.row = (self.builder.row + 1).min(BUILDER_ROWS - 1),
                KeyCode::Left => self.builder.profile = self.builder.profile.next(),
                KeyCode::Right => self.builder.profile = self.builder.profile.next(),
                KeyCode::Char('p') => self.build_plan(),
                KeyCode::Char('b') => self.commit_plan(),
                KeyCode::Char('s') => self.refresh_sizes(),
                KeyCode::Char('d') => self.ask_download_set(false),
                KeyCode::Char('D') => self.ask_download_set(true),
                KeyCode::Char('C') => self.ask_clone_seclists(),
                KeyCode::Enter => {
                    if self.clone_pending {
                        self.clone_seclists_now();
                    } else {
                        let _ = self.download_pending_set();
                    }
                }
                KeyCode::Esc => {
                    if self.builder.pending_set.take().is_some() || self.clone_pending {
                        self.clone_pending = false;
                        self.builder.note = Some("nothing downloaded".to_string());
                    } else {
                        self.screen = Screen::Menu;
                    }
                }
                KeyCode::Char(' ') => {
                    let row = self.builder.row;
                    if row == 0 {
                        let next = self.builder.profile.next();
                        self.builder.profile = next;
                    } else if row >= 1 && row <= wordlist::SOURCES.len() {
                        let id = wordlist::SOURCES[row - 1].id;
                        if let Some(pos) = self.builder.sources.iter().position(|s| *s == id) {
                            self.builder.sources.remove(pos);
                        } else {
                            self.builder.sources.push(id);
                        }
                    } else {
                        let idx = row - 1 - wordlist::SOURCES.len();
                        if let Some(m) = wordlist::MUTATIONS.get(idx) {
                            if let Some(pos) = self.builder.mutations.iter().position(|x| x == m) {
                                self.builder.mutations.remove(pos);
                            } else {
                                self.builder.mutations.push(*m);
                            }
                        }
                    }
                }
                _ => {}
            },
            Screen::Tools => match code {
                KeyCode::Up => self.tools_sel = self.move_in(self.tools.len(), self.tools_sel, -1),
                KeyCode::Down => self.tools_sel = self.move_in(self.tools.len(), self.tools_sel, 1),
                KeyCode::Char('i') => self.ask_install_all(),
                KeyCode::Esc if self.install_all_pending.is_some() => {
                    self.install_all_pending = None;
                    self.tools_note = Some("nothing installed".to_string());
                }
                KeyCode::Enter if self.install_all_pending.is_some() => {
                    self.install_all_now();
                }
                KeyCode::Enter => {
                    if self.tools_pending == Some(self.tools_sel) {
                        self.install_tool(self.tools_sel);
                    } else {
                        self.tools_pending = Some(self.tools_sel);
                        self.tools_input.clear();
                    }
                }
                KeyCode::Backspace => self.tools_input.backspace(),
                KeyCode::Char('u')
                    if self.tools_pending.is_none() && self.install_all_pending.is_none() =>
                {
                    self.check_for_update()
                }
                KeyCode::Char(c) => self.tools_input.push(c),
                _ => {}
            },
            Screen::Devices => match code {
                KeyCode::Up => self.devices_sel = self.move_in(self.devices.len(), self.devices_sel, -1),
                KeyCode::Down => self.devices_sel = self.move_in(self.devices.len(), self.devices_sel, 1),
                KeyCode::Enter => self.scan_devices(),
                KeyCode::Char('k') => self.remember_device(),
                KeyCode::Char('x') => self.forget_device(),
                _ => {}
            },
            Screen::Paths => match code {
                KeyCode::Up => {
                    self.path_sel = self.move_in(crate::paths::PATHS.len(), self.path_sel, -1)
                }
                KeyCode::Down => {
                    self.path_sel = self.move_in(crate::paths::PATHS.len(), self.path_sel, 1)
                }
                KeyCode::Enter => self.choose_path(),
                _ => {}
            },
            Screen::Settings => match code {
                KeyCode::Up | KeyCode::Down => self.settings_sel = (self.settings_sel + 1) % 2,
                KeyCode::Enter => match self.settings_sel {
                    0 => self.toggle_passive(),
                    _ => {
                        self.ask_before_deauth = !self.ask_before_deauth;
                        let note = if self.ask_before_deauth {
                            "ask before deauth: on - the auto run stops once to ask"
                        } else {
                            "ask before deauth: off - the auto run sends what the strategy decides"
                        };
                        self.log("settings", note.to_string(), true);
                        self.message = Some(note.to_string());
                    }
                },
                _ => {}
            },
            Screen::Cards => match code {
                KeyCode::Up => {
                    self.cards_sel = self.move_in(crate::cards::CARDS.len(), self.cards_sel, -1)
                }
                KeyCode::Down => {
                    self.cards_sel = self.move_in(crate::cards::CARDS.len(), self.cards_sel, 1)
                }
                _ => {}
            },
            Screen::Coverage => match code {
                KeyCode::Char('r') => {
                    self.coverage.clear();
                    self.message = Some("coverage history cleared".to_string());
                }
                _ => {}
            },
            Screen::Report => match code {
                KeyCode::Enter | KeyCode::Char('w') => {
                    self.write_report();
                    self.report_scroll = 0;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.report_scroll = self.report_scroll.saturating_sub(1)
                }
                KeyCode::Down | KeyCode::Char('j') => self.report_scroll += 1,
                KeyCode::PageDown | KeyCode::Char(' ') => self.report_scroll += 10,
                KeyCode::PageUp => self.report_scroll = self.report_scroll.saturating_sub(10),
                KeyCode::Char('g') => self.report_scroll = 0,
                KeyCode::Char('x') => {
                    self.export_input = Some(Input::default());
                    self.full_note = Some(
                        "type a file name for the full-evidence report, then enter: it will contain the plaintext"
                            .to_string(),
                    );
                }
                _ => {}
            },
            Screen::Preflight | Screen::Menu => {}
        }
    }

    /// The capture file of the run in progress, falling back to the first
    /// capture of the session when no capture is running.
    fn capture_cap(&self) -> std::path::PathBuf {
        self.engine
            .capture_file()
            .unwrap_or_else(|| self.session.path("captures/handshake1-01.cap"))
    }

    /// What preparation may say about itself. Every line here is a fact about
    /// work that was actually started: `installed` is whether apt ran, `queued`
    /// is how many sources the downloader was given. Before this, the steps
    /// said "tools installed" and "wordlists downloaded" whether or not either
    /// had begun.
    pub fn prepare_steps(installed: bool, missing: usize, still_missing: usize, queued: usize) -> Vec<String> {
        let mut out = Vec::new();
        if missing == 0 {
            out.push("preparation: every tool in the table is present".to_string());
        } else if installed {
            out.push(format!(
                "preparation: apt ran for {missing} missing tool(s), {still_missing} still missing"
            ));
        } else {
            out.push(format!(
                "preparation: {missing} tool(s) missing, and the install did not run"
            ));
        }
        if queued > 0 {
            out.push(format!("preparation: {queued} wordlist(s) queued, downloading now"));
        } else {
            out.push("preparation: no wordlist download was started".to_string());
        }
        out
    }

    /// Which access point the frames go to. During a run it is the run's
    /// target, whatever the deauth screen has highlighted: a periodic round
    /// during the wait must never knock a network the run is not about.
    pub fn deauth_target<'a>(
        run_target: Option<&'a crate::model::Ap>,
        picked: Option<&'a crate::model::Ap>,
        auto_running: bool,
    ) -> Result<&'a crate::model::Ap, String> {
        if auto_running {
            return run_target.ok_or_else(|| {
                "the run has no target, so no frames were sent".to_string()
            });
        }
        picked.ok_or_else(|| "scan first: the network is picked from the list".to_string())
    }

    /// Clients the scan has seen on any access point with this network name.
    /// A phone on the 5 GHz radio is associated to a different BSSID of the
    /// same network, which looks exactly like "no clients" if only the target
    /// BSSID is checked.
    fn clients_on_ssid(&self, ssid: &str) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for client in self.engine.clients() {
            if let Some(ap) = self
                .aps
                .iter()
                .find(|a| a.bssid.eq_ignore_ascii_case(&client.bssid))
            {
                if ap.ssid.eq_ignore_ascii_case(ssid)
                    && !out.iter().any(|(_, b)| b == &client.bssid)
                {
                    out.push((client.mac.clone(), client.bssid.clone()));
                }
            }
        }
        out
    }

    fn best_client(&self, bssid: &str) -> Option<String> {
        let mut best: Option<(u64, String)> = None;
        for client in self.engine.clients() {
            if !client.bssid.eq_ignore_ascii_case(bssid) {
                continue;
            }
            if best.as_ref().map(|(frames, _)| client.frames > *frames).unwrap_or(true) {
                best = Some((client.frames, client.mac));
            }
        }
        best.map(|(_, mac)| mac)
    }

    fn verify_capture(&self) -> Verify {
        if self.simulated() {
            return Verify { m1: 1, m2: 1, m3: 1, m4: 1, eapol: 4 };
        }
        let cap = self.capture_cap();
        let bssid = self.target.as_ref().map(|t| t.bssid.clone()).unwrap_or_default();
        crate::capture::verify(&cap, &bssid).unwrap_or_default()
    }

    fn target_index(&self) -> usize {
        match &self.target {
            Some(t) => self.aps.iter().position(|a| a.bssid == t.bssid).unwrap_or(0),
            None => 0,
        }
    }
}

/// 0600 on the exported file: it is the one artefact that carries a plaintext.
fn write_private(path: &std::path::Path, body: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, body)?;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

/// What an auto run still has to do before it can start on a network. Pressing
/// the auto key from a cold start has to bring up monitor mode and the scan
/// itself; sending the user to do that by hand is the manual path with a
/// different name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoNeed {
    /// No monitor interface yet.
    Monitor,
    /// Monitor mode is on, but nothing has been scanned.
    Scan,
    /// Both done: a network can be picked.
    Ready,
}

pub fn auto_need(no_networks: bool, have_monitor: bool, scanning: bool) -> AutoNeed {
    if !have_monitor {
        AutoNeed::Monitor
    } else if no_networks && !scanning {
        AutoNeed::Scan
    } else {
        AutoNeed::Ready
    }
}

#[cfg(test)]
mod auto_cold_start_tests {
    use super::*;

    #[test]
    fn the_auto_run_starts_from_cold_with_monitor_mode() {
        assert_eq!(auto_need(true, false, false), AutoNeed::Monitor);
    }

    #[test]
    fn with_monitor_mode_on_it_starts_the_scan_itself() {
        assert_eq!(auto_need(true, true, false), AutoNeed::Scan);
    }

    #[test]
    fn a_running_scan_is_not_started_twice() {
        assert_eq!(auto_need(true, true, true), AutoNeed::Ready);
    }

    #[test]
    fn networks_on_screen_mean_the_run_can_begin() {
        assert_eq!(auto_need(false, true, false), AutoNeed::Ready);
    }
}

/// What to say after asking airmon-ng to stop a monitor interface: the state
/// the system reports, never the state we asked for.
pub fn handback_message(
    mon: &str,
    after: &crate::probe::InterfaceState,
    tool_text: &str,
) -> (String, bool) {
    use crate::probe::InterfaceState;
    match after {
        InterfaceState::Missing => {
            (format!("{mon} is gone, so the adapter is out of monitor mode"), true)
        }
        InterfaceState::Monitor => (
            format!("{mon} is still a monitor interface: airmon-ng stop did not take effect"),
            false,
        ),
        InterfaceState::Managed => (format!("{mon} is back to managed mode"), true),
        InterfaceState::Other(kind) => (format!("{mon} is now type {kind}"), true),
        InterfaceState::Unknown(why) => (
            format!(
                "could not read what {mon} is now ({why}); airmon-ng said: {}",
                tool_text.lines().rev().take(1).collect::<Vec<_>>().join(" ")
            ),
            false,
        ),
    }
}

#[cfg(test)]
mod handback_tests {
    use super::*;
    use crate::probe::InterfaceState;

    #[test]
    fn a_stopped_interface_is_reported_gone_not_stopped() {
        let (msg, ok) = handback_message("wlan1mon", &InterfaceState::Missing, "");
        assert!(ok);
        assert!(msg.contains("gone"), "{msg}");
    }

    #[test]
    fn an_interface_still_in_monitor_mode_is_not_called_restored() {
        let (msg, ok) = handback_message("wlan1mon", &InterfaceState::Monitor, "");
        assert!(!ok, "still monitor is not a success");
        assert!(msg.contains("still a monitor interface"), "{msg}");
    }

    #[test]
    fn a_managed_interface_is_reported_as_managed() {
        let (msg, ok) = handback_message("wlan1", &InterfaceState::Managed, "");
        assert!(ok);
        assert!(msg.contains("managed"), "{msg}");
    }

    #[test]
    fn an_unreadable_state_is_not_a_success() {
        let (msg, ok) = handback_message(
            "wlan1mon",
            &InterfaceState::Unknown("iw is not installed".to_string()),
            "airmon-ng: whatever",
        );
        assert!(!ok);
        assert!(msg.contains("iw is not installed"), "{msg}");
    }
}

#[cfg(test)]
mod deauth_target_tests {
    use super::*;
    use crate::model::Ap;

    fn ap(ssid: &str, bssid: &str) -> Ap {
        Ap {
            ssid: ssid.to_string(),
            bssid: bssid.to_string(),
            channel: 6,
            ..Default::default()
        }
    }

    #[test]
    fn during_a_run_the_frames_go_to_the_runs_target_not_the_highlighted_row() {
        let run = ap("Ahmed_Home", "5C:A6:E6:1B:22:0A");
        // the deauth screen's own list, with a neighbour on the highlighted row
        let neighbour = ap("Neighbour", "F0:9F:C2:11:22:33");
        let chosen = App::deauth_target(Some(&run), Some(&neighbour), true)
            .expect("a run always has its own target");
        assert_eq!(chosen.bssid, "5C:A6:E6:1B:22:0A");
        assert_ne!(chosen.bssid, neighbour.bssid, "a neighbour must never be the target of the run's frames");
    }

    #[test]
    fn a_run_with_no_target_sends_nothing() {
        let neighbour = ap("Neighbour", "F0:9F:C2:11:22:33");
        let err = App::deauth_target(None, Some(&neighbour), true)
            .expect_err("without a run target there is nothing to send to");
        assert!(err.contains("no target"), "{err}");
    }

    #[test]
    fn the_deauth_screen_still_uses_the_row_the_person_picked() {
        let picked = ap("Neighbour", "F0:9F:C2:11:22:33");
        let chosen = App::deauth_target(None, Some(&picked), false).unwrap();
        assert_eq!(chosen.bssid, "F0:9F:C2:11:22:33");
        assert!(App::deauth_target(None, None, false).is_err());
    }
}

#[cfg(test)]
mod prepare_steps_tests {
    use super::*;

    #[test]
    fn preparation_never_claims_an_install_that_did_not_run() {
        let lines = App::prepare_steps(false, 4, 4, 0);
        assert!(
            lines.iter().any(|l| l.contains("the install did not run")),
            "the step has to say the install did not run: {lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.contains("installed")),
            "and it must not say anything was installed: {lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("no wordlist download was started")),
            "a download that was not started cannot be reported as done: {lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("downloaded")), "{lines:?}");
    }

    #[test]
    fn preparation_says_what_it_did_when_it_did_it() {
        let lines = App::prepare_steps(true, 4, 1, 3);
        assert!(lines.iter().any(|l| l.contains("apt ran for 4 missing tool(s), 1 still missing")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("3 wordlist(s) queued, downloading now")), "{lines:?}");
    }

    #[test]
    fn preparation_with_nothing_missing_says_so_without_claiming_work() {
        let lines = App::prepare_steps(false, 0, 0, 0);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("every tool in the table is present"));
        assert!(lines[1].contains("no wordlist download was started"));
    }
}

#[cfg(test)]
mod monitor_guard_tests {
    //! A real tool needs a monitor interface. Handing it the managed one is the
    //! fault that made every path fail the same way on every network.

    use super::*;
    use crate::engine::Engine;

    fn app_with_a_real_engine() -> App {
        let probe = crate::probe::Probe::run();
        let session = crate::session::Session::new("test").unwrap();
        App::new(probe, session, Engine::new(false))
    }

    fn app_running() -> App {
        let probe = crate::probe::Probe::run();
        let session = crate::session::Session::new("test").unwrap();
        let mut app = App::new(probe, session, Engine::new(true));
        app.iface = Some("wlan0".to_string());
        app
    }

    fn says_monitor(app: &App) -> bool {
        let said = app.message.clone().unwrap_or_default().to_lowercase();
        said.contains("monitor")
    }

    #[test]
    fn the_pmkid_leg_refuses_an_interface_that_is_not_in_monitor_mode() {
        let mut app = app_with_a_real_engine();
        app.mon = Some("no-such-radio0".to_string());
        app.iface = Some("no-such-radio0".to_string());
        app.run_pmkid();
        assert!(
            app.pmkid_job.is_none(),
            "hcxdumptool was started on an interface that is not in monitor mode"
        );
        assert!(says_monitor(&app), "the reason did not name monitor mode: {:?}", app.message);
    }

    #[test]
    fn the_wps_attack_uses_the_channel_wash_printed() {
        let mut app = app_running();
        app.mon = Some("wlan0mon".to_string());
        app.wps_rows = vec![crate::model::WpsRow {
            bssid: "5C:A6:E6:1B:22:0A".to_string(),
            channel: 11,
            ssid: "Ahmed".to_string(),
            locked: false,
            vendor: "Cisco".to_string(),
        }];
        app.wps_sel = 0;
        app.wps_attack(crate::attacks::WpsMode::PixieDust);
        assert!(app.wps_attack_job.is_some(), "the attack did not start: {:?}", app.message);
    }

    #[test]
    fn the_wps_attack_refuses_a_row_whose_channel_nothing_knows() {
        let mut app = app_running();
        app.mon = Some("wlan0mon".to_string());
        app.wps_rows = vec![crate::model::WpsRow {
            bssid: "5C:A6:E6:1B:22:0A".to_string(),
            channel: 0,
            ssid: "Ahmed".to_string(),
            locked: false,
            vendor: "Cisco".to_string(),
        }];
        app.wps_sel = 0;
        app.wps_attack(crate::attacks::WpsMode::PixieDust);
        assert!(app.wps_attack_job.is_none(), "reaver was sent to a guessed channel");
        let said = app.message.clone().unwrap_or_default().to_lowercase();
        assert!(said.contains("channel"), "the reason did not name the channel: {said:?}");
    }

    #[test]
    fn the_pmkid_leg_stops_the_scan_that_holds_the_radio() {
        let mut app = app_running();
        app.mon = Some("wlan0mon".to_string());
        app.scanning = true;
        app.run_pmkid();
        assert!(!app.scanning, "the scan was left running while hcxdumptool took the radio");
    }

    #[test]
    fn the_wash_leg_stops_the_capture_that_holds_the_radio() {
        let mut app = app_running();
        app.mon = Some("wlan0mon".to_string());
        app.capturing = true;
        app.run_wps();
        assert!(!app.capturing, "the capture was left running while wash took the radio");
    }

    #[test]
    fn the_wash_leg_refuses_an_interface_that_is_not_in_monitor_mode() {
        let mut app = app_with_a_real_engine();
        app.mon = Some("no-such-radio0".to_string());
        app.iface = Some("no-such-radio0".to_string());
        app.run_wps();
        assert!(app.wps_job.is_none(), "wash was started on a managed interface");
        assert!(says_monitor(&app), "the reason did not name monitor mode: {:?}", app.message);
    }
}

#[cfg(test)]
mod channel_claim_tests {
    use super::*;
    use crate::engine::Engine;

    fn app_with_a_real_engine() -> App {
        let probe = crate::probe::Probe::run();
        let session = crate::session::Session::new("test").unwrap();
        App::new(probe, session, Engine::new(false))
    }

    #[test]
    fn the_app_does_not_move_the_channel_of_a_running_capture() {
        let mut app = app_with_a_real_engine();
        app.capturing = true;
        assert!(
            !app.may_set_channel(),
            "the app would move the channel out from under a running capture"
        );
        app.capturing = false;
        assert!(app.may_set_channel(), "with no capture running the channel is the app's to set");
    }
}
