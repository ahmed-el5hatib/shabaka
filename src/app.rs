//! Application state, the step gates, and key handling.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crossterm::event::{KeyCode, KeyModifiers};
use ratatui::widgets::ListState;

use crate::engine::{Engine, Job};
use crate::capture::{Pmf, Verify};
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
    Preflight,
    Adapters,
    Monitor,
    Scan,
    Target,
    Capture,
    Deauth,
    Pmkid,
    Wps,
    Wordlist,
    Builder,
    Tools,
    Devices,
    Coverage,
    Report,
}

pub struct Entry {
    pub key: char,
    pub label: &'static str,
    pub note: &'static str,
}

pub const MENU: &[Entry] = &[
    Entry { key: 'p', label: "Preflight", note: "adapters, capabilities, toolchain" },
    Entry { key: 'a', label: "Adapters", note: "pick the card" },
    Entry { key: 'm', label: "Monitor mode", note: "on, and always back to managed" },
    Entry { key: 's', label: "Scan", note: "BSSID, channel, encryption, clients" },
    Entry { key: 't', label: "Target", note: "pick one, lock the channel" },
    Entry { key: 'h', label: "Handshake", note: "capture, then check the capture" },
    Entry { key: 'd', label: "Deauth", note: "bounded frames, own network only" },
    Entry { key: 'k', label: "PMKID", note: "no client needed" },
    Entry { key: 'w', label: "WPS", note: "check which APs answer" },
    Entry { key: 'l', label: "Wordlist", note: "run a list, export for hashcat" },
    Entry { key: 'b', label: "Builder", note: "download, merge, mutate, count first" },
    Entry { key: 'o', label: "Tools", note: "what is missing, and the apt line" },
    Entry { key: 'n', label: "Devices", note: "who is on the network, what they expose" },
    Entry { key: 'v', label: "Coverage", note: "signal per network over time" },
    Entry { key: 'r', label: "Report", note: "the session, written down" },
];

/// One letter per screen, so the menu does not depend on the arrow keys alone.
pub fn shortcut(key: char) -> Option<usize> {
    let index = match key {
        'p' => 0,
        'a' => 1,
        'm' => 2,
        's' => 3,
        't' => 4,
        'h' => 5,
        'd' => 6,
        'k' => 7,
        'w' => 8,
        'l' => 9,
        'b' => 10,
        'o' => 11,
        'n' => 12,
        'v' => 13,
        'r' => 14,
        _ => return None,
    };
    Some(index)
}

pub fn screen_for(index: usize) -> Screen {
    match index {
        0 => Screen::Preflight,
        1 => Screen::Adapters,
        2 => Screen::Monitor,
        3 => Screen::Scan,
        4 => Screen::Target,
        5 => Screen::Capture,
        6 => Screen::Deauth,
        7 => Screen::Pmkid,
        8 => Screen::Wps,
        9 => Screen::Wordlist,
        10 => Screen::Builder,
        11 => Screen::Tools,
        12 => Screen::Devices,
        13 => Screen::Coverage,
        _ => Screen::Report,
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
    pub deauth_frames: u32,
    pub deauth_sel: usize,
    pub deauth_job: Option<Job>,
    pub deauth_note: Option<String>,
    pub pmkid_job: Option<Job>,
    pub pmkid_note: Option<String>,
    pub wps_job: Option<Job>,
    pub wps_rows: Vec<WpsRow>,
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
        let starter = session.path("wordlists/starter.txt");
        let _ = std::fs::create_dir_all(session.path("wordlists"));
        let _ = std::fs::write(&starter, wordlist::starter_text());
        let lists = vec![ListEntry {
            label: format!("starter list ({})", wordlist::count_lines(&starter)),
            path: starter,
            entries: wordlist::count_lines(&session.path("wordlists/starter.txt")),
            origin: "shipped".to_string(),
        }];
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
            deauth_frames: 64,
            deauth_sel: 0,
            deauth_job: None,
            deauth_note: None,
            pmkid_job: None,
            pmkid_note: None,
            wps_job: None,
            wps_rows: Vec::new(),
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
            });
            app.probe
                .notes
                .insert(0, "(simulated) the adapter and toolchain on this screen are synthetic".to_string());
            app.message = Some("simulated engine: no radio is touched".to_string());
        }
        app
    }

    pub fn selected(&self) -> usize {
        self.menu.selected().unwrap_or(0)
    }

    pub fn simulated(&self) -> bool {
        self.engine.simulated()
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

    /// True when a step that needs the radio can run.
    pub fn radio_ready(&self) -> bool {
        self.simulated() || (!self.probe.adapters.is_empty() && self.probe.suite_present())
    }

    pub fn blocker(&self) -> Option<String> {
        if self.simulated() {
            return None;
        }
        if self.probe.adapters.is_empty() {
            return Some("no wireless adapter on this machine".to_string());
        }
        if !self.probe.suite_present() {
            return Some("the aircrack-ng suite is not installed (see Tools)".to_string());
        }
        if self.iface.is_none() {
            return Some("pick an adapter first".to_string());
        }
        if self.mon.is_none() {
            return Some("turn monitor mode on first".to_string());
        }
        None
    }

    fn log(&mut self, step: &str, detail: impl Into<String>, ok: bool) {
        self.session.log(step, detail, ok);
    }

    // ---- actions -------------------------------------------------------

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
                    Err(e) => self.log("network-manager", format!("nmcli failed: {e}"), false),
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
                        self.log("monitor", format!("airmon-ng start {iface} -> {parsed}"), true);
                        self.mon = Some(parsed);
                    } else {
                        let tail: String = text.lines().rev().take(2).collect::<Vec<_>>().join(" | ");
                        self.log("monitor", format!("airmon-ng failed: {tail}"), false);
                        self.message = Some(format!("airmon-ng could not enable monitor mode: {tail}"));
                    }
                }
                Err(e) => {
                    self.log("monitor", format!("airmon-ng failed: {e}"), false);
                    self.message = Some(format!("airmon-ng failed: {e}"));
                }
            }
        } else {
            self.mon = Some(mon.clone());
            self.log("monitor", format!("(simulated) monitor interface {mon}"), true);
        }
    }

    pub fn disable_monitor(&mut self) {
        if let Some(mon) = self.mon.clone() {
            let simulated = self.simulated();
            if simulated {
                self.log("monitor", format!("(simulated) airmon-ng stop {mon}"), true);
            } else {
                let _ = std::process::Command::new("airmon-ng").args(["stop", &mon]).output();
                self.log("monitor", format!("airmon-ng stop {mon}"), true);
            }
            if self.nm_released {
                if let Some(iface) = self.iface.clone() {
                    if !simulated {
                        let _ = std::process::Command::new("nmcli")
                            .args(["device", "set", &iface, "managed", "yes"])
                            .output();
                    }
                    self.log("network-manager", format!("{iface} handed back to NetworkManager"), true);
                    self.nm_released = false;
                }
            }
        }
        self.mon = None;
        self.restored = true;
    }

    pub fn start_scan(&mut self) {
        let iface = match self.mon.clone().or_else(|| self.iface.clone()) {
            Some(i) => i,
            None => {
                self.message = Some("pick an adapter and turn monitor mode on first".to_string());
                return;
            }
        };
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
            self.stop_scan();
            self.message = Some("target locked, channel set".to_string());
        }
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
            let scan_cap = self.session.path("scan/scan-01.cap");
            crate::capture::pmf(&scan_cap, &target.bssid).unwrap_or(Pmf::Unknown)
        };
        let client = self.best_client(&target.bssid);
        self.log(
            "capture",
            format!("{}; client {}", pmf.label(), client.clone().unwrap_or_else(|| "none visible".into())),
            true,
        );
        self.run.begin(pmf, client);
        let dir = self.session.dir.clone();
        match self.engine.start_capture(&iface, &target.bssid, target.channel, &dir) {
            Ok(()) => {
                self.capturing = true;
                self.log(
                    "capture",
                    format!("capturing {} on channel {}", target.ssid, target.channel),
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
        let target = match self.aps.get(self.deauth_sel).cloned() {
            Some(ap) => ap,
            None => {
                self.message = Some("scan first: the network is picked from the list".to_string());
                return;
            }
        };
        self.target = Some(target.clone());
        let iface = match self.mon.clone().or_else(|| self.iface.clone()) {
            Some(i) => i,
            None => {
                self.message = Some("turn monitor mode on first".to_string());
                return;
            }
        };
        self.log(
            "deauth",
            format!("{} frames at {} ({})", self.deauth_frames, target.bssid, target.ssid),
            true,
        );
        self.deauth_note = Some(format!("sending {} frames", self.deauth_frames));
        self.deauth_job = Some(self.engine.deauth(&iface, &target.bssid, &target.ssid, None, self.deauth_frames));
    }

    pub fn run_pmkid(&mut self) {
        let iface = match self.mon.clone().or_else(|| self.iface.clone()) {
            Some(i) => i,
            None => {
                self.message = Some("turn monitor mode on first".to_string());
                return;
            }
        };
        let dir = self.session.dir.clone();
        self.log("pmkid", format!("hcxdumptool on {iface}"), true);
        self.pmkid_note = Some("listening".to_string());
        self.pmkid_job = Some(self.engine.pmkid(&iface, &dir));
    }

    pub fn run_wps(&mut self) {
        let iface = match self.mon.clone().or_else(|| self.iface.clone()) {
            Some(i) => i,
            None => {
                self.message = Some("turn monitor mode on first".to_string());
                return;
            }
        };
        self.log("wps", format!("wash on {iface}"), true);
        self.wps_job = Some(self.engine.wps(&iface));
    }

    pub fn add_generated_list(&mut self) {
        let ssid = self.target.as_ref().map(|t| t.ssid.clone()).unwrap_or_default();
        if ssid.is_empty() {
            self.message = Some("pick a target first".to_string());
            return;
        }
        let profile = self.builder.profile;
        let words = wordlist::generate_from_ssid(&ssid, profile);
        let path = self.session.path(&format!("wordlists/targeted-{ssid}.txt"));
        let body = words.join("\n");
        match self.session.write_text(&format!("wordlists/targeted-{ssid}.txt"), &body) {
            Ok(p) => {
                self.log("wordlist", format!("targeted list for {ssid}: {} entries", words.len()), true);
                self.lists.push(ListEntry {
                    label: format!("targeted {ssid} ({} / {})", words.len(), profile.label()),
                    path: p,
                    entries: words.len(),
                    origin: "generated".to_string(),
                });
                self.list_sel = self.lists.len() - 1;
                let _ = path;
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
        if self.handshakes == 0 && self.pmkid_job.is_none() {
            self.message = Some("no handshake captured yet".to_string());
            return;
        }
        let list = match self.lists.get(self.list_sel) {
            Some(l) => l.clone(),
            None => return,
        };
        let cap = self.session.path("captures/handshake-01.cap");
        self.log(
            "crack",
            format!("{} ({} entries) against {}", list.label, list.entries, target.ssid),
            true,
        );
        self.found = None;
        self.crack_secs = 0.0;
        self.crack_note = Some("running".to_string());
        self.crack_job = Some(self.engine.crack(&cap, &target.bssid, &list.path));
    }

    pub fn export_hashcat(&mut self) {
        let cap = self.session.path("captures/handshake-01.cap");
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
        let dir = self.session.dir.join("wordlists");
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
        let path = self.session.path("wordlists/built.txt");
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

    pub fn download_source(&mut self, id: &'static str) {
        if self.builder.job.is_some() {
            return;
        }
        let Some(src) = wordlist::source(id) else { return };
        let dest = self.session.path(&format!("wordlists/downloads/{id}.txt"));
        let url = src.url;
        self.builder.note = Some(format!("downloading {}", src.label));
        self.builder.job = Some(Job::spawn(move |_tx| {
            let bytes = wordlist::download(url, &dest)?;
            Ok(format!("{} downloaded, {}", id, wordlist::human_bytes(bytes)))
        }));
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

    pub fn write_report(&mut self) {
        let target = self.target.clone().unwrap_or_default();
        let report = Report {
            ssid: target.ssid.clone(),
            bssid: target.bssid.clone(),
            channel: target.channel,
            encryption: target.encryption(),
            handshake: self.handshakes > 0,
            handshakes: self.handshakes,
            pmkid: self.pmkid_note.as_deref().map(|n| n.contains("captured")).unwrap_or(false),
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
        };
        let body = report.markdown();
        match self.session.write_text("report.md", &body) {
            Ok(path) => {
                self.log("report", format!("written to {}", path.display()), true);
                self.report_path = Some(path);
                self.report_text = body;
            }
            Err(e) => self.message = Some(e.to_string()),
        }
    }

    pub fn shutdown(&mut self) {
        self.stop_scan();
        self.stop_capture();
        if self.mon.is_some() {
            self.disable_monitor();
        }
        self.log("session", format!("ended after {}s", self.session.elapsed_secs()), true);
    }

    // ---- periodic work -------------------------------------------------

    pub fn tick(&mut self) {
        self.ticks += 1;

        if self.scanning {
            if let Some(why) = self.engine.scan_exit() {
                self.log("scan", format!("failed: {why}"), false);
                self.message = Some(why);
                self.scanning = false;
            }
        }
        if self.capturing {
            if let Some(why) = self.engine.capture_exit() {
                self.log("capture", format!("failed: {why}"), false);
                self.message = Some(why);
                self.capturing = false;
            }
        }
        if self.scanning {
            let aps = self.engine.poll_scan();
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
                    self.log("capture", format!("verified: {}", verify.summary()), verify.complete());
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
                    Err(e) => format!("failed: {e}"),
                });
                self.deauth_job = None;
                if self.capturing {
                    self.run.mark_deauth_done();
                }
            }
        }
        if let Some(job) = self.pmkid_job.as_mut() {
            job.poll();
            if let Some(result) = job.result.clone() {
                self.pmkid_note = Some(match result {
                    Ok(m) => m,
                    Err(e) => format!("no PMKID: {e}"),
                });
                let note = self.pmkid_note.clone().unwrap_or_default();
                self.log("pmkid", note.clone(), !note.starts_with("no PMKID"));
                self.pmkid_job = None;
            }
        }
        if let Some(job) = self.wps_job.as_mut() {
            job.poll();
            if let Some(result) = job.result.clone() {
                self.wps_rows = Engine::wps_rows(job);
                self.log("wps", format!("{} access point(s)", self.wps_rows.len()), result.is_ok());
                self.wps_job = None;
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
        if self.screen == Screen::Menu {
            match code {
                KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
                KeyCode::Up | KeyCode::Char('k') => {
                    let idx = self.move_in(MENU.len(), self.selected(), -1);
                    self.menu.select(Some(idx));
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let idx = self.move_in(MENU.len(), self.selected(), 1);
                    self.menu.select(Some(idx));
                }
                KeyCode::Char(c) if shortcut(c).is_some() => {
                    let index = shortcut(c).unwrap();
                    self.menu.select(Some(index));
                    self.screen = screen_for(index);
                    if self.screen == Screen::Deauth {
                        self.deauth_sel = self.target_index();
                        self.deauth_note = None;
                    }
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
        if code == KeyCode::Char('q') {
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

        match self.screen {
            Screen::Adapters => match code {
                KeyCode::Up => {
                    self.adapter_sel = self.move_in(self.probe.adapters.len(), self.adapter_sel, -1)
                }
                KeyCode::Down => {
                    self.adapter_sel = self.move_in(self.probe.adapters.len(), self.adapter_sel, 1)
                }
                KeyCode::Enter => {
                    if let Some(adapter) = self.probe.adapters.get(self.adapter_sel) {
                        self.iface = Some(adapter.name.clone());
                        self.log("adapter", format!("selected {}", adapter.name), true);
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
                KeyCode::Down => self.builder.row = (self.builder.row + 1).min(3),
                KeyCode::Left => self.builder.profile = self.builder.profile.next(),
                KeyCode::Right => self.builder.profile = self.builder.profile.next(),
                KeyCode::Char('p') => self.build_plan(),
                KeyCode::Char('b') => self.commit_plan(),
                KeyCode::Char('s') => self.refresh_sizes(),
                KeyCode::Char('d') => {
                    let ids: Vec<&'static str> = self.builder.sources.clone();
                    if let Some(id) = ids.first() {
                        self.download_source(id);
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
                KeyCode::Enter => {
                    if self.tools_pending == Some(self.tools_sel) {
                        self.install_tool(self.tools_sel);
                    } else {
                        self.tools_pending = Some(self.tools_sel);
                        self.tools_input.clear();
                    }
                }
                KeyCode::Backspace => self.tools_input.backspace(),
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
            Screen::Coverage => match code {
                KeyCode::Char('r') => {
                    self.coverage.clear();
                    self.message = Some("coverage history cleared".to_string());
                }
                _ => {}
            },
            Screen::Report => match code {
                KeyCode::Enter | KeyCode::Char('w') => self.write_report(),
                _ => {}
            },
            Screen::Preflight | Screen::Menu => {}
        }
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
        let cap = self.session.path("captures/handshake-01.cap");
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
