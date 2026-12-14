//! What this machine can actually do: adapters, monitor-mode support, the
//! aircrack-ng toolchain, and privileges.
//!
//! Everything here is read from the system, never assumed.

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Monitor {
    Supported,
    NotSupported,
    Unknown(String),
}

impl Monitor {
    pub fn label(&self) -> String {
        match self {
            Monitor::Supported => "monitor mode: supported".to_string(),
            Monitor::NotSupported => "monitor mode: not supported".to_string(),
            Monitor::Unknown(why) => format!("monitor mode: unknown ({why})"),
        }
    }
    pub fn ok(&self) -> Option<bool> {
        match self {
            Monitor::Supported => Some(true),
            Monitor::NotSupported => Some(false),
            Monitor::Unknown(_) => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Adapter {
    pub name: String,
    pub driver: Option<String>,
    pub monitor: Monitor,
    /// The cards-table row for this driver, when the table has one. The row is
    /// what says whether the driver can inject frames.
    pub card: Option<&'static crate::cards::Card>,
}

impl Adapter {
    /// Monitor mode is not the question: a card that cannot inject frames gets
    /// through the scan and then fails at deauth, WPS, PMKID or the twin.
    pub fn cannot_inject(&self) -> bool {
        matches!(self.card, Some(card) if card.injection == crate::cards::Status::No)
    }

    pub fn injection_label(&self) -> String {
        match self.card {
            Some(card) => format!("injection: {}", card.injection.label()),
            None => "injection: unknown (driver not in the cards table)".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToolCheck {
    pub name: &'static str,
    pub present: bool,
    pub path: Option<PathBuf>,
}

/// Processes that hold a wireless card, on Kali installed directly as well as
/// in a container: NetworkManager is not the only one.
pub fn managers() -> Vec<&'static str> {
    let names = ["NetworkManager", "wpa_supplicant", "systemd-networkd", "iwd"];
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(comm) = fs::read_to_string(format!("/proc/{name}/comm")) {
                let comm = comm.trim();
                for candidate in names {
                    if comm == candidate && !found.contains(&candidate) {
                        found.push(candidate);
                    }
                }
            }
        }
    }
    found
}

pub const TOOLS: &[&str] = &[
    "airmon-ng",
    "airodump-ng",
    "aireplay-ng",
    "aircrack-ng",
    "iw",
    "rfkill",
];

#[derive(Debug, Clone)]
pub struct Probe {
    pub adapters: Vec<Adapter>,
    pub tools: Vec<ToolCheck>,
    pub root: bool,
    pub capabilities: u64,
    pub notes: Vec<String>,
}

impl Probe {
    pub fn run() -> Self {
        let has_iw = which("iw").is_some();
        let adapters = list_adapters(has_iw);
        let tools: Vec<ToolCheck> = TOOLS
            .iter()
            .map(|name| {
                let path = which(name);
                ToolCheck { name, present: path.is_some(), path }
            })
            .collect();

        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let root = status
            .lines()
            .find(|l| l.starts_with("Uid:"))
            .and_then(|l| l.split_whitespace().nth(1).map(|s| s == "0"))
            .unwrap_or(false);
        let capabilities = status
            .lines()
            .find(|l| l.starts_with("CapEff:"))
            .and_then(|l| u64::from_str_radix(l.split_whitespace().nth(1).unwrap_or("0"), 16).ok())
            .unwrap_or(0);

        let mut notes = Vec::new();
        // A second adapter is the normal laptop case: the built-in Intel part
        // plus a USB stick. Say which one to pick, before anything runs.
        if adapters.len() > 1 {
            match recommended(&adapters) {
                Some(best) => notes.push(format!(
                    "recommended adapter: {} ({}) - it is the one that can inject frames",
                    best.name,
                    best.driver.clone().unwrap_or_else(|| "driver unknown".into())
                )),
                None => notes.push(
                    "none of these adapters is in the cards table as able to inject frames, so nothing that sends frames can run yet".to_string(),
                ),
            }
        }
        for a in adapters.iter().filter(|a| a.cannot_inject()) {
            notes.push(format!(
                "{} ({}) cannot inject frames: monitor mode and the scan work, and deauth, WPS, PMKID and the enterprise twin will fail on it. listening only",
                a.name,
                a.driver.clone().unwrap_or_else(|| "driver unknown".into())
            ));
        }
        if adapters.is_empty() {
            notes.push("no wireless adapter on this machine".to_string());
        }
        if !has_iw {
            notes.push("iw is not installed, so monitor-mode support cannot be read".to_string());
        }
        if capabilities == 0 && !root {
            notes.push("no capabilities in this process, so monitor mode and raw capture cannot start".to_string());
        }
        let missing: Vec<&str> = tools.iter().filter(|t| !t.present).map(|t| t.name).collect();
        if !missing.is_empty() {
            notes.push(format!("missing tools: {}", missing.join(", ")));
        }

        Probe { adapters, tools, root, capabilities, notes }
    }

    /// The adapter to pick when there is more than one: the first that is
    /// reported able to inject, then one the table is unsure about, then any
    /// adapter the table does not know, and never one the table says cannot.
    pub fn recommended(&self) -> Option<&Adapter> {
        recommended(&self.adapters)
    }

    pub fn suite_present(&self) -> bool {
        ["airmon-ng", "airodump-ng", "aireplay-ng", "aircrack-ng"]
            .iter()
            .all(|n| self.tools.iter().any(|t| t.name == *n && t.present))
    }

    pub fn missing_count(&self) -> usize {
        self.tools.iter().filter(|t| !t.present).count()
    }

    /// One line for the status bar.
    pub fn summary(&self) -> String {
        let adapters = match self.adapters.len() {
            0 => "no wireless adapter".to_string(),
            1 => "1 wireless adapter".to_string(),
            n => format!("{n} wireless adapters"),
        };
        let suite = if self.suite_present() { "aircrack-ng found" } else { "aircrack-ng missing" };
        let privs = if self.root { "root" } else { "not root" };
        format!("{adapters} · {suite} · {privs}")
    }

    pub fn as_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("shabaka {} preflight\n", env!("CARGO_PKG_VERSION")));
        out.push_str(&format!("kernel: {}\n", read_first("/proc/sys/kernel/osrelease")));
        out.push_str("\nadapters\n");
        if self.adapters.is_empty() {
            out.push_str("  none\n");
        }
        for a in &self.adapters {
            out.push_str(&format!(
                "  {}  driver={}  {}  {}\n",
                a.name,
                a.driver.clone().unwrap_or_else(|| "unknown".into()),
                a.monitor.label(),
                a.injection_label()
            ));
        }
        out.push_str("\ntoolchain\n");
        for t in &self.tools {
            out.push_str(&format!(
                "  {:<12} {}\n",
                t.name,
                match &t.path {
                    Some(p) => p.display().to_string(),
                    None => "missing".to_string(),
                }
            ));
        }
        out.push_str(&format!("\nprivileges\n  root={}  capeff=0x{:x}\n", self.root, self.capabilities));
        if !self.notes.is_empty() {
            out.push_str("\nnotes\n");
            for n in &self.notes {
                out.push_str(&format!("  - {n}\n"));
            }
        }
        out
    }
}

fn recommended(adapters: &[Adapter]) -> Option<&Adapter> {
    use crate::cards::Status;
    let rank = |a: &Adapter| match a.card.map(|c| c.injection) {
        Some(Status::Reported) => 0,
        Some(Status::Uncertain) => 1,
        None => 2,
        Some(Status::No) => 3,
    };
    adapters.iter().filter(|a| !a.cannot_inject()).min_by_key(|a| rank(a))
}

fn read_first(path: &str) -> String {
    fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_else(|_| "unknown".into())
}

fn list_adapters(has_iw: bool) -> Vec<Adapter> {
    let mut out = Vec::new();
    let entries = match fs::read_dir("/sys/class/net") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let base = format!("/sys/class/net/{name}");
        let wireless = fs::metadata(format!("{base}/wireless")).is_ok()
            || fs::symlink_metadata(format!("{base}/phy80211")).is_ok();
        if !wireless {
            continue;
        }
        let driver = fs::read_link(format!("{base}/device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()));
        let monitor = if has_iw {
            match fs::read_link(format!("{base}/phy80211"))
                .ok()
                .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()))
            {
                Some(phy) => read_monitor_support(&phy),
                None => Monitor::Unknown("no phy80211 link".to_string()),
            }
        } else {
            Monitor::Unknown("iw not installed".to_string())
        };
        let card = driver.as_deref().and_then(crate::cards::lookup);
        out.push(Adapter { name, driver, monitor, card });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn read_monitor_support(phy: &str) -> Monitor {
    let output = match Command::new("iw").args(["phy", phy, "info"]).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        Ok(o) => return Monitor::Unknown(format!("iw exited {}", o.status.code().unwrap_or(-1))),
        Err(e) => return Monitor::Unknown(format!("iw failed: {e}")),
    };
    let mut in_modes = false;
    for line in output.lines() {
        let t = line.trim();
        if t.starts_with("Supported interface modes") {
            in_modes = true;
            continue;
        }
        if in_modes {
            if t.starts_with('*') {
                if t.contains("monitor") {
                    return Monitor::Supported;
                }
            } else if !t.is_empty() {
                break;
            }
        }
    }
    Monitor::NotSupported
}

pub fn which(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, driver: &str, monitor: Monitor) -> Adapter {
        Adapter {
            name: name.to_string(),
            driver: Some(driver.to_string()),
            monitor,
            card: crate::cards::lookup(driver),
        }
    }

    fn probe_with(adapters: Vec<Adapter>) -> Probe {
        Probe { adapters, tools: Vec::new(), root: true, capabilities: 1, notes: Vec::new() }
    }

    #[test]
    fn the_intel_part_is_marked_as_unable_to_inject() {
        let a = adapter("wlan0", "iwlwifi", Monitor::Supported);
        assert!(a.cannot_inject(), "iwlwifi cannot inject frames");
        assert!(a.injection_label().contains("not supported"), "{}", a.injection_label());
    }

    #[test]
    fn the_usb_adapter_is_recommended_over_the_built_in_one() {
        let p = probe_with(vec![
            adapter("wlan0", "iwlwifi", Monitor::Supported),
            adapter("wlan1", "rt2800usb", Monitor::Supported),
        ]);
        assert_eq!(p.recommended().map(|a| a.name.as_str()), Some("wlan1"));
    }

    #[test]
    fn a_lone_intel_adapter_is_never_recommended() {
        let p = probe_with(vec![adapter("wlan0", "iwlwifi", Monitor::Supported)]);
        assert!(p.recommended().is_none(), "monitor mode alone must not make it the pick");
    }

    #[test]
    fn the_preflight_text_says_injection_for_every_adapter() {
        let p = probe_with(vec![adapter("wlan0", "iwlwifi", Monitor::Supported)]);
        let text = p.as_text();
        assert!(text.contains("injection: not supported"), "{text}");
    }

    #[test]
    fn two_adapters_get_a_recommendation_and_a_warning_in_the_notes() {
        let mut p = probe_with(vec![
            adapter("wlan0", "iwlwifi", Monitor::Supported),
            adapter("wlan1", "rt2800usb", Monitor::Supported),
        ]);
        if p.adapters.len() > 1 {
            if let Some(best) = recommended(&p.adapters) {
                p.notes.push(format!("recommended adapter: {} ({})", best.name, "x"));
            }
        }
        for a in p.adapters.iter().filter(|a| a.cannot_inject()) {
            p.notes.push(format!("{} cannot inject frames", a.name));
        }
        let joined = p.notes.join("\n");
        assert!(joined.contains("recommended adapter: wlan1"), "{joined}");
        assert!(joined.contains("wlan0 cannot inject frames"), "{joined}");
        assert!(!joined.contains("recommended adapter: wlan0"), "{joined}");
    }
}
