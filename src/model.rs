//! Data types shared by the engine, the app and the UI.

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Band {
    Ghz24,
    Ghz5,
    Ghz6,
    #[default]
    Unknown,
}

impl Band {
    pub fn of(channel: u16) -> Band {
        match channel {
            1..=14 => Band::Ghz24,
            32..=196 => Band::Ghz5,
            _ => Band::Unknown,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Band::Ghz24 => "2.4G",
            Band::Ghz5 => "5G",
            Band::Ghz6 => "6G",
            Band::Unknown => "?",
        }
    }
}

use crate::capture::Pmf;

#[derive(Clone, Debug, Default)]
pub struct Ap {
    pub bssid: String,
    pub ssid: String,
    pub channel: u16,
    pub privacy: String,
    pub cipher: String,
    pub auth: String,
    pub signal: i32,
    pub beacons: u64,
    pub clients: usize,
    pub pmf: Pmf,
    /// From the RSN element in the scan capture; empty when no beacon was read.
    pub rsn: crate::capture::Rsn,
}

impl Ap {
    pub fn band(&self) -> Band {
        Band::of(self.channel)
    }
    /// "WPA2-PSK/CCMP", "OPN", "WEP", ...
    pub fn encryption(&self) -> String {
        let privacy = self.privacy.trim();
        if privacy.is_empty() || privacy.eq_ignore_ascii_case("OPN") {
            return "open".to_string();
        }
        if privacy.eq_ignore_ascii_case("WEP") {
            return "WEP".to_string();
        }
        let mut out = privacy.to_string();
        if !self.auth.trim().is_empty() && !self.auth.trim().eq_ignore_ascii_case("PSK") {
            out.push('/');
            out.push_str(self.auth.trim());
        }
        if !self.cipher.trim().is_empty() {
            out.push('/');
            out.push_str(self.cipher.trim());
        }
        out
    }
    pub fn label(&self) -> String {
        let ssid = if self.ssid.is_empty() { "<hidden>" } else { self.ssid.as_str() };
        format!("{ssid}  {}", self.bssid)
    }
}

#[derive(Clone, Debug)]
pub struct Client {
    pub mac: String,
    pub bssid: String,
    pub frames: u64,
}

#[derive(Clone, Debug)]
pub struct WpsRow {
    pub bssid: String,
    pub ssid: String,
    pub locked: bool,
    pub vendor: String,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub ssid: String,
    pub bssid: String,
    pub channel: u16,
    pub encryption: String,
    pub handshake: bool,
    pub handshakes: u32,
    pub pmkid: bool,
    pub wps: String,
    pub wordlist_label: String,
    pub wordlist_entries: usize,
    pub password: Option<String>,
    pub exported: Option<String>,
    pub started: String,
    pub elapsed_secs: u64,
    pub restored: bool,
    pub backend: String,
    pub session_dir: String,
    pub pmf: Pmf,
    pub deauth_accepted: Option<bool>,
    pub deauth_frames: u32,
    pub wps_count: usize,
    pub crack_secs: f64,
    pub wps_path: String,
    pub wps_secs: f64,
    pub wps_psk: Option<String>,
    pub wpa3: String,
    pub wpa3_note: String,
    pub wep_key: Option<String>,
    pub ent_captures: usize,
    pub ent_password: Option<String>,
    pub rogue: Vec<String>,
    pub portal_devices: usize,
    pub portal_submissions: usize,
}

impl Report {
    pub fn markdown(&self) -> String {
        let mut s = String::new();
        s.push_str("# shabaka session report\n\n");
        s.push_str(&format!("- backend: {}\n", self.backend));
        s.push_str(&format!("- started: {}\n", self.started));
        s.push_str(&format!("- duration: {}s\n", self.elapsed_secs));
        s.push_str(&format!("- session folder: `{}`\n\n", self.session_dir));
        s.push_str("## target\n\n");
        s.push_str(&format!("- ssid: {}\n", if self.ssid.is_empty() { "-" } else { &self.ssid }));
        s.push_str(&format!("- bssid: {}\n", self.bssid));
        s.push_str(&format!("- channel: {}\n", self.channel));
        s.push_str(&format!("- encryption: {}\n\n", self.encryption));
        s.push_str("## evidence\n\n");
        s.push_str(&format!(
            "- handshake: {}\n",
            if self.handshake { format!("captured ({} handshake(s))", self.handshakes) } else { "not captured".to_string() }
        ));
        s.push_str(&format!("- pmkid: {}\n", if self.pmkid { "captured" } else { "not captured" }));
        s.push_str(&format!("- wps: {}\n", if self.wps.is_empty() { "not checked" } else { &self.wps }));
        if !self.wps_path.is_empty() {
            s.push_str(&format!(
                "- wps path: {} in {:.0}s{}\n",
                self.wps_path,
                self.wps_secs,
                match &self.wps_psk {
                    Some(psk) => format!(", passphrase `{psk}`"),
                    None => String::new(),
                }
            ));
        }
        if !self.wpa3.is_empty() {
            s.push_str(&format!("- wpa3 posture: {}\n", self.wpa3));
            if !self.wpa3_note.is_empty() {
                s.push_str(&format!("  - {}\n", self.wpa3_note));
            }
        }
        if let Some(key) = &self.wep_key {
            s.push_str(&format!("- wep key: `{key}` (the network is broken whatever the key)\n"));
        }
        if self.ent_captures > 0 {
            s.push_str(&format!(
                "- enterprise: {} mschapv2 exchange(s) captured by the twin{}\n",
                self.ent_captures,
                match &self.ent_password {
                    Some(p) => format!(", password `{p}`"),
                    None => ", not cracked".to_string(),
                }
            ));
        }
        s.push_str(&format!(
            "- wordlist: {} ({} entries)\n",
            if self.wordlist_label.is_empty() { "-" } else { &self.wordlist_label },
            self.wordlist_entries
        ));
        s.push_str(&format!(
            "- result: {}\n",
            match &self.password {
                Some(p) => format!("passphrase recovered: `{p}`"),
                None => "passphrase not recovered".to_string(),
            }
        ));
        if let Some(e) = &self.exported {
            s.push_str(&format!("- hashcat export: `{e}`\n"));
        }
        let findings = crate::advice::advise(self);
        s.push_str("\n## what the test proved, and what to change\n\n");
        for (i, finding) in findings.iter().enumerate() {
            s.push_str(&format!("{}. {}\n   - change: {}\n", i + 1, finding.proved, finding.step));
        }
        if self.portal_devices > 0 {
            s.push_str(&format!(
                "\n## portal awareness test\n\n- devices that reached the lookalike page: {}\n- of those, how many typed something into it: {}\n- no submitted value was read or kept, by design\n",
                self.portal_devices, self.portal_submissions
            ));
        }
        if !self.rogue.is_empty() {
            s.push_str("\n## rogue access points seen\n\n");
            for line in &self.rogue {
                s.push_str(&format!("- {line}\n"));
            }
        }
        s.push_str(&format!(
            "\n## cleanup\n\n- adapter restored to managed mode: {}\n",
            if self.restored { "yes" } else { "NO - check the adapter" }
        ));
        s
    }
}
