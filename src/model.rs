//! Data types shared by the engine, the app and the UI.

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Band {
    Ghz24,
    Ghz5,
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
        // An empty privacy column means the scan never showed us a beacon for
        // this access point. That is not "open": one says there is no key, the
        // other says we have not looked. Printing "open" here sent him chasing
        // an open network that had a password.
        if privacy.is_empty() {
            return "unknown (no beacon seen)".to_string();
        }
        if privacy.eq_ignore_ascii_case("OPN") {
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
}

impl Ap {
    /// True only when the scan actually reported an open network. Unknown is
    /// not open, so nothing downstream may treat it as one.
    pub fn known_open(&self) -> bool {
        self.privacy.trim().eq_ignore_ascii_case("OPN")
    }

    /// True only when the scan actually reported a cipher we can attack with a
    /// passphrase capture.
    pub fn known_wpa(&self) -> bool {
        let privacy = self.privacy.trim();
        !privacy.is_empty()
            && !privacy.eq_ignore_ascii_case("OPN")
            && !privacy.eq_ignore_ascii_case("WEP")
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
    /// The channel wash printed for this access point. 0 when the line did not
    /// carry one, which is the only case where the scan list is asked.
    pub channel: u16,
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
    /// The capture leg, as it actually ran: the command line, the interface it
    /// ran on, the frames it recorded, what airodump-ng itself said, and the
    /// verdict. Without these a zero-frame run cannot be diagnosed from the
    /// artifact.
    pub capture_cmdline: String,
    pub capture_iface: String,
    pub capture_packets: u64,
    pub capture_note: String,
    pub capture_words: String,
}

impl Report {
    /// The full-evidence report: the only string that carries a plaintext, and
    /// the only one that is written to a file the operator names by hand.
    pub fn full_evidence(&self) -> String {
        let mut s = self.markdown();
        s.push_str("\n## full evidence\n\n");
        s.push_str("This file was written by hand, to a path typed at the export prompt. It is the only place a recovered value is written in the clear.\n\n");
        match (&self.password, &self.wps_psk, &self.ent_password) {
            (None, None, None) => s.push_str("- nothing was recovered in this session\n"),
            _ => {
                if let Some(p) = &self.password {
                    s.push_str(&format!("- passphrase (wordlist run): `{p}`\n"));
                }
                if let Some(p) = &self.wps_psk {
                    s.push_str(&format!("- passphrase (wps path): `{p}`\n"));
                }
                if let Some(p) = &self.ent_password {
                    s.push_str(&format!("- mschapv2 password (enterprise twin): `{p}`\n"));
                }
            }
        }
        s.push_str("\nDelete this file when the handover is done.\n");
        s
    }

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
        s.push_str("\n## capture\n\n");
        s.push_str(&format!(
            "- interface: {}\n",
            if self.capture_iface.is_empty() { "-".to_string() } else { self.capture_iface.clone() }
        ));
        s.push_str(&format!(
            "- command: `{}`\n",
            if self.capture_cmdline.is_empty() { "-".to_string() } else { self.capture_cmdline.clone() }
        ));
        s.push_str(&format!("- frames recorded: {}\n", self.capture_packets));
        if !self.capture_note.is_empty() {
            s.push_str(&format!("- verdict: {}\n", self.capture_note));
        }
        if !self.capture_words.is_empty() {
            s.push_str(&format!("- airodump-ng's own last line: {}\n", self.capture_words));
        }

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
                Some(p) => format!("passphrase recovered and verified: `{p}`"),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Pmf;

    fn report() -> Report {
        Report {
            ssid: "Ahmed_Home".into(),
            bssid: "5C:A6:E6:1B:22:0A".into(),
            channel: 6,
            encryption: "WPA2/PSK/CCMP".into(),
            handshake: true,
            handshakes: 1,
            pmkid: true,
            wps: "2 access point(s) answer WPS".into(),
            wordlist_label: "starter".into(),
            wordlist_entries: 8699,
            password: Some("Ahmed2024".into()),
            exported: None,
            started: "2026-12-14 03:00:00".into(),
            elapsed_secs: 90,
            restored: true,
            backend: "simulated".into(),
            session_dir: "/tmp/x".into(),
            pmf: Pmf::Off,
            deauth_accepted: Some(true),
            deauth_frames: 8,
            wps_count: 2,
            crack_secs: 9.0,
            wps_path: "pixiedust".into(),
            wps_secs: 9.0,
            wps_psk: Some("Ahmed2024".into()),
            wpa3: "WPA2-PSK".into(),
            wpa3_note: String::new(),
            wep_key: Some("3F:9A:12:BE:77".into()),
            ent_captures: 1,
            ent_password: Some("Ahmed2024".into()),
            rogue: vec!["high: an open twin".into()],
            portal_devices: 3,
            portal_submissions: 1,
            capture_cmdline: "airodump-ng -w /tmp/x/captures/handshake --output-format csv,pcap --bssid 5C:A6:E6:1B:22:0A -c 6 wlan0mon".into(),
            capture_iface: "wlan0mon".into(),
            capture_packets: 812,
            capture_note: "the capture recorded 812 packets and no EAPOL in them".into(),
            capture_words: "Waiting for beacon frame (BSSID: 5C:A6:E6:1B:22:0A) on channel 6".into(),
        }
    }

    #[test]
    fn the_report_carries_the_capture_leg_so_a_zero_frame_run_can_be_diagnosed() {
        let body = report().markdown();
        assert!(body.contains("## capture"), "the report must carry the capture leg");
        assert!(body.contains("--bssid 5C:A6:E6:1B:22:0A -c 6 wlan0mon"), "the exact command line");
        assert!(body.contains("frames recorded: 812"));
        assert!(body.contains("Waiting for beacon frame"));
    }

    #[test]
    fn the_session_report_carries_the_recovered_value_on_purpose() {
        // The owner's decision: his machine, his networks, the session folder is
        // his evidence. The file is created 0600 and the README says to delete
        // it when the assessment is done.
        let body = report().markdown();
        assert!(body.contains("Ahmed2024"));
        assert!(body.contains("passphrase recovered and verified"));
    }

    #[test]
    fn the_full_evidence_export_says_where_it_stands() {
        let full = report().full_evidence();
        assert!(full.contains("## full evidence"));
        assert!(full.contains("Ahmed2024"));
        assert!(full.contains("Delete this file"));
    }
}
