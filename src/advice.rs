//! Defensive mode: every line here is tied to something the run actually
//! proved, and each one ends in a single change to make.

use crate::capture::Pmf;
use crate::model::Report;

pub struct Finding {
    pub proved: String,
    pub step: String,
}

pub fn advise(report: &Report) -> Vec<Finding> {
    let mut out = Vec::new();
    let enc = report.encryption.to_ascii_lowercase();

    if enc.contains("open") {
        out.push(Finding {
            proved: "the network is open: no key is needed to join or to read traffic".to_string(),
            step: "turn on WPA2-AES at the least, WPA3 if the router offers it, and change the key from the router page".to_string(),
        });
    } else if enc.contains("wep") {
        out.push(Finding {
            proved: "the network uses WEP, which is broken regardless of the key".to_string(),
            step: "replace WEP with WPA2-AES or WPA3 on the router; no WEP key is worth keeping".to_string(),
        });
    } else if !enc.contains("wpa3") {
        out.push(Finding {
            proved: format!("the network answered as {}", report.encryption),
            step: "switch the router to WPA3-SAE where it supports it, or WPA2/WPA3 mixed if other devices need it".to_string(),
        });
    }

    match report.pmf {
        Pmf::Off => out.push(Finding {
            proved: "PMF (802.11w) is off, so a deauth frame is taken at face value".to_string(),
            step: "turn on protected management frames in the router's wireless settings; with WPA3 it is on by default".to_string(),
        }),
        Pmf::On => out.push(Finding {
            proved: "PMF (802.11w) is on, so deauth is ignored and the handshake had to come another way".to_string(),
            step: "keep it on; check that every device on the network still joins with it enabled".to_string(),
        }),
        Pmf::Unknown => {}
    }

    if report.deauth_accepted == Some(true) {
        out.push(Finding {
            proved: format!(
                "{} deauth frames were accepted and the client reconnected, which is how the handshake was caught",
                report.deauth_frames
            ),
            step: "with PMF on this path closes; if the router cannot do PMF, the passphrase length is the only thing left".to_string(),
        });
    }

    if report.handshake {
        out.push(Finding {
            proved: format!("a handshake was captured ({} in the file), so the passphrase can be attacked offline", report.handshakes),
            step: "treat the passphrase as public from now on: a captured handshake can be attacked forever, offline, with no trace".to_string(),
        });
    }

    if let Some(password) = &report.password {
        out.push(Finding {
            proved: format!(
                "the passphrase \"{password}\" was in the {} entry list, found in about {}",
                report.wordlist_entries,
                crate::wordlist::human_secs(report.crack_secs.max(1.0))
            ),
            step: "replace it with something that is not built from the network name, a name, a year or a digit pattern; four unrelated words is stronger than a short scramble".to_string(),
        });
    }

    if report.wps_count > 0 {
        out.push(Finding {
            proved: format!("{} access point(s) answered WPS", report.wps_count),
            step: "turn WPS off on the router; the PIN path is weaker than the passphrase it protects".to_string(),
        });
    }

    let lower = report.ssid.to_ascii_lowercase();
    let default_prefix = ["we_", "we-", "te-data", "orange", "vodafone", "etisalat", "vf-"]
        .iter()
        .any(|p| lower.starts_with(p));
    if default_prefix {
        out.push(Finding {
            proved: format!("the ssid \"{}\" carries the router's default prefix", report.ssid),
            step: "rename the network and change the default wireless key that came printed on the router".to_string(),
        });
    }

    if out.is_empty() {
        out.push(Finding {
            proved: "nothing was proven in this run: no handshake, no passphrase, no WPS answer".to_string(),
            step: "run the test again with the client awake and connected, or check the capture before drawing a conclusion".to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Report {
        Report {
            ssid: "Ahmed_Home".into(),
            bssid: "5C:A6:E6:1B:22:0A".into(),
            channel: 6,
            encryption: "WPA2/PSK/CCMP".into(),
            handshake: true,
            handshakes: 1,
            pmkid: false,
            wps: String::new(),
            wordlist_label: "targeted".into(),
            wordlist_entries: 1200,
            password: Some("Ahmed2024".into()),
            exported: None,
            started: "2026-12-14 02:00:00".into(),
            elapsed_secs: 120,
            restored: true,
            backend: "simulated".into(),
            session_dir: "/tmp/x".into(),
            pmf: Pmf::Off,
            deauth_accepted: Some(true),
            deauth_frames: 8,
            wps_count: 1,
            crack_secs: 12.0,
        }
    }

    #[test]
    fn every_line_names_the_evidence_and_the_fix() {
        let findings = advise(&base());
        let proved: Vec<&str> = findings.iter().map(|f| f.proved.as_str()).collect();
        assert!(proved.iter().any(|p| p.contains("handshake was captured")));
        assert!(proved.iter().any(|p| p.contains("Ahmed2024")));
        assert!(proved.iter().any(|p| p.contains("PMF")));
        assert!(proved.iter().any(|p| p.contains("WPS")));
        let mut isp = base();
        isp.ssid = "WE_A1B2C3".into();
        let isp_proved: Vec<String> = advise(&isp).iter().map(|f| f.proved.clone()).collect();
        assert!(isp_proved.iter().any(|p| p.contains("default prefix")));
        assert!(findings.iter().all(|f| !f.step.is_empty()));
    }

    #[test]
    fn a_clean_network_gets_fewer_steps_and_no_passphrase_line() {
        let mut report = base();
        report.password = None;
        report.wps_count = 0;
        report.pmf = Pmf::On;
        report.deauth_accepted = Some(false);
        report.encryption = "WPA3/SAE/CCMP".into();
        let findings = advise(&report);
        assert!(!findings.iter().any(|f| f.proved.contains("was in the")));
        assert!(findings.iter().any(|f| f.proved.contains("PMF (802.11w) is on")));
    }
}
