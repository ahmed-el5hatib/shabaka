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

    if !report.wps_path.is_empty() {
        out.push(Finding {
            proved: format!(
                "WPS fell to the {} path in about {:.0}s{}",
                report.wps_path,
                report.wps_secs,
                match &report.wps_psk {
                    Some(psk) => format!(", and it handed back the passphrase \"{psk}\" without a wordlist"),
                    None => String::new(),
                }
            ),
            step: "turn WPS off completely on the router, not just the button: the PIN registrar is the weak half".to_string(),
        });
    }

    if !report.wpa3_note.is_empty() {
        out.push(Finding {
            proved: report.wpa3_note.clone(),
            step: "turn off the WPA2 half of the network once every device joins with WPA3, or keep the WPA2 passphrase long and random".to_string(),
        });
    }

    if report.wpa3.to_ascii_lowercase().contains("sae only") {
        out.push(Finding {
            proved: "the network answered as WPA3-SAE only, so the capture in this run is not an offline attack".to_string(),
            step: "keep it, and keep PMF on: this is the strongest setting a home router offers".to_string(),
        });
    }

    if let Some(key) = &report.wep_key {
        out.push(Finding {
            proved: format!("the WEP key \"{key}\" came out of the capture"),
            step: "the key is not the problem: WEP is broken by design, so move the network to WPA2-AES or WPA3".to_string(),
        });
    }

    if report.ent_captures > 0 {
        out.push(Finding {
            proved: format!(
                "{} mschapv2 exchange(s) were handed to a twin with a rogue RADIUS{}",
                report.ent_captures,
                match &report.ent_password {
                    Some(password) => format!(", and the password \"{password}\" fell to the offline crack"),
                    None => ", which is an offline attack on the password".to_string(),
                }
            ),
            step: "make every client validate the RADIUS server certificate, and do not let a client accept any certificate".to_string(),
        });
    }

    if report.portal_submissions > 0 {
        out.push(Finding {
            proved: format!(
                "{} device(s) reached a lookalike page on this network and {} typed a password into it",
                report.portal_devices, report.portal_submissions
            ),
            step: "that is the case for WPA3 and for telling people the rule: a page that appears by itself and asks for the wifi password is the attack, not the network".to_string(),
        });
    } else if report.portal_devices > 0 {
        out.push(Finding {
            proved: format!(
                "{} device(s) reached a lookalike page and none typed anything into it",
                report.portal_devices
            ),
            step: "nothing to change on the network; the habit held this time".to_string(),
        });
    }

    if let Some(first) = report.rogue.first() {
        out.push(Finding {
            proved: format!("a rogue access point was seen: {}", first),
            step: "find the device broadcasting the second name and take it off the air; do not join it from anything you care about".to_string(),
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
            wps_path: String::new(),
            wps_secs: 0.0,
            wps_psk: None,
            wpa3: "WPA2-PSK".into(),
            wpa3_note: String::new(),
            wep_key: None,
            ent_captures: 0,
            ent_password: None,
            rogue: Vec::new(),
            portal_devices: 0,
            portal_submissions: 0,
            ..Default::default()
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
    fn the_new_paths_each_produce_a_finding_with_a_fix() {
        let mut report = base();
        report.wps_path = "pixiedust".into();
        report.wps_secs = 9.0;
        report.wps_psk = Some("Ahmed2024".into());
        report.wpa3 = "WPA2/WPA3 transition mode".into();
        report.wpa3_note = "transition mode is the finding".into();
        report.ent_captures = 1;
        report.ent_password = Some("Ahmed2024".into());
        report.rogue = vec!["high: an open twin of Ahmed_Home".into()];
        let findings = advise(&report);
        let proved: Vec<String> = findings.iter().map(|f| f.proved.clone()).collect();
        assert!(proved.iter().any(|p| p.contains("WPS fell to the pixiedust")));
        assert!(proved.iter().any(|p| p.contains("transition mode")));
        assert!(proved.iter().any(|p| p.contains("rogue access point")));
        assert!(proved.iter().any(|p| p.contains("mschapv2")));
        assert!(findings.iter().all(|f| !f.step.is_empty()));
    }

    #[test]
    fn the_portal_test_counts_devices_not_passwords() {
        let mut report = base();
        report.portal_devices = 4;
        report.portal_submissions = 1;
        let findings = advise(&report);
        assert!(findings.iter().any(|f| f.proved.contains("4 device(s) reached a lookalike page")));
        assert!(findings.iter().any(|f| f.proved.contains("1 typed a password")));
        let mut clean = base();
        clean.portal_devices = 3;
        let findings = advise(&clean);
        assert!(findings.iter().any(|f| f.proved.contains("none typed anything")));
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
