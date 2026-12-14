//! Evil-twin detection and the candidate passphrase check.

use std::fs;
use std::path::Path;

use crate::model::Ap;

/// Access points that advertise a name another access point also advertises.
/// The tell is anything that differs: BSSID, channel, band, encryption, signal.
pub fn twins(aps: &[Ap]) -> Vec<String> {
    let mut out = Vec::new();
    for ap in aps {
        if ap.ssid.is_empty() {
            continue;
        }
        let same: Vec<&Ap> = aps
            .iter()
            .filter(|other| other.ssid.eq_ignore_ascii_case(&ap.ssid) && !other.bssid.eq_ignore_ascii_case(&ap.bssid))
            .collect();
        if same.is_empty() {
            continue;
        }
        for other in same {
            if other.bssid < ap.bssid {
                continue; // report each pair once
            }
            let mut tells = Vec::new();
            if other.channel != ap.channel {
                tells.push(format!("channel {} vs {}", ap.channel, other.channel));
            }
            if other.encryption() != ap.encryption() {
                tells.push(format!("encryption {} vs {}", ap.encryption(), other.encryption()));
            }
            if other.signal.abs_diff(ap.signal) > 20 {
                tells.push(format!("signal {} vs {} dBm", ap.signal, other.signal));
            }
            if other.bssid[..8].to_ascii_lowercase() != ap.bssid[..8].to_ascii_lowercase() {
                tells.push("different hardware prefix".to_string());
            }
            if tells.is_empty() {
                tells.push("same name, different bssid".to_string());
            }
            out.push(format!(
                "\"{}\" is advertised twice: {} and {} ({})",
                ap.ssid,
                ap.bssid,
                other.bssid,
                tells.join(", ")
            ));
        }
    }
    out.sort();
    out.dedup();
    out
}

pub struct Candidate {
    pub rank: Option<usize>,
    pub entries: usize,
    pub est_secs: f64,
    pub patterns: Vec<String>,
}

/// Where a candidate would sit in a list, and what makes it guessable.
pub fn check_candidate(candidate: &str, list: &Path) -> Candidate {
    let mut entries = 0usize;
    let mut rank = None;
    if let Ok(text) = fs::read_to_string(list) {
        for (i, line) in text.lines().enumerate() {
            entries += 1;
            if line.trim() == candidate && rank.is_none() {
                rank = Some(i + 1);
            }
        }
    }
    let lower = candidate.to_ascii_lowercase();
    let mut patterns = Vec::new();
    if candidate.chars().all(|c| c.is_ascii_digit()) {
        patterns.push("digits only".to_string());
    }
    if candidate.chars().count() < 12 {
        patterns.push(format!("only {} characters", candidate.chars().count()));
    }
    if (2015..=2026).any(|y| lower.contains(&y.to_string())) {
        patterns.push("contains a recent year".to_string());
    }
    if ["we", "vodafone", "orange", "etisalat", "te-data", "vf-"]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        patterns.push("starts with an ISP default prefix".to_string());
    }
    if ["123", "000", "111", "abc", "qwerty", "password"].iter().any(|p| lower.contains(p)) {
        patterns.push("contains a common sequence".to_string());
    }
    if crate::wordlist::ARABIC_NAMES.iter().any(|n| lower.contains(n)) {
        patterns.push("contains a common given name".to_string());
    }
    Candidate { rank, entries, est_secs: rank.map(|r| r as f64 / crate::wordlist::CRACK_RATE).unwrap_or(f64::INFINITY), patterns }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ap(bssid: &str, ssid: &str, channel: u16, privacy: &str, signal: i32) -> Ap {
        Ap {
            bssid: bssid.into(),
            ssid: ssid.into(),
            channel,
            privacy: privacy.into(),
            cipher: "CCMP".into(),
            auth: "PSK".into(),
            signal,
            beacons: 0,
            clients: 0,
            pmf: crate::capture::Pmf::Off,
            rsn: crate::capture::Rsn::default(),
        }
    }

    #[test]
    fn spots_a_second_access_point_using_the_same_name() {
        let aps = vec![
            ap("5C:A6:E6:1B:22:0A", "Ahmed_Home", 6, "WPA2", -42),
            ap("D8:32:14:AA:BB:CC", "Ahmed_Home", 11, "OPN", -70),
            ap("00:1D:AA:2F:8A:11", "Other", 1, "WPA2", -60),
        ];
        let found = twins(&aps);
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("advertised twice"));
        assert!(found[0].contains("channel 6 vs 11"));
        assert!(found[0].contains("encryption"));
    }

    #[test]
    fn one_access_point_per_name_is_not_a_twin() {
        let aps = vec![ap("5C:A6:E6:1B:22:0A", "Home", 6, "WPA2", -42)];
        assert!(twins(&aps).is_empty());
    }

    #[test]
    fn candidate_check_reports_rank_and_patterns() {
        let dir = std::env::temp_dir().join(format!("shabaka-cand-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let list = dir.join("l.txt");
        std::fs::write(&list, "123456\npassword\nAhmed2024\n").unwrap();
        let hit = check_candidate("Ahmed2024", &list);
        assert_eq!(hit.rank, Some(3));
        assert_eq!(hit.entries, 3);
        assert!(hit.patterns.iter().any(|p| p.contains("year")));
        assert!(hit.patterns.iter().any(|p| p.contains("given name")));
        let miss = check_candidate("zQ7!vLp2#Kd", &list);
        assert_eq!(miss.rank, None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
