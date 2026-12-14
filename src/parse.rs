//! Parsers for the output of the tools shabaka drives.
//!
//! Every one of these is fed text captured from a real run in normal use; the
//! unit tests below pin the shapes they expect.

use crate::model::{Ap, Client, WpsRow};

/// airodump-ng CSV: an access-point section, a blank line, a client section.
pub fn parse_airodump_csv(text: &str) -> (Vec<Ap>, Vec<Client>) {
    let mut aps: Vec<Ap> = Vec::new();
    let mut clients: Vec<Client> = Vec::new();
    let mut section = 0u8;

    for raw in text.lines() {
        let line = raw.trim_end();
        if line.starts_with("BSSID,") {
            section = 1;
            continue;
        }
        // the station header, with or without a leading space: matching the
        // exact string once was how the station section could be missed
        if line.trim_start().starts_with("Station MAC") {
            section = 2;
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(',').map(|f| f.trim()).collect();
        match section {
            1 if fields.len() >= 14 && is_mac(fields[0]) => {
                aps.push(Ap {
                    bssid: fields[0].to_string(),
                    channel: fields[3].parse().unwrap_or(0),
                    privacy: fields[5].to_string(),
                    cipher: fields[6].to_string(),
                    auth: fields[7].to_string(),
                    signal: fields[8].parse().unwrap_or(0),
                    ssid: fields[13].to_string(),
                    clients: 0,
                    pmf: crate::capture::Pmf::Unknown,
                    rsn: crate::capture::Rsn::default(),
                });
            }
            2 if fields.len() >= 2 && is_mac(fields[0]) => {
                // The associated BSSID is the last MAC in the row: Station MAC,
                // first seen, last seen, power, # packets, BSSID, probes. A
                // version that adds or drops a column must not silently produce
                // zero clients, which is what he saw on every run.
                // A station that has only sent probes is listed with
                // "(not associated)" instead of a BSSID. It is still a station
                // the radio can see, so it is kept and attributed to nothing.
                let bssid = fields
                    .iter()
                    .skip(1)
                    .filter(|f| is_mac(f))
                    .next_back()
                    .map(|f| f.to_string())
                    .unwrap_or_else(|| {
                        fields
                            .get(5)
                            .map(|f| f.trim().to_string())
                            .unwrap_or_else(|| "(not associated)".to_string())
                    });
                let frames = fields.get(4).and_then(|f| f.parse().ok()).unwrap_or(0);
                clients.push(Client { mac: fields[0].to_string(), bssid, frames });
            }
            _ => {}
        }
    }

    for ap in aps.iter_mut() {
        ap.clients = clients.iter().filter(|c| c.bssid == ap.bssid).count();
    }
    (aps, clients)
}

fn is_mac(s: &str) -> bool {
    s.len() == 17 && s.as_bytes().iter().filter(|b| **b == b':').count() == 5
}

/// aircrack-ng on a capture without a wordlist prints one line per network
/// with the handshake count in parentheses.
#[cfg(test)]
pub fn parse_handshakes(text: &str) -> u32 {
    let mut total = 0;
    for line in text.lines() {
        if let Some(idx) = line.find("handshake") {
            let head = &line[..idx];
            let mut digits = String::new();
            for c in head.chars().rev() {
                if c.is_ascii_digit() {
                    digits.push(c);
                } else if !digits.is_empty() {
                    break;
                }
            }
            let digits: String = digits.chars().rev().collect();
            if let Ok(n) = digits.parse::<u32>() {
                // One capture cannot hold thousands of handshakes. His screen
                // showed "0 packets, 270616 handshake(s)", which is a number
                // pulled out of a line that was not a count at all.
                if n <= 1_000 {
                    total += n;
                }
            }
        }
    }
    total
}

/// "Read 1234 packets."
#[cfg(test)]
pub fn parse_packets(text: &str) -> Option<u64> {
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("Read ") {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse() {
                return Some(n);
            }
        }
    }
    None
}

/// "monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon"
pub fn parse_airmon_start(text: &str) -> Option<String> {
    let mut found = None;
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("monitor mode") && (lower.contains("enabled") || lower.contains("already")) {
            for token in line.split_whitespace().rev() {
                let cleaned = token.trim_matches(|c: char| matches!(c, ',' | '.' | ':' | ')' | '('));
                if cleaned.contains(']') {
                    let name = cleaned.rsplit(']').next().unwrap_or("");
                    // a bare number is an index, not an interface name: his
                    // screen showed "monitor interface 10"
                    if !name.is_empty() && name != "mode" && !name.chars().all(|c| c.is_ascii_digit()) {
                        found = Some(name.to_string());
                        break;
                    }
                } else if cleaned.starts_with("wlan")
                    && cleaned.len() > 4
                    && !cleaned.chars().all(|c| c.is_ascii_digit())
                {
                    found = Some(cleaned.to_string());
                    break;
                }
            }
        }
    }
    found
}

/// "KEY FOUND! [ Ahmed2024 ]"
pub fn parse_aircrack_found(text: &str) -> Option<String> {
    for line in text.lines() {
        if line.contains("KEY FOUND") {
            if let (Some(a), Some(b)) = (line.find('['), line.rfind(']')) {
                if b > a {
                    return Some(line[a + 1..b].trim().to_string());
                }
            }
        }
    }
    None
}

/// aireplay-ng prints one "Sending ... DeAuth" line per frame.
pub fn parse_aireplay_sent(text: &str) -> u32 {
    text.lines().filter(|l| l.contains("Sending") && l.contains("DeAuth")).count() as u32
}

/// wash: "BSSID  Ch  dBm  WPS  Lck  Vendor  ESSID"
pub fn parse_wash(text: &str) -> Vec<WpsRow> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 7 && is_mac(f[0]) {
            let locked = f[4].eq_ignore_ascii_case("yes") || f[4].eq_ignore_ascii_case("locked");
            rows.push(WpsRow {
                bssid: f[0].to_string(),
                channel: f[1].parse().unwrap_or(0),
                ssid: f[6..].join(" "),
                locked,
                vendor: f[5].to_string(),
            });
        }
    }
    rows
}

/// reaver or bully: the PIN, the passphrase, and how long it took.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reaver {
    pub pin: Option<String>,
    pub psk: Option<String>,
    pub secs: Option<u64>,
    pub locked: bool,
}

pub fn parse_reaver(text: &str) -> Reaver {
    let mut out = Reaver::default();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(at) = lower.find("wps pin:") {
            out.pin = quoted(&line[at + 8..]);
        } else if let Some(at) = lower.find("wpa psk:") {
            out.psk = quoted(&line[at + 8..]);
        } else if lower.contains("pin cracked in") || lower.contains("key cracked in") {
            let digits: String = line
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            out.secs = digits.parse().ok();
        } else if lower.contains("wps lock") || lower.contains("detected ap rate limit") {
            out.locked = true;
        }
    }
    out
}

fn quoted(rest: &str) -> Option<String> {
    let start = rest.find('\'')?;
    let after = &rest[start + 1..];
    let end = after.find('\'')?;
    let value = after[..end].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// The "# IV" column of an airodump-ng CSV, summed over the access points.
pub fn parse_ivs(csv: &str) -> u64 {
    let mut total = 0u64;
    let mut in_aps = false;
    for line in csv.lines() {
        if line.starts_with("BSSID,") {
            in_aps = true;
            continue;
        }
        if line.starts_with("Station MAC,") || line.trim().is_empty() {
            in_aps = false;
            continue;
        }
        if !in_aps {
            continue;
        }
        let fields: Vec<&str> = line.split(',').map(|f| f.trim()).collect();
        if fields.len() > 10 && is_mac(fields[0]) {
            total += fields[10].parse::<u64>().unwrap_or(0);
        }
    }
    total
}

/// hashcat 22000 lines: `WPA*01*` is a PMKID, `WPA*02*` is a handshake. The
/// count is what the PMKID screen reports, because the tool's exit status is
/// not evidence that a hash came out.
pub fn parse_pmkid_file(text: &str) -> u32 {
    text.lines()
        .map(|line| line.trim())
        .filter(|line| line.starts_with("WPA*01*") && line.split('*').count() >= 6)
        .count() as u32
}

/// hcxpcapngtool: "PMKID(s) written to /x.22000: 1"
pub fn parse_hcx(text: &str) -> (u32, u32) {
    let mut pmkid = 0;
    let mut eapol = 0;
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let num = line.rsplit(':').next().unwrap_or("").trim().parse::<u32>().unwrap_or(0);
        if lower.contains("pmkid") && lower.contains("written") {
            pmkid = pmkid.max(num);
        }
        if lower.contains("eapol") && lower.contains("written") {
            eapol = eapol.max(num);
        }
    }
    (pmkid, eapol)
}

#[cfg(test)]
mod pmkid_fixture_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn a_published_22000_pmkid_line_is_counted() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/pmkid-example.hc22000");
        let text = std::fs::read_to_string(&path).expect("the fixture should read");
        assert_eq!(parse_pmkid_file(&text), 1, "one WPA*01 line is one PMKID");
        assert!(text.contains("hashcat-essid") || text.contains("686173686361742d6573736964"));
    }

    #[test]
    fn a_line_that_is_not_a_pmkid_is_not_counted() {
        let text = "WPA*02*deadbeef*aa*bb*cc*dd*ee*ff\nnot a hash line\n";
        assert_eq!(parse_pmkid_file(text), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &str = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n\
5C:A6:E6:1B:22:0A, 2026-12-14 02:00:00, 2026-12-14 02:05:00,  6,  54, WPA2, CCMP, PSK, -42,      120,        0,   0.  0.  0.  0,  10, Ahmed_Home, \n\
D8:32:14:AA:BB:CC, 2026-12-14 02:00:00, 2026-12-14 02:05:00, 11,  54, WPA2 WPA3, CCMP, SAE PSK, -58,       80,        0,   0.  0.  0.  0,   9, WE_A1B2C3, \n\
\n\
Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n\
F0:18:98:11:22:33, 2026-12-14 02:01:00, 2026-12-14 02:05:00, -50,       42, 5C:A6:E6:1B:22:0A, \n\
F0:18:98:11:22:44, 2026-12-14 02:01:00, 2026-12-14 02:05:00, -60,       12, 5C:A6:E6:1B:22:0A, \n";

    #[test]
    fn reads_aps_and_clients() {
        let (aps, clients) = parse_airodump_csv(CSV);
        assert_eq!(aps.len(), 2);
        assert_eq!(clients.len(), 2);
        assert_eq!(aps[0].ssid, "Ahmed_Home");
        assert_eq!(aps[0].channel, 6);
        assert_eq!(aps[0].clients, 2);
        assert_eq!(aps[1].encryption(), "WPA2 WPA3/SAE PSK/CCMP");
    }

    #[test]
    fn counts_handshakes_across_lines() {
        let text = "Opening cap-01.cap\nRead 4192 packets.\n\n\
#  BSSID              ESSID                     Encryption\n\n\
1  5C:A6:E6:1B:22:0A  Ahmed_Home                WPA (1 handshake)\n\
2  D8:32:14:AA:BB:CC  WE_A1B2C3                 WPA (0 handshake)\n";
        assert_eq!(parse_handshakes(text), 1);
        assert_eq!(parse_packets(text), Some(4192));
    }

    #[test]
    fn finds_monitor_interface_name() {
        let text = "PHY\tInterface\tDriver\t\tChipset\nphy0\twlan0\t\tath9k_htc\tAtheros\n\n\
                \t\t(mac80211 monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)\n";
        assert_eq!(parse_airmon_start(text).as_deref(), Some("wlan0mon"));
        let other = "monitor mode enabled on wlan1mon\n";
        assert_eq!(parse_airmon_start(other).as_deref(), Some("wlan1mon"));
    }

    #[test]
    fn reads_crack_result_and_progress() {
        let text = "\r    1234/ 8699 keys tested (2000.00 k/s)\n\
                    \r    8699/ 8699 keys tested (2010.00 k/s)\n\n\
                          KEY FOUND! [ Ahmed2024 ]\n";
        assert_eq!(parse_aircrack_found(text).as_deref(), Some("Ahmed2024"));
    }

    #[test]
    fn counts_deauth_frames_sent() {
        let text = "Sending 64 directed DeAuth (code 7). STMAC: [F0:18:98:11:22:33] [ 0| 0 ACKs]\n\
                    Sending 64 directed DeAuth (code 7). STMAC: [F0:18:98:11:22:33] [ 0| 0 ACKs]\n";
        assert_eq!(parse_aireplay_sent(text), 2);
    }

    #[test]
    fn reads_wps_rows() {
        let text = "BSSID               Ch  dBm  WPS  Lck  Vendor    ESSID\n\
                    ------------------------------------------------------------------\n\
                    5C:A6:E6:1B:22:0A    6  -42  2.0  No   Atheros   Ahmed_Home\n\
                    D8:32:14:AA:BB:CC   11  -58  1.0  Yes  Realtek   WE_A1B2C3\n";
        let rows = parse_wash(text);
        assert_eq!(rows.len(), 2);
        assert!(!rows[0].locked);
        assert!(rows[1].locked);
        assert_eq!(rows[1].vendor, "Realtek");
    }

    #[test]
    fn reads_hcx_counts() {
        let text = "PMKID(s) written to /tmp/x.22000: 1\nEAPOL pairs written to /tmp/x.22000: 2\n";
        assert_eq!(parse_hcx(text), (1, 2));
    }
}

#[cfg(test)]
mod attack_tests {
    use super::*;

    #[test]
    fn counts_verified_pmkid_lines_and_ignores_anything_else() {
        let good = "WPA*01*4b8f2d1e2c3b4a5968778695a4b3c2d1*001122334455*5ca6e61b220a*41686d65645f486f6d65***\n";
        assert_eq!(parse_pmkid_file(good), 1);
        let two = format!("{good}{good}");
        assert_eq!(parse_pmkid_file(&two), 2);
        assert_eq!(parse_pmkid_file(""), 0);
        assert_eq!(parse_pmkid_file("hcxpcapngtool: nothing here\n"), 0);
        assert_eq!(parse_pmkid_file("WPA*01*short*"), 0);
    }

    #[test]
    fn reads_the_wps_pin_and_passphrase_out_of_reaver() {
        let text = "[+] Trying pin \"12345670\"\n\
[+] WPS PIN: '12345670'\n\
[+] WPA PSK: 'Ahmed2024'\n\
[+] AP SSID: 'Ahmed_Home'\n\
[+] Pin cracked in 12 seconds\n";
        let out = parse_reaver(text);
        assert_eq!(out.pin.as_deref(), Some("12345670"));
        assert_eq!(out.psk.as_deref(), Some("Ahmed2024"));
        assert_eq!(out.secs, Some(12));
        assert!(!out.locked);
    }

    #[test]
    fn a_locked_access_point_says_so() {
        let text = "[!] WARNING: Detected AP rate limiting, waiting 60 seconds\n\
[!] WPS lock detected\n";
        let out = parse_reaver(text);
        assert!(out.locked);
        assert!(out.psk.is_none());
        assert!(parse_reaver("[+] nothing here").psk.is_none());
    }

    #[test]
    fn counts_the_ivs_in_an_airodump_csv() {
        let csv = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n\
00:1D:AA:2F:8A:11, 2026-12-14 02:00:00, 2026-12-14 02:05:00,  1,  54, WEP, , , -70,      900,    20480,   0.  0.  0.  0,   9, TE-Data_2F8A, \n\
\n\
Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n\
F0:18:98:11:22:33, 2026-12-14 02:01:00, 2026-12-14 02:05:00, -50,       42, 00:1D:AA:2F:8A:11, \n";
        assert_eq!(parse_ivs(csv), 20480);
        assert_eq!(parse_ivs("nothing"), 0);
    }
}

#[cfg(test)]
mod handshake_count_tests {
    use super::*;

    #[test]
    fn a_real_count_is_read() {
        assert_eq!(parse_handshakes("    1 handshake found"), 1);
        assert_eq!(parse_handshakes("Found 2 handshakes"), 2);
    }

    #[test]
    fn a_number_out_of_a_progress_line_is_not_a_count() {
        assert_eq!(parse_handshakes("270616 handshake(s)"), 0);
    }

    #[test]
    fn an_empty_capture_counts_zero() {
        assert_eq!(parse_handshakes("Read 0 packets.\nNo networks found, exiting.\n"), 0);
    }
}

#[cfg(test)]
mod station_section_tests {
    use super::*;

    const CSV: &str = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n88:3C:1C:50:9F:8F, 2026-12-14 14:00:00, 2026-12-14 14:05:00, 11, 130, WPA2, CCMP TKIP, PSK, -48, 120, 0, 0.0.0.0, 8, ElOmd, \n\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n9C:28:EF:11:22:33, 2026-12-14 14:01:00, 2026-12-14 14:05:00, -52, 41, 88:3C:1C:50:9F:8F, \n";

    #[test]
    fn a_station_is_attributed_to_the_bssid_it_is_on() {
        let (aps, clients) = parse_airodump_csv(CSV);
        assert_eq!(aps.len(), 1);
        assert_eq!(clients.len(), 1, "the station section must be read");
        assert_eq!(clients[0].bssid, "88:3C:1C:50:9F:8F");
        assert_eq!(clients[0].mac, "9C:28:EF:11:22:33");
        assert_eq!(aps[0].clients, 1, "the scan row must show the client count");
    }

    #[test]
    fn a_station_that_is_not_associated_is_kept_and_attributed_to_nothing() {
        let csv = CSV.replace("41, 88:3C:1C:50:9F:8F, ", "41, (not associated), ");
        let (aps, clients) = parse_airodump_csv(&csv);
        assert_eq!(clients.len(), 1, "a probing station is still seen");
        assert_ne!(clients[0].bssid, "88:3C:1C:50:9F:8F");
        assert_eq!(aps[0].clients, 0, "it must not be counted on the access point");
    }

    #[test]
    fn a_station_row_with_an_extra_column_still_attributes() {
        let csv = CSV.replace("-52, 41, 88:3C:1C:50:9F:8F, ", "-52, 41, 7, 88:3C:1C:50:9F:8F, ");
        let (_, clients) = parse_airodump_csv(&csv);
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].bssid, "88:3C:1C:50:9F:8F");
    }
}
