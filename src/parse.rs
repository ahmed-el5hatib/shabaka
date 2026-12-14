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
        if line.starts_with("Station MAC,") {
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
                    beacons: fields[9].parse().unwrap_or(0),
                    ssid: fields[13].to_string(),
                    clients: 0,
                    pmf: crate::capture::Pmf::Unknown,
                });
            }
            2 if fields.len() >= 6 && is_mac(fields[0]) => {
                clients.push(Client {
                    mac: fields[0].to_string(),
                    bssid: fields[5].to_string(),
                    frames: fields[4].parse().unwrap_or(0),
                });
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
                total += n;
            }
        }
    }
    total
}

/// "Read 1234 packets."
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
                    if !name.is_empty() && name != "mode" {
                        found = Some(name.to_string());
                        break;
                    }
                } else if cleaned.starts_with("wlan") && cleaned.len() > 4 {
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

/// "   1234/ 8699 keys tested (2000.00 k/s)" -> (1234, 8699)
pub fn parse_aircrack_progress(text: &str) -> Option<(u64, u64)> {
    let mut last = None;
    for (idx, _) in text.match_indices("keys tested") {
        let head = &text[..idx];
        let start = head.rfind('\n').map(|p| p + 1).unwrap_or(0);
        let segment = &head[start..];
        if let Some(slash) = segment.find('/') {
            let a: String = segment[..slash].chars().filter(|c| c.is_ascii_digit()).collect();
            let b: String = segment[slash + 1..].chars().filter(|c| c.is_ascii_digit()).collect();
            if let (Ok(x), Ok(y)) = (a.parse::<u64>(), b.parse::<u64>()) {
                last = Some((x, y));
            }
        }
    }
    last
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
                ssid: f[6..].join(" "),
                locked,
                vendor: f[5].to_string(),
            });
        }
    }
    rows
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

/// "Supported interface modes:" block from `iw phy <phy> info`.
pub fn parse_iw_modes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_section = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("Supported interface modes") {
            in_section = true;
            continue;
        }
        if in_section {
            if let Some(rest) = t.strip_prefix('*') {
                out.push(rest.trim().to_string());
            } else if !t.is_empty() {
                break;
            }
        }
    }
    out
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
        assert_eq!(parse_aircrack_progress(text), Some((8699, 8699)));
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
