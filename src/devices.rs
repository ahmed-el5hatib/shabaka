//! The Devices screen: what is on the LAN, what it exposes, and what to fix.
//!
//! Boundary, and it does not move: discovery and enumeration only. Nothing here
//! logs in to, authenticates against, or changes a device.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

pub const PORTS: &[u16] = &[21, 22, 23, 53, 80, 139, 443, 445, 554, 1900, 5000, 7547, 8080, 8443, 9100];

#[derive(Clone, Debug)]
pub struct Flag {
    pub what: String,
    pub fix: String,
}

#[derive(Clone, Debug)]
pub struct Device {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub hostname: String,
    pub ports: Vec<u16>,
    pub known: bool,
}

impl Device {
    pub fn label(&self) -> String {
        let name = if self.hostname.is_empty() { self.ip.clone() } else { format!("{} ({})", self.hostname, self.ip) };
        name
    }
    pub fn port_list(&self) -> String {
        if self.ports.is_empty() {
            "none of the checked ports".to_string()
        } else {
            self.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")
        }
    }
}

/// One flag per exposed service that is easy to abuse, each with the fix.
pub fn flags(device: &Device) -> Vec<Flag> {
    let mut out = Vec::new();
    let has = |p: u16| device.ports.contains(&p);
    if has(23) {
        out.push(Flag {
            what: "telnet is open: the password crosses the network in clear text".to_string(),
            fix: "turn telnet off on the device and use SSH; if it is the router, disable remote and LAN telnet in its admin page".to_string(),
        });
    }
    if has(1900) {
        out.push(Flag {
            what: "UPnP answers on this device, so software inside the network can open ports to the internet by itself".to_string(),
            fix: "turn UPnP off in the router; forward the few ports you actually need by hand".to_string(),
        });
    }
    if has(80) {
        out.push(Flag {
            what: "an admin page answers on plain http".to_string(),
            fix: "reach the admin page over https or only from a wired machine, and change the admin password from the default".to_string(),
        });
    }
    if has(7547) {
        out.push(Flag {
            what: "port 7547 (ISP management protocol) is reachable from inside the network".to_string(),
            fix: "ask the ISP to close CWMP on the router, or put the router in bridge mode behind your own".to_string(),
        });
    }
    if has(9100) {
        out.push(Flag {
            what: "a raw print port answers, so the printer accepts jobs from anyone on the network".to_string(),
            fix: "turn off raw 9100 printing or restrict the printer to known addresses".to_string(),
        });
    }
    if has(5000) || has(8080) || has(8443) {
        out.push(Flag {
            what: "an extra web panel answers on a non-standard port".to_string(),
            fix: "check what that panel is, put a password on it, and turn it off if you do not use it".to_string(),
        });
    }
    if !device.known {
        out.push(Flag {
            what: "this device is not on your allowlist".to_string(),
            fix: "identify it; if it is yours, press k to remember it, if it is not, change the wifi passphrase and reconnect your own devices".to_string(),
        });
    }
    out
}

pub fn known_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".local/share/shabaka/known_devices.txt")
}

pub fn known_list() -> Vec<String> {
    fs::read_to_string(known_path())
        .map(|text| text.lines().map(|l| l.trim().to_ascii_lowercase()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

pub fn remember(mac: &str) -> Result<(), String> {
    let path = known_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut lines = fs::read_to_string(&path).unwrap_or_default();
    if !lines.to_ascii_lowercase().contains(&mac.to_ascii_lowercase()) {
        lines.push_str(&format!("{}\n", mac.to_ascii_lowercase()));
        fs::write(&path, lines).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn forget(mac: &str) -> Result<(), String> {
    let path = known_path();
    let lines = fs::read_to_string(&path).unwrap_or_default();
    let kept: Vec<String> = lines
        .lines()
        .filter(|l| l.trim().to_ascii_lowercase() != mac.to_ascii_lowercase())
        .map(|l| l.to_string())
        .collect();
    fs::write(&path, kept.join("\n")).map_err(|e| e.to_string())
}

/// Neighbours the kernel already knows about.
pub fn arp_table() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/net/arp") {
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 4 && f[3] != "00:00:00:00:00:00" {
                out.push((f[0].to_string(), f[3].to_ascii_lowercase()));
            }
        }
    }
    if out.is_empty() {
        if let Ok(output) = Command::new("ip").args(["neigh", "show"]).output() {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 5 && f[4] == "lladdr" {
                    out.push((f[0].to_string(), f[2].to_ascii_lowercase()));
                }
            }
        }
    }
    out.sort();
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

/// Vendor names come from a system OUI file when one is installed. If none is,
/// the screen says unknown rather than guessing.
pub fn vendor_db() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let candidates = [
        "/usr/share/nmap/nmap-mac-prefixes",
        "/usr/share/ieee-data/oui.txt",
        "/usr/share/arp-scan/ieee-oui.txt",
    ];
    for path in candidates {
        let Ok(text) = fs::read_to_string(path) else { continue };
        for line in text.lines() {
            if let Some((prefix, vendor)) = line.split_once(|c: char| c.is_whitespace()) {
                let key: String = prefix.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase();
                if key.len() == 6 {
                    map.insert(key, vendor.trim().to_string());
                }
            }
        }
        if !map.is_empty() {
            break;
        }
    }
    map
}

pub fn vendor_of(mac: &str, db: &HashMap<String, String>) -> String {
    let key: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase();
    if key.len() < 6 {
        return "unknown".to_string();
    }
    db.get(&key[..6]).cloned().unwrap_or_else(|| "unknown".to_string())
}

pub fn hostname_of(ip: &str) -> String {
    Command::new("getent")
        .args(["hosts", ip])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .nth(1)
                .map(|s| s.trim_end_matches('.').to_string())
        })
        .unwrap_or_default()
}

pub fn open_ports(ip: &str) -> Vec<u16> {
    let Ok(addr) = ip.parse::<IpAddr>() else { return Vec::new() };
    let mut open = Vec::new();
    for port in PORTS {
        let target = SocketAddr::new(addr, *port);
        if TcpStream::connect_timeout(&target, Duration::from_millis(300)).is_ok() {
            open.push(*port);
        }
    }
    open
}

/// Blocking scan; run it from a job so the screen stays alive.
pub fn scan(arp: Vec<(String, String)>) -> Vec<Device> {
    let db = vendor_db();
    let known = known_list();
    arp.into_iter()
        .map(|(ip, mac)| Device {
            vendor: vendor_of(&mac, &db),
            hostname: hostname_of(&ip),
            ports: open_ports(&ip),
            known: known.iter().any(|k| k == &mac),
            ip,
            mac,
        })
        .collect()
}

pub fn simulated() -> Vec<Device> {
    vec![
        Device { ip: "192.168.1.1".into(), mac: "5c:a6:e6:1b:22:0a".into(), vendor: "router".into(), hostname: "router.lan".into(), ports: vec![53, 80, 443, 1900, 7547], known: true },
        Device { ip: "192.168.1.12".into(), mac: "f0:18:98:11:22:33".into(), vendor: "unknown".into(), hostname: "ahmed-laptop".into(), ports: vec![22], known: true },
        Device { ip: "192.168.1.20".into(), mac: "7c:d9:5c:aa:01:02".into(), vendor: "unknown".into(), hostname: "".into(), ports: vec![80, 554], known: true },
        Device { ip: "192.168.1.31".into(), mac: "9c:5c:8e:71:44:12".into(), vendor: "unknown".into(), hostname: "ahmed-iphone".into(), ports: vec![], known: true },
        Device { ip: "192.168.1.44".into(), mac: "3c:2e:ff:04:05:06".into(), vendor: "unknown".into(), hostname: "".into(), ports: vec![23, 80], known: false },
        Device { ip: "192.168.1.51".into(), mac: "84:16:f9:33:07:2b".into(), vendor: "unknown".into(), hostname: "printer".into(), ports: vec![9100], known: true },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(ports: Vec<u16>, known: bool) -> Device {
        Device {
            ip: "192.168.1.44".into(),
            mac: "3c:2e:ff:04:05:06".into(),
            vendor: "unknown".into(),
            hostname: String::new(),
            ports,
            known,
        }
    }

    #[test]
    fn telnet_and_upnp_and_plain_http_each_get_a_flag_with_a_fix() {
        let flags = flags(&device(vec![23, 1900, 80], true));
        assert!(flags.iter().any(|f| f.what.contains("telnet")));
        assert!(flags.iter().any(|f| f.what.contains("UPnP")));
        assert!(flags.iter().any(|f| f.what.contains("plain http")));
        assert!(flags.iter().all(|f| !f.fix.is_empty()));
    }

    #[test]
    fn a_quiet_known_device_gets_no_flag() {
        assert!(flags(&device(vec![443], true)).is_empty());
    }

    #[test]
    fn a_stranger_is_flagged_even_with_no_ports() {
        let flags = flags(&device(vec![], false));
        assert_eq!(flags.len(), 1);
        assert!(flags[0].what.contains("allowlist"));
    }

    #[test]
    fn vendor_lookup_uses_the_prefix_only() {
        let mut db = HashMap::new();
        db.insert("5ca6e6".to_string(), "Example Networks".to_string());
        assert_eq!(vendor_of("5C:A6:E6:1B:22:0A", &db), "Example Networks");
        assert_eq!(vendor_of("00:11:22:33:44:55", &db), "unknown");
    }
}
