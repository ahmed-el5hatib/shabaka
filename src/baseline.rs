//! A snapshot of the network, and what changed since the last one.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::devices::Device;
use crate::model::Ap;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Snapshot {
    pub taken: String,
    pub devices: Vec<DeviceRow>,
    pub aps: Vec<ApRow>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceRow {
    pub mac: String,
    pub ip: String,
    pub ports: Vec<u16>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ApRow {
    pub ssid: String,
    pub bssid: String,
    pub encryption: String,
    pub channel: u16,
}

pub fn path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".local/share/shabaka/baseline.json")
}

pub fn load() -> Option<Snapshot> {
    let text = fs::read_to_string(path()).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save(snapshot: &Snapshot) -> Result<(), String> {
    let path = path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let text = serde_json::to_string_pretty(snapshot).map_err(|e| e.to_string())?;
    fs::write(&path, text).map_err(|e| e.to_string())
}

pub fn snapshot(devices: &[Device], aps: &[Ap], taken: String) -> Snapshot {
    Snapshot {
        taken,
        devices: devices
            .iter()
            .map(|d| DeviceRow { mac: d.mac.clone(), ip: d.ip.clone(), ports: d.ports.clone() })
            .collect(),
        aps: aps
            .iter()
            .map(|a| ApRow {
                ssid: a.ssid.clone(),
                bssid: a.bssid.clone(),
                encryption: a.encryption(),
                channel: a.channel,
            })
            .collect(),
    }
}

/// One line per change: new device, missing device, port opened or closed,
/// encryption weakened, channel moved.
pub fn diff(old: &Snapshot, new: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    for device in &new.devices {
        match old.devices.iter().find(|d| d.mac.eq_ignore_ascii_case(&device.mac)) {
            None => out.push(format!("new device {} at {} with ports {:?}", device.mac, device.ip, device.ports)),
            Some(before) => {
                let opened: Vec<u16> = device.ports.iter().filter(|p| !before.ports.contains(p)).copied().collect();
                let closed: Vec<u16> = before.ports.iter().filter(|p| !device.ports.contains(p)).copied().collect();
                if !opened.is_empty() {
                    out.push(format!("{} ({}) opened port(s) {:?}", device.mac, device.ip, opened));
                }
                if !closed.is_empty() {
                    out.push(format!("{} ({}) closed port(s) {:?}", device.mac, device.ip, closed));
                }
                if before.ip != device.ip {
                    out.push(format!("{} moved from {} to {}", device.mac, before.ip, device.ip));
                }
            }
        }
    }
    for before in &old.devices {
        if !new.devices.iter().any(|d| d.mac.eq_ignore_ascii_case(&before.mac)) {
            out.push(format!("device {} ({}) is gone", before.mac, before.ip));
        }
    }
    for ap in &new.aps {
        match old.aps.iter().find(|a| a.bssid.eq_ignore_ascii_case(&ap.bssid)) {
            None => out.push(format!("new access point {} {} on channel {}", ap.ssid, ap.bssid, ap.channel)),
            Some(before) => {
                if before.encryption != ap.encryption {
                    out.push(format!("{} {} encryption {} -> {}", ap.ssid, ap.bssid, before.encryption, ap.encryption));
                }
                if before.channel != ap.channel {
                    out.push(format!("{} {} channel {} -> {}", ap.ssid, ap.bssid, before.channel, ap.channel));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(mac: &str, ip: &str, ports: Vec<u16>) -> DeviceRow {
        DeviceRow { mac: mac.into(), ip: ip.into(), ports }
    }

    #[test]
    fn reports_new_devices_new_ports_and_encryption_change() {
        let old = Snapshot {
            taken: "t0".into(),
            devices: vec![device("aa:bb:cc:00:00:01", "10.0.0.2", vec![80])],
            aps: vec![ApRow { ssid: "Home".into(), bssid: "5C:A6:E6:1B:22:0A".into(), encryption: "WPA2/PSK/CCMP".into(), channel: 6 }],
        };
        let new = Snapshot {
            taken: "t1".into(),
            devices: vec![
                device("aa:bb:cc:00:00:01", "10.0.0.2", vec![80, 23]),
                device("aa:bb:cc:00:00:09", "10.0.0.7", vec![]),
            ],
            aps: vec![ApRow { ssid: "Home".into(), bssid: "5C:A6:E6:1B:22:0A".into(), encryption: "open".into(), channel: 11 }],
        };
        let changes = diff(&old, &new);
        assert!(changes.iter().any(|c| c.contains("new device aa:bb:cc:00:00:09")));
        assert!(changes.iter().any(|c| c.contains("opened port(s) [23]")));
        assert!(changes.iter().any(|c| c.contains("WPA2/PSK/CCMP -> open")));
        assert!(changes.iter().any(|c| c.contains("channel 6 -> 11")));
    }
}
