//! What is installed, what is missing, and the exact command that fixes it.

use std::path::PathBuf;
use std::process::Command;

use crate::probe::which;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Group {
    Suite,
    Hcx,
    Wps,
    Framework,
    Crack,
    Net,
    Eap,
}

impl Group {
    pub fn label(&self) -> &'static str {
        match self {
            Group::Suite => "aircrack-ng suite",
            Group::Hcx => "hcxdumptool / hcxtools",
            Group::Wps => "WPS",
            Group::Framework => "frameworks",
            Group::Crack => "cracking",
            Group::Net => "system",
            Group::Eap => "802.1X",
        }
    }
}

pub struct ToolSpec {
    pub bin: &'static str,
    pub pkg: &'static str,
    pub group: Group,
    pub what: &'static str,
}

pub const TOOLS: &[ToolSpec] = &[
    ToolSpec { bin: "airmon-ng", pkg: "aircrack-ng", group: Group::Suite, what: "monitor mode on and off" },
    ToolSpec { bin: "airodump-ng", pkg: "aircrack-ng", group: Group::Suite, what: "scan and capture" },
    ToolSpec { bin: "aireplay-ng", pkg: "aircrack-ng", group: Group::Suite, what: "deauth, injection test" },
    ToolSpec { bin: "aircrack-ng", pkg: "aircrack-ng", group: Group::Suite, what: "wordlist run" },
    ToolSpec { bin: "hcxdumptool", pkg: "hcxdumptool", group: Group::Hcx, what: "PMKID capture, no client needed" },
    ToolSpec { bin: "hcxpcapngtool", pkg: "hcxtools", group: Group::Hcx, what: "hashcat 22000 export" },
    ToolSpec { bin: "wash", pkg: "reaver", group: Group::Wps, what: "WPS check" },
    ToolSpec { bin: "reaver", pkg: "reaver", group: Group::Wps, what: "WPS run" },
    ToolSpec { bin: "bully", pkg: "bully", group: Group::Wps, what: "WPS run, alternative" },
    ToolSpec { bin: "hostapd-wpe", pkg: "hostapd-wpe", group: Group::Eap, what: "enterprise twin with a rogue RADIUS" },
    ToolSpec { bin: "asleap", pkg: "asleap", group: Group::Eap, what: "mschapv2 offline crack" },
    ToolSpec { bin: "wifite", pkg: "wifite", group: Group::Framework, what: "automated suite" },
    ToolSpec { bin: "bettercap", pkg: "bettercap", group: Group::Framework, what: "framework" },
    ToolSpec { bin: "mdk4", pkg: "mdk4", group: Group::Framework, what: "frame injection tests" },
    ToolSpec { bin: "kismet", pkg: "kismet", group: Group::Framework, what: "passive survey" },
    ToolSpec { bin: "hashcat", pkg: "hashcat", group: Group::Crack, what: "GPU cracking" },
    ToolSpec { bin: "nmcli", pkg: "network-manager", group: Group::Net, what: "release the adapter from NetworkManager" },
    ToolSpec { bin: "iw", pkg: "iw", group: Group::Net, what: "capability check" },
    ToolSpec { bin: "rfkill", pkg: "rfkill", group: Group::Net, what: "unblock the radio" },
];

pub struct ToolStatus {
    pub spec: &'static ToolSpec,
    pub path: Option<PathBuf>,
}

impl ToolStatus {
    pub fn present(&self) -> bool {
        self.path.is_some()
    }
}

pub fn detect() -> Vec<ToolStatus> {
    TOOLS.iter().map(|spec| ToolStatus { spec, path: which(spec.bin) }).collect()
}

pub fn apt_command(spec: &ToolSpec) -> String {
    format!("sudo apt install -y {}", spec.pkg)
}

/// Runs the install only after the screen has shown `apt_command` and he said yes.
pub fn install(spec: &ToolSpec) -> Result<String, String> {
    let output = Command::new("sudo")
        .args(["-n", "apt-get", "install", "-y", spec.pkg])
        .output()
        .map_err(|e| format!("could not run sudo: {e}"))?;
    if output.status.success() {
        Ok(format!("installed {}", spec.pkg))
    } else {
        let tail = String::from_utf8_lossy(&output.stderr).lines().last().unwrap_or("").to_string();
        Err(format!("sudo could not install it here ({tail}). run: {}", apt_command(spec)))
    }
}
