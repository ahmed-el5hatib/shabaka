//! What is installed, what is missing, and the exact command that fixes it.

use std::path::PathBuf;
use std::process::Command;

use crate::probe::which;

pub struct ToolSpec {
    pub bin: &'static str,
    pub pkg: &'static str,
    pub what: &'static str,
}

pub const TOOLS: &[ToolSpec] = &[
    ToolSpec { bin: "airmon-ng", pkg: "aircrack-ng", what: "monitor mode on and off" },
    ToolSpec { bin: "airodump-ng", pkg: "aircrack-ng", what: "scan and capture" },
    ToolSpec { bin: "aireplay-ng", pkg: "aircrack-ng", what: "deauth, injection test" },
    ToolSpec { bin: "aircrack-ng", pkg: "aircrack-ng", what: "wordlist run" },
    ToolSpec { bin: "hcxdumptool", pkg: "hcxdumptool", what: "PMKID capture, no client needed" },
    ToolSpec { bin: "hcxpcapngtool", pkg: "hcxtools", what: "hashcat 22000 export" },
    ToolSpec { bin: "wash", pkg: "reaver", what: "WPS check" },
    ToolSpec { bin: "reaver", pkg: "reaver", what: "WPS run" },
    ToolSpec { bin: "bully", pkg: "bully", what: "WPS run, alternative" },
    ToolSpec { bin: "hostapd-wpe", pkg: "hostapd-wpe", what: "enterprise twin with a rogue RADIUS" },
    ToolSpec { bin: "asleap", pkg: "asleap", what: "mschapv2 offline crack" },
    ToolSpec { bin: "wifite", pkg: "wifite", what: "automated suite" },
    ToolSpec { bin: "bettercap", pkg: "bettercap", what: "framework" },
    ToolSpec { bin: "mdk4", pkg: "mdk4", what: "frame injection tests" },
    ToolSpec { bin: "kismet", pkg: "kismet", what: "passive survey" },
    ToolSpec { bin: "hashcat", pkg: "hashcat", what: "GPU cracking" },
    ToolSpec { bin: "nmcli", pkg: "network-manager", what: "release the adapter from NetworkManager" },
    ToolSpec { bin: "iw", pkg: "iw", what: "capability check" },
    ToolSpec { bin: "rfkill", pkg: "rfkill", what: "unblock the radio" },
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
