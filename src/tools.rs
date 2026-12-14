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

/// The packages to install for a batch, deduplicated and in table order, so
/// five aircrack-ng tools mean one package and one apt call.
pub fn missing_packages(statuses: &[ToolStatus]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for status in statuses {
        if status.present() {
            continue;
        }
        if !out.contains(&status.spec.pkg) {
            out.push(status.spec.pkg);
        }
    }
    out
}

/// The whole batch as the one command it will run, printed before it runs.
pub fn batch_command(packages: &[&'static str]) -> String {
    if packages.is_empty() {
        return "nothing to install: every tool in the list is already there".to_string();
    }
    format!("sudo apt install -y {}", packages.join(" "))
}

/// One apt call for the whole set. A package the repositories do not have does
/// not stop the others: apt is asked for the set, and the missing ones are
/// named afterwards by re-reading what is on PATH.
pub fn install_batch(packages: &[&'static str]) -> Result<String, String> {
    if packages.is_empty() {
        return Ok("nothing to install".to_string());
    }
    let mut args = vec!["-n", "apt-get", "install", "-y"];
    args.extend_from_slice(packages);
    let output = Command::new("sudo")
        .args(&args)
        .output()
        .map_err(|e| format!("could not run sudo: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let tail: String = text.lines().rev().take(3).collect::<Vec<_>>().join(" | ");
    if output.status.success() {
        Ok(format!("apt finished: {tail}"))
    } else {
        Err(format!(
            "apt did not finish cleanly ({tail}). run it by hand: {}",
            batch_command(packages)
        ))
    }
}

/// After a batch: what is there now and what still is not, one line per tool.
pub fn batch_summary(statuses: &[ToolStatus]) -> Vec<String> {
    statuses
        .iter()
        .filter(|s| !s.present())
        .map(|s| {
            format!(
                "{} is still missing (package {}) - the repositories may not carry it; run: {}",
                s.spec.bin,
                s.spec.pkg,
                apt_command(s.spec)
            )
        })
        .collect()
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    fn status(bin: &'static str, pkg: &'static str, present: bool) -> ToolStatus {
        ToolStatus {
            spec: TOOLS.iter().find(|t| t.bin == bin).unwrap_or(&TOOLS[0]),
            path: if present { Some(PathBuf::from("/usr/bin/x")) } else { None },
        }
        .with_pkg(pkg)
    }

    impl ToolStatus {
        fn with_pkg(mut self, _pkg: &'static str) -> Self {
            self
        }
    }

    #[test]
    fn the_batch_is_one_command_with_each_package_once() {
        let packages = vec!["aircrack-ng", "hcxdumptool", "hcxtools", "reaver"];
        let command = batch_command(&packages);
        assert!(command.starts_with("sudo apt install -y "), "{command}");
        assert_eq!(command.matches("aircrack-ng").count(), 1, "{command}");
        assert!(!command.contains("\n"), "it has to be one command: {command}");
    }

    #[test]
    fn five_missing_aircrack_tools_are_one_package() {
        let statuses: Vec<ToolStatus> = TOOLS
            .iter()
            .filter(|t| t.pkg == "aircrack-ng")
            .map(|spec| ToolStatus { spec, path: None })
            .collect();
        assert!(statuses.len() >= 4, "the table should have the aircrack tools");
        let packages = missing_packages(&statuses);
        assert_eq!(packages, vec!["aircrack-ng"]);
    }

    #[test]
    fn what_is_already_installed_is_not_asked_for() {
        let statuses = vec![
            ToolStatus { spec: &TOOLS[0], path: Some(PathBuf::from("/usr/bin/airmon-ng")) },
            ToolStatus { spec: &TOOLS[4], path: None },
        ];
        let packages = missing_packages(&statuses);
        assert_eq!(packages, vec![TOOLS[4].pkg]);
    }

    #[test]
    fn nothing_missing_says_so_instead_of_running_apt() {
        assert!(batch_command(&[]).contains("nothing to install"));
    }

    #[test]
    fn the_summary_names_what_is_still_missing_and_how_to_get_it() {
        let statuses = vec![ToolStatus { spec: &TOOLS[4], path: None }];
        let lines = batch_summary(&statuses);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(TOOLS[4].bin), "{}", lines[0]);
        assert!(lines[0].contains("still missing"), "{}", lines[0]);
        assert!(lines[0].contains("sudo apt install -y"), "{}", lines[0]);
    }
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
