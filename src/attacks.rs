//! The paths beyond the four-way handshake: WPS, the WPA3 posture, WEP, and
//! the rogue access point check.
//!
//! Decisions live here so they can be tested without a radio; the engine runs
//! the commands these decisions name.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::capture::Rsn;
use crate::model::Ap;

// ---- WPA3 -----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wpa3Mode {
    SaeOnly,
    Transition,
    Wpa2,
    Enterprise,
    Open,
    Wep,
    Unknown,
}

impl Wpa3Mode {
    /// The RSN element from the capture when there is one, the airodump
    /// columns when there is not. The element is the better answer: it names
    /// the AKM suites rather than the summary airodump prints.
    pub fn of(ap: &Ap) -> Wpa3Mode {
        let rsn: Rsn = ap.rsn;
        if rsn.any() {
            return if rsn.sae && rsn.psk {
                Wpa3Mode::Transition
            } else if rsn.sae {
                Wpa3Mode::SaeOnly
            } else if rsn.eap {
                Wpa3Mode::Enterprise
            } else if rsn.owe {
                Wpa3Mode::Open
            } else {
                Wpa3Mode::Wpa2
            };
        }
        let privacy = ap.privacy.to_ascii_uppercase();
        let auth = ap.auth.to_ascii_uppercase();
        if privacy.contains("WEP") {
            return Wpa3Mode::Wep;
        }
        // an empty privacy column means no beacon was seen, not that the
        // network has no key
        if privacy.is_empty() {
            return Wpa3Mode::Unknown;
        }
        if privacy.contains("OPN") || privacy == "OPEN" {
            return Wpa3Mode::Open;
        }
        let sae = auth.contains("SAE") || privacy.contains("WPA3");
        let psk = auth.contains("PSK");
        let eap = auth.contains("MGT") || auth.contains("802.1X") || auth.contains("EAP");
        if eap {
            return Wpa3Mode::Enterprise;
        }
        if sae && psk {
            return Wpa3Mode::Transition;
        }
        if sae {
            return Wpa3Mode::SaeOnly;
        }
        if privacy.contains("WPA") {
            return Wpa3Mode::Wpa2;
        }
        Wpa3Mode::Unknown
    }

    pub fn label(&self) -> &'static str {
        match self {
            Wpa3Mode::SaeOnly => "WPA3-SAE only",
            Wpa3Mode::Transition => "WPA2/WPA3 transition mode",
            Wpa3Mode::Wpa2 => "WPA2-PSK",
            Wpa3Mode::Enterprise => "WPA2-Enterprise (802.1X)",
            Wpa3Mode::Open => "open",
            Wpa3Mode::Wep => "WEP",
            Wpa3Mode::Unknown => "unknown",
        }
    }

    /// What it means for the passphrase, in one line.
    pub fn means(&self) -> &'static str {
        match self {
            Wpa3Mode::SaeOnly => {
                "SAE only: the four-way handshake does not carry a crackable passphrase, so a capture here is not an offline attack"
            }
            Wpa3Mode::Transition => {
                "both SAE and PSK are offered: a client that asks for WPA2 is served WPA2, so the network is only as strong as its PSK"
            }
            Wpa3Mode::Wpa2 => "PSK only: a captured handshake is an offline attack on the passphrase",
            Wpa3Mode::Enterprise => {
                "802.1X: there is no shared passphrase to capture; the weak point is the client's trust in the RADIUS server"
            }
            Wpa3Mode::Open => "no key at all: anyone in range can join and read what is not encrypted above layer 2",
            Wpa3Mode::Wep => "WEP: broken regardless of the key length",
            Wpa3Mode::Unknown => "the beacons did not say: no RSN element was read for this bssid",
        }
    }

    pub fn fix(&self) -> &'static str {
        match self {
            Wpa3Mode::SaeOnly => "keep it: WPA3-SAE with PMF on is the strongest option a home router offers",
            Wpa3Mode::Transition => {
                "turn off the WPA2 half once every device joins with WPA3, or keep a long random passphrase for the WPA2 side"
            }
            Wpa3Mode::Wpa2 => "move the router to WPA3-SAE, or WPA2/WPA3 mixed where an old device needs it",
            Wpa3Mode::Enterprise => {
                "validate the RADIUS certificate on every client, and do not let clients accept any certificate"
            }
            Wpa3Mode::Open => "put a key on it; a guest network still wants WPA2 or WPA3 with a shared guest key",
            Wpa3Mode::Wep => "replace WEP with WPA2-AES or WPA3; no WEP key is worth keeping",
            Wpa3Mode::Unknown => "rescan with the capture running so the RSN element is in the file",
        }
    }

    /// The downgrade is the finding in transition mode: this is the sentence
    /// the screen and the report both use.
    pub fn downgrade_note(&self) -> Option<&'static str> {
        match self {
            Wpa3Mode::Transition => Some(
                "transition mode is the finding: a twin advertising the same name with WPA2 only pulls a client back to WPA2, and from there the passphrase falls to the same offline attack as any WPA2 network",
            ),
            _ => None,
        }
    }
}

/// Said once, on the WPA3 screen, so the boundary is not a surprise.
pub fn sae_flood_note() -> &'static str {
    "an SAE flood drains the access point's handshake queue: that is a denial of service against everyone on the network, not a test of the passphrase, so shabaka does not do it"
}

// ---- WPS ------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WpsMode {
    PixieDust,
    Pin,
}

impl WpsMode {
    pub fn label(&self) -> &'static str {
        match self {
            WpsMode::PixieDust => "pixiedust",
            WpsMode::Pin => "pin",
        }
    }
    pub fn detail(&self) -> &'static str {
        match self {
            WpsMode::PixieDust => {
                "offline: it takes the M1/M3 exchange and attacks the registrar's nonce, so it needs no PIN guesses and cannot lock the AP"
            }
            WpsMode::Pin => {
                "online: it guesses the PIN against the live registrar, which is slow and locks the AP after a few wrong tries"
            }
        }
    }
    pub fn command(&self, iface: &str, bssid: &str, channel: u16, budget_secs: u64) -> Vec<String> {
        // reaver runs directly. The budget is the app's job (engine's
        // wait_bounded), not the external `timeout` binary: depending on it made
        // both WPS modes die on a machine without it, and its exit 124 on the
        // budget read as a failed attempt when it is the normal end.
        let _ = budget_secs;
        let mut out: Vec<String> = vec!["reaver".into()];
        out.extend([
            "-i".into(),
            iface.to_string(),
            "-b".into(),
            bssid.to_string(),
            "-c".into(),
            channel.to_string(),
        ]);
        match self {
            WpsMode::PixieDust => out.extend(["-K".into(), "1".into(), "-vv".into()]),
            WpsMode::Pin => out.extend(["-d".into(), "2".into(), "-vv".into(), "-N".into()]),
        }
        out
    }
    pub fn budget_secs(&self) -> u64 {
        match self {
            WpsMode::PixieDust => 120,
            WpsMode::Pin => 600,
        }
    }
}

/// PixieDust first because it is offline and finishes in seconds on a router
/// with a weak nonce; the PIN path is the fallback, and a locked AP has no PIN
/// path at all.
pub fn wps_plan(locked: bool) -> Vec<WpsMode> {
    let mut out = vec![WpsMode::PixieDust];
    if !locked {
        out.push(WpsMode::Pin);
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct WpsAttempt {
    pub mode: Option<WpsMode>,
    pub secs: f64,
    pub pin: Option<String>,
    pub psk: Option<String>,
    pub note: String,
    pub locked: bool,
}

impl WpsAttempt {
    pub fn worked(&self) -> bool {
        self.psk.is_some() || self.pin.is_some()
    }

    pub fn summary(&self) -> String {
        match self.mode {
            None => "nothing tried yet".to_string(),
            Some(mode) => {
                let head = format!("{} ", mode.label());
                if self.psk.is_some() || self.pin.is_some() {
                    format!(
                        "{head}worked in {:.0}s: pin {} passphrase {}",
                        self.secs,
                        self.pin.clone().unwrap_or_else(|| "-".into()),
                        self.psk.clone().unwrap_or_else(|| "-".into())
                    )
                } else if self.note.is_empty() {
                    format!("{head}ran for {:.0}s and found nothing", self.secs)
                } else {
                    format!("{head}ran for {:.0}s: {}", self.secs, self.note)
                }
            }
        }
    }
}

// ---- rogue access points and portals --------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rogue {
    pub severity: Severity,
    pub what: String,
    pub fix: String,
}

fn normalise(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Lookalike names, an open twin of a secured network, and the "free wifi"
/// shape a portal page usually arrives on. All of it from what the scan
/// already holds: nothing here sends a frame.
pub fn rogues(aps: &[Ap], known: &[String]) -> Vec<Rogue> {
    let mut out: Vec<Rogue> = Vec::new();
    let secured: Vec<&Ap> = aps
        .iter()
        .filter(|ap| !ap.privacy.is_empty() && !ap.privacy.eq_ignore_ascii_case("OPN"))
        .collect();

    for ap in aps {
        let ssid = ap.ssid.trim();
        if ssid.is_empty() {
            continue;
        }
        // only a beacon that says OPN is open; an unseen beacon is unknown
        let open = ap.privacy.eq_ignore_ascii_case("OPN");

        if open {
            if let Some(secure) = secured
                .iter()
                .find(|s| s.ssid.eq_ignore_ascii_case(ssid) && !s.bssid.eq_ignore_ascii_case(&ap.bssid))
            {
                out.push(Rogue {
                    severity: Severity::High,
                    what: format!(
                        "\"{ssid}\" is advertised twice: {} is open and {} is {}; an open twin of a secured name is how a portal page collects a passphrase",
                        ap.bssid,
                        secure.bssid,
                        secure.encryption()
                    ),
                    fix: "treat the open one as hostile: do not join it, and if it is not yours, find the device broadcasting it".into(),
                });
                continue;
            }
        }

        let mine = normalise(ssid);
        for name in known {
            let other = normalise(name);
            if other.is_empty() || other == mine {
                continue;
            }
            if other.len() >= 5 && distance(&other, &mine) <= 2 {
                out.push(Rogue {
                    severity: if open { Severity::High } else { Severity::Medium },
                    what: format!(
                        "\"{ssid}\" ({}) is one or two characters from \"{name}\", which is on your own list",
                        ap.bssid
                    ),
                    fix: "check the bssid against your router before joining anything with this name".into(),
                });
                break;
            }
        }

        if open {
            let lower = mine.clone();
            let bait = ["free", "wifi", "guest", "hotspot", "login"]
                .iter()
                .any(|w| lower.contains(w));
            if bait {
                out.push(Rogue {
                    severity: Severity::Low,
                    what: format!(
                        "\"{ssid}\" ({}) is open and advertises itself as free or guest access; that is the shape a login page arrives on",
                        ap.bssid
                    ),
                    fix: "join it only if you know whose it is; a page that asks for a password on an open network is the thing to walk away from".into(),
                });
            }
        }
    }

    out.sort_by(|a, b| {
        let rank = |s: Severity| match s {
            Severity::High => 0,
            Severity::Medium => 1,
            Severity::Low => 2,
        };
        rank(a.severity).cmp(&rank(b.severity)).then(a.what.cmp(&b.what))
    });
    let mut seen = std::collections::HashSet::new();
    out.retain(|rogue| seen.insert(rogue.what.clone()));
    out
}

/// The default route's next hop, so the portal check knows where to look.
pub fn default_gateway() -> Option<String> {
    let out = std::process::Command::new("ip").args(["route", "show", "default"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if let Some(pos) = fields.iter().position(|f| *f == "via") {
            if let Some(ip) = fields.get(pos + 1) {
                return Some(ip.to_string());
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct Portal {
    pub gateway: String,
    pub status: Option<u16>,
    pub location: Option<String>,
    pub login_form: bool,
}

impl Portal {
    pub fn looks_like_portal(&self) -> bool {
        self.login_form
            || self
                .location
                .as_deref()
                .map(|l| {
                    let l = l.to_ascii_lowercase();
                    l.contains("login") || l.contains("portal") || l.contains("captive") || l.contains("signin")
                })
                .unwrap_or(false)
    }

    pub fn summary(&self) -> String {
        let status = self.status.map(|s| s.to_string()).unwrap_or_else(|| "no answer".into());
        if self.looks_like_portal() {
            format!(
                "the gateway at {} answers HTTP with a login page (status {status}{})",
                self.gateway,
                self.location
                    .as_deref()
                    .map(|l| format!(", redirect to {l}"))
                    .unwrap_or_default()
            )
        } else {
            format!("the gateway at {} answers HTTP normally (status {status})", self.gateway)
        }
    }
}

/// One unauthenticated GET to the gateway, which is a read: no credential is
/// sent and nothing is submitted. This is the check for "is the network I am
/// on right now showing me a login page".
pub fn portal_probe(gateway: &str) -> Result<Portal, String> {
    let addr = format!("{gateway}:80");
    let sock = addr
        .parse()
        .map_err(|_| format!("{gateway} is not an address"))?;
    let mut stream = TcpStream::connect_timeout(&sock, Duration::from_secs(3))
        .map_err(|e| format!("nothing answered on {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: connectivity-check\r\nUser-Agent: shabaka\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok());
    let location = text
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("location:"))
        .map(|l| l[9..].trim().to_string());
    let lower = text.to_ascii_lowercase();
    let login_form = lower.contains("<form")
        && (lower.contains("password") || lower.contains("passwd") || lower.contains("login"));
    Ok(Portal { gateway: gateway.to_string(), status, location, login_form })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Pmf;

    fn ap(bssid: &str, ssid: &str, privacy: &str, auth: &str, rsn: Rsn) -> Ap {
        Ap {
            bssid: bssid.into(),
            ssid: ssid.into(),
            channel: 6,
            privacy: privacy.into(),
            cipher: if privacy.is_empty() { String::new() } else { "CCMP".into() },
            auth: auth.into(),
            signal: -50,
            clients: 0,
            pmf: Pmf::Unknown,
            rsn,
        }
    }

    #[test]
    fn reads_wpa3_posture_from_the_akm_suites() {
        let sae = Rsn { sae: true, ..Default::default() };
        assert_eq!(Wpa3Mode::of(&ap("aa:aa:aa:aa:aa:01", "x", "WPA3", "SAE", sae)), Wpa3Mode::SaeOnly);
        let both = Rsn { sae: true, psk: true, ..Default::default() };
        assert_eq!(Wpa3Mode::of(&ap("aa:aa:aa:aa:aa:02", "x", "WPA2 WPA3", "SAE PSK", both)), Wpa3Mode::Transition);
        let psk = Rsn { psk: true, ..Default::default() };
        assert_eq!(Wpa3Mode::of(&ap("aa:aa:aa:aa:aa:03", "x", "WPA2", "PSK", psk)), Wpa3Mode::Wpa2);
        let eap = Rsn { eap: true, ..Default::default() };
        assert_eq!(Wpa3Mode::of(&ap("aa:aa:aa:aa:aa:04", "x", "WPA2", "MGT", eap)), Wpa3Mode::Enterprise);
    }

    #[test]
    fn falls_back_to_the_scan_columns_when_no_rsn_was_read() {
        let none = Rsn::default();
        assert_eq!(Wpa3Mode::of(&ap("aa:aa:aa:aa:aa:05", "x", "WPA2 WPA3", "SAE PSK", none)), Wpa3Mode::Transition);
        assert_eq!(Wpa3Mode::of(&ap("aa:aa:aa:aa:aa:06", "x", "WEP", "", none)), Wpa3Mode::Wep);
        assert_eq!(Wpa3Mode::of(&ap("aa:aa:aa:aa:aa:07", "x", "OPN", "", none)), Wpa3Mode::Open);
    }

    #[test]
    fn transition_mode_is_the_finding_and_sae_only_is_not() {
        assert!(Wpa3Mode::Transition.downgrade_note().unwrap().contains("WPA2"));
        assert!(Wpa3Mode::SaeOnly.downgrade_note().is_none());
        assert!(Wpa3Mode::SaeOnly.means().contains("not an offline attack"));
    }

    #[test]
    fn wps_tries_pixiedust_first_and_skips_the_pin_when_locked() {
        assert_eq!(wps_plan(false), vec![WpsMode::PixieDust, WpsMode::Pin]);
        assert_eq!(wps_plan(true), vec![WpsMode::PixieDust]);
        let cmd = WpsMode::PixieDust.command("wlan0mon", "5C:A6:E6:1B:22:0A", 6, 120);
        assert!(cmd.contains(&"-K".to_string()));
        assert!(cmd.contains(&"1".to_string()));
        // reaver itself, not `timeout reaver`: the budget is kept by the app, so
        // a machine without the timeout binary can still run the attack, and the
        // budget closing is not mistaken for a failed attempt
        assert_eq!(cmd[0], "reaver", "the WPS attack is run through another program: {cmd:?}");
        assert!(
            !cmd.iter().any(|a| a == "timeout"),
            "the external timeout binary is still in the argument vector: {cmd:?}"
        );
    }

    #[test]
    fn an_attempt_says_which_path_worked_and_how_long() {
        let mut attempt = WpsAttempt { mode: Some(WpsMode::PixieDust), secs: 12.0, ..Default::default() };
        assert!(!attempt.worked());
        attempt.psk = Some("Ahmed2024".into());
        assert!(attempt.worked());
        let text = attempt.summary();
        assert!(text.contains("pixiedust"));
        assert!(text.contains("12s"));
        assert!(text.contains("Ahmed2024"));
    }

    #[test]
    fn flags_an_open_twin_and_a_lookalike() {
        let aps = vec![
            ap("5C:A6:E6:1B:22:0A", "Ahmed_Home", "WPA2", "PSK", Rsn { psk: true, ..Default::default() }),
            ap("B4:0F:3B:71:9C:02", "Ahmed_Home", "OPN", "", Rsn::default()),
            ap("00:11:22:33:44:55", "Ahmed_H0me", "WPA2", "PSK", Rsn { psk: true, ..Default::default() }),
            ap("00:11:22:33:44:66", "Cafe_Nile_Free", "OPN", "", Rsn::default()),
        ];
        let found = rogues(&aps, &["Ahmed_Home".to_string()]);
        assert!(found.iter().any(|r| r.severity == Severity::High && r.what.contains("open")));
        assert!(found.iter().any(|r| r.what.contains("one or two characters")));
        assert!(found.iter().any(|r| r.what.contains("free or guest")));
        assert!(found.iter().all(|r| !r.fix.is_empty()));
    }

    #[test]
    fn a_clean_scan_produces_no_findings() {
        let aps = vec![
            ap("5C:A6:E6:1B:22:0A", "Ahmed_Home", "WPA2", "PSK", Rsn { psk: true, ..Default::default() }),
            ap("00:1D:AA:2F:8A:11", "Neighbour_5G", "WPA2", "PSK", Rsn { psk: true, ..Default::default() }),
        ];
        assert!(rogues(&aps, &["Ahmed_Home".to_string()]).is_empty());
    }

    #[test]
    fn a_redirect_to_a_login_page_is_a_portal() {
        let portal = Portal {
            gateway: "192.168.1.1".into(),
            status: Some(302),
            location: Some("http://192.168.1.1/login.html".into()),
            login_form: false,
        };
        assert!(portal.looks_like_portal());
        assert!(portal.summary().contains("login page"));
        let normal = Portal { gateway: "192.168.1.1".into(), status: Some(200), location: None, login_form: false };
        assert!(!normal.looks_like_portal());
    }
}
