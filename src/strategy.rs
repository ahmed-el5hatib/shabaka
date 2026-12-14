//! What the auto path should do, decided from evidence, with the reason said
//! out loud.
//!
//! Nothing here runs a command. It turns what the app already knows - PMF on
//! the target, whether a client is visible, whether the card can even see the
//! band, what the capture turned out to hold - into a choice and a sentence a
//! person can read in the run log. Every branch says why, because "it went for
//! PMKID" is useless without "because PMF is on and deauth would be ignored".

use crate::capture::Pmf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Band {
    /// The card can work both bands, so the scan lists both.
    Both,
    /// A 2.4 GHz only card: the scan stays on 2.4 instead of listing 5 GHz
    /// networks it could never use.
    Only24,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    /// PMF is on: deauth is ignored, so go for the PMKID.
    PmkidFirst,
    /// No client on the target: there is nothing to knock off.
    PmkidNoClients,
    /// A client is visible and PMF is off: frames, then capture.
    DeauthThenCapture,
}

#[derive(Clone, Copy, Debug)]
pub struct Evidence {
    pub pmf: Pmf,
    /// Clients seen talking to this access point.
    pub clients: usize,
    /// The adapter cannot see 5 GHz.
    pub card_24_only: bool,
}

impl Default for Evidence {
    fn default() -> Self {
        Evidence { pmf: Pmf::Unknown, clients: 0, card_24_only: false }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub scan: Band,
    pub path: Path,
    /// PMKID runs first on every WPA2 target, because it needs no client and
    /// sends nothing. When it comes back empty and a client is visible, the
    /// handshake follows and the summary says why.
    pub fall_through_to_handshake: bool,
    /// Whether the run may ask about sending deauth frames at all.
    pub ask_deauth: bool,
    /// Why this path, in one sentence, for the run log.
    pub reason: String,
}

pub fn plan(evidence: &Evidence) -> Plan {
    let (path, ask_deauth, mut reason) = match (evidence.pmf, evidence.clients) {
        (Pmf::On, _) => (
            Path::PmkidFirst,
            false,
            "PMF is on: this access point ignores deauth frames, so it goes for the PMKID and waits for a natural reconnect".to_string(),
        ),
        (_, 0) => (
            Path::PmkidNoClients,
            false,
            "no client is visible on this network: deauth has nothing to knock off, so it goes for the PMKID".to_string(),
        ),
        (Pmf::Off, _) => (
            Path::DeauthThenCapture,
            true,
            "a client is visible and PMF is off: a few frames, then the capture".to_string(),
        ),
        (Pmf::Unknown, _) => (
            Path::DeauthThenCapture,
            true,
            "PMF could not be read from the beacons: it asks once, then sends a few frames and captures".to_string(),
        ),
    };
    if evidence.card_24_only {
        reason.push_str("; the card is 2.4 GHz only, so the scan stays on 2.4 and will not list networks it cannot use");
    }
    // PMKID is the default path: it needs no client and sends nothing at the
    // network. The match above still says what the evidence looks like, and the
    // fall-through below is only offered when a client is actually there.
    let mut path = path;
    let mut ask_deauth = ask_deauth;
    if path == Path::DeauthThenCapture {
        path = Path::PmkidFirst;
        ask_deauth = false;
        reason = format!(
            "PMKID is the default path: it needs no client and sends nothing. {reason}; if the PMKID comes back empty the handshake follows, because a client is visible"
        );
    }
    Plan {
        scan: if evidence.card_24_only { Band::Only24 } else { Band::Both },
        path,
        fall_through_to_handshake: evidence.clients > 0 && path != Path::PmkidNoClients,
        ask_deauth,
        reason,
    }
}

/// After the capture: which messages are missing, and is one retry worth it?
/// `missing` is empty when the exchange is complete.
pub fn after_capture(missing: &str) -> Option<String> {
    let missing = missing.trim();
    if missing.is_empty() {
        return None;
    }
    if missing.contains("M3") || missing.contains("M4") {
        return Some(format!(
            "the capture has M1 and M2 but not {missing}: M1+M2 is enough for aircrack, so it cracks this one and, if that fails, does one more round with the client named"
        ));
    }
    Some(format!(
        "the capture is missing {missing}, which is more than a retry will fix: the client has to reconnect while the capture runs"
    ))
}

/// After the wordlist: what to try next, instead of ending on "not found".
pub fn after_crack(found: bool, entries: u64) -> Option<String> {
    if found {
        return None;
    }
    Some(format!(
        "not in the list ({entries} entries). next: build a list for this network on the Builder screen, or export the hashcat line and run a bigger list on a GPU; a passphrase that is long and random will not fall to a dictionary"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(pmf: Pmf, clients: usize, card_24_only: bool) -> Evidence {
        Evidence { pmf, clients, card_24_only }
    }

    #[test]
    fn pmf_on_goes_for_the_pmkid_and_never_asks_about_deauth() {
        let plan = plan(&evidence(Pmf::On, 3, false));
        assert_eq!(plan.path, Path::PmkidFirst);
        assert!(!plan.ask_deauth, "deauth is ignored when PMF is on");
        assert!(plan.reason.contains("PMF is on"), "{}", plan.reason);
    }

    #[test]
    fn no_clients_means_deauth_is_pointless_and_says_so() {
        let plan = plan(&evidence(Pmf::Off, 0, false));
        assert_eq!(plan.path, Path::PmkidNoClients);
        assert!(!plan.ask_deauth);
        assert!(plan.reason.contains("no client"), "{}", plan.reason);
    }

    #[test]
    fn a_client_with_pmf_off_still_starts_with_pmkid_and_can_fall_through() {
        let plan = plan(&evidence(Pmf::Off, 2, false));
        assert_eq!(plan.path, Path::PmkidFirst, "PMKID is the default now");
        assert!(!plan.ask_deauth, "no frames before the PMKID attempt");
        assert!(plan.fall_through_to_handshake, "a client is visible, so the handshake may follow");
        assert!(plan.reason.contains("PMKID is the default"), "{}", plan.reason);
    }

    #[test]
    fn a_2_4_only_card_keeps_the_scan_on_2_4() {
        let plan = plan(&evidence(Pmf::Off, 1, true));
        assert_eq!(plan.scan, Band::Only24);
        assert!(plan.reason.contains("2.4 GHz only"), "{}", plan.reason);
        // and the card limit does not change which capture path is chosen
        assert_eq!(plan.path, Path::PmkidFirst);
    }

    #[test]
    fn only_m1_and_m2_gets_one_retry_and_names_what_is_missing() {
        let advice = after_capture("M3, M4").expect("a partial capture needs a word");
        assert!(advice.contains("M3"), "{advice}");
        assert!(advice.contains("one more round"), "{advice}");
        assert!(after_capture("").is_none(), "a complete capture needs no advice");
    }

    #[test]
    fn a_capture_missing_more_than_the_second_half_says_a_retry_will_not_fix_it() {
        let advice = after_capture("M2").expect("advice");
        assert!(advice.contains("more than a retry will fix"), "{advice}");
    }

    #[test]
    fn not_found_in_the_list_says_what_to_try_next() {
        let advice = after_crack(false, 8699).expect("advice");
        assert!(advice.contains("Builder"), "{advice}");
        assert!(advice.contains("hashcat"), "{advice}");
        assert!(advice.contains("8699"), "the size is worth knowing: {advice}");
        assert!(after_crack(true, 8699).is_none(), "a found passphrase needs no advice");
    }

    #[test]
    fn the_same_evidence_always_gives_the_same_plan() {
        for (pmf, clients, only24) in [
            (Pmf::On, 0, false),
            (Pmf::On, 4, true),
            (Pmf::Off, 0, true),
            (Pmf::Off, 5, false),
            (Pmf::Unknown, 1, false),
        ] {
            let first = plan(&evidence(pmf, clients, only24));
            let second = plan(&evidence(pmf, clients, only24));
            assert_eq!(first, second, "the decision is not stable for {pmf:?}/{clients}/{only24}");
        }
    }
}

#[cfg(test)]
mod pmkid_default_tests {
    use super::*;

    #[test]
    fn pmkid_is_the_default_even_with_a_client_and_pmf_off() {
        let plan = plan(&Evidence { pmf: Pmf::Off, clients: 2, card_24_only: false });
        assert_eq!(plan.path, Path::PmkidFirst);
        assert!(!plan.ask_deauth, "no frames on the default path");
        assert!(plan.fall_through_to_handshake);
        assert!(plan.reason.contains("PMKID is the default"), "{}", plan.reason);
    }

    #[test]
    fn with_no_client_there_is_nothing_to_fall_through_to() {
        let plan = plan(&Evidence { pmf: Pmf::Off, clients: 0, card_24_only: false });
        assert_eq!(plan.path, Path::PmkidNoClients);
        assert!(!plan.fall_through_to_handshake);
    }
}
