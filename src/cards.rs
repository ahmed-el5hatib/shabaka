//! The cards table: will this adapter do monitor mode and injection on Linux,
//! before anyone installs a driver.
//!
//! Every row is read from a published source, and the source is printed with
//! the row. Nothing here was tested on the hardware by this project, so the
//! strongest thing a row may say is "reported working, not verified by me";
//! where the sources disagree with each other the row says "uncertain" and the
//! note carries both sides. A row may only say "supported" once the driver's
//! own documentation says so, and no row has that yet.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// A published source says it works; this project has not tested the card.
    Reported,
    /// The sources disagree, or one of them reports a regression.
    Uncertain,
    /// A source says the driver does not do it.
    No,
}

impl Status {
    pub fn label(&self) -> &'static str {
        match self {
            Status::Reported => "reported working, not verified by me",
            Status::Uncertain => "uncertain",
            Status::No => "not supported",
        }
    }

    /// The short word for the table column.
    pub fn short(&self) -> &'static str {
        match self {
            Status::Reported => "reported",
            Status::Uncertain => "uncertain",
            Status::No => "no",
        }
    }
}

#[derive(Debug)]
pub struct Card {
    pub chipset: &'static str,
    pub driver: &'static str,
    pub kernel: &'static str,
    pub bands: &'static str,
    pub monitor: Status,
    pub injection: Status,
    pub note: &'static str,
    /// Where the row comes from, printed on the screen.
    pub source: &'static str,
    /// A second source for the part the first one does not cover.
    pub also: Option<&'static str>,
}

pub const CHIPSETS_SOURCE: &str =
    "github.com/morrownr/USB-WiFi - USB_WiFi_Chipsets.md (updated 2026-05-17)";
pub const KALI_SOURCE: &str =
    "github.com/morrownr/USB-WiFi - Recommended_Adapters_for_Kali_Linux.md";
pub const HCXDUMPTOOL_SOURCE: &str =
    "github.com/ZerBea/hcxdumptool issue 121 - the maintainer, on iwlwifi: monitor mode, but not full packet injection";
pub const AIRCRACK_SOURCE: &str =
    "aircrack-ng.org - compatibility_drivers_old (a deprecated page, but it is where the per-driver injection notes are)";

pub const CARDS: &[Card] = &[
    Card {
        chipset: "Intel (iwlwifi: AX200, AX210, 9260, 9560 and the rest of the built-in parts)",
        driver: "iwlwifi",
        kernel: "in-kernel, every current kernel",
        bands: "2.4 + 5 GHz, card dependent",
        monitor: Status::Reported,
        injection: Status::No,
        note: "the card built into most laptops. monitor mode works, so the scan and a passive capture work too, and that is all: there is no frame injection, so deauth, the WPS paths, PMKID and the enterprise twin cannot run on it. listening only - use a USB adapter for anything that sends frames",
        source: HCXDUMPTOOL_SOURCE,
        also: None,
    },
    Card {
        chipset: "Ralink RT3070",
        driver: "rt2800usb",
        kernel: "2.6.31+",
        bands: "2.4 GHz only, 40 MHz",
        monitor: Status::Reported,
        injection: Status::Reported,
        note: "the card in front of him: 2.4 GHz only, so a 5 GHz network will not appear in the scan at all, and that is the card rather than the tool. aircrack-ng's own page warns that Ralink chipsets can work for a while and then stop until the adapter is replugged",
        source: CHIPSETS_SOURCE,
        also: Some(AIRCRACK_SOURCE),
    },
    Card {
        chipset: "Atheros AR9271",
        driver: "ath9k_htc",
        kernel: "2.6.35+",
        bands: "2.4 GHz, 40 MHz",
        monitor: Status::Reported,
        injection: Status::Reported,
        note: "the adapter most guides still name first: cheap, in the kernel for years, and 2.4 GHz only",
        source: CHIPSETS_SOURCE,
        also: Some(AIRCRACK_SOURCE),
    },
    Card {
        chipset: "Realtek RTL8812au",
        driver: "rtw88",
        kernel: "6.14+ (in 6.13/6.14)",
        bands: "2.4 + 5 GHz, 80 MHz",
        monitor: Status::Reported,
        injection: Status::Reported,
        note: "monitor mode and injection are there; no active monitor mode and no VIF. below 6.14 you compile the driver",
        source: CHIPSETS_SOURCE,
        also: Some(KALI_SOURCE),
    },
    Card {
        chipset: "Realtek RTL8814au",
        driver: "rtw88",
        kernel: "6.16+ (in 6.15/6.16)",
        bands: "2.4 + 5 GHz, 80 MHz",
        monitor: Status::Reported,
        injection: Status::Reported,
        note: "same driver as the 8812au and the same limits, but it landed in the kernel later, so 6.16 or a compiled driver",
        source: CHIPSETS_SOURCE,
        also: Some(KALI_SOURCE),
    },
    Card {
        chipset: "MediaTek MT7921au",
        driver: "mt76",
        kernel: "5.18+",
        bands: "2.4 + 5 + 6 GHz, 80 MHz",
        monitor: Status::Uncertain,
        injection: Status::Reported,
        note: "mt76 is listed as doing monitor mode and injection, and the same page carries a note dated 2025-12-14 that monitor mode is broken in the mt7921u driver as of kernel 6.18. check your kernel before relying on it",
        source: KALI_SOURCE,
        also: Some(CHIPSETS_SOURCE),
    },
];

/// Find a row by chipset or driver name, case-insensitively, so a name out of
/// `lsusb` or the preflight screen can be looked up.
pub fn lookup(name: &str) -> Option<&'static Card> {
    let needle = name.to_ascii_lowercase();
    if needle.trim().is_empty() {
        return None;
    }
    CARDS.iter().find(|card| {
        let chipset = card.chipset.to_ascii_lowercase();
        let driver = card.driver.to_ascii_lowercase();
        chipset.contains(needle.trim()) || needle.contains(&chipset) || driver == needle.trim()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_row_says_where_it_comes_from() {
        for card in CARDS {
            assert!(!card.source.trim().is_empty(), "{} has no source", card.chipset);
            assert!(
                card.source.contains("github.com") || card.source.contains("aircrack-ng.org"),
                "{} cites something that is not a page: {}",
                card.chipset,
                card.source
            );
            if let Some(also) = card.also {
                assert!(!also.trim().is_empty());
            }
        }
    }

    #[test]
    fn the_strongest_word_a_row_uses_is_reported() {
        // "supported" is reserved for the driver's own documentation, and no
        // row has that yet, so the label must not turn into that word
        assert!(Status::Reported.label().contains("not verified"));
        assert!(!Status::Reported.label().contains("supported"));
        for card in CARDS {
            for status in [card.monitor, card.injection] {
                let label = status.label();
                assert!(
                    label == Status::Reported.label()
                        || label == Status::Uncertain.label()
                        || label == Status::No.label(),
                    "{} uses an unexpected word: {label}",
                    card.chipset
                );
            }
        }
    }

    #[test]
    fn the_card_he_actually_owns_says_it_is_2_4_ghz_only() {
        let card = lookup("rt2800usb").expect("his adapter should be in the table");
        assert_eq!(card.chipset, "Ralink RT3070");
        assert!(card.bands.contains("2.4"), "{}", card.bands);
        assert!(card.bands.contains("only"), "the 2.4 GHz limit must be plain: {}", card.bands);
        assert_eq!(card.kernel, "2.6.31+");
        assert_eq!(card.monitor, Status::Reported);
        assert_eq!(card.injection, Status::Reported);
    }

    #[test]
    fn the_four_cards_he_asked_for_are_there() {
        for name in ["AR9271", "RTL8812au", "RTL8814au", "MT7921au"] {
            let card = lookup(name).unwrap_or_else(|| panic!("{name} is not in the table"));
            assert!(card.monitor != Status::No, "{name} is listed as unable to do monitor mode");
        }
    }

    #[test]
    fn a_name_from_lsusb_finds_its_row() {
        assert_eq!(lookup("ath9k_htc").map(|c| c.chipset), Some("Atheros AR9271"));
        assert_eq!(lookup("mt7921au").map(|c| c.chipset), Some("MediaTek MT7921au"));
        assert_eq!(lookup("RTL8812AU").map(|c| c.chipset), Some("Realtek RTL8812au"));
        assert!(lookup("intel ax200").is_none());
        assert!(lookup("").is_none());
    }

    #[test]
    fn every_row_carries_a_note_and_a_driver() {
        for card in CARDS {
            assert!(!card.note.trim().is_empty(), "{} has no note", card.chipset);
            assert!(!card.driver.trim().is_empty(), "{} has no driver", card.chipset);
            assert!(!card.bands.trim().is_empty(), "{} has no bands", card.chipset);
        }
    }

    #[test]
    fn the_uncertain_row_says_why() {
        let card = lookup("mt7921au").unwrap();
        assert_eq!(card.monitor, Status::Uncertain);
        assert!(card.note.contains("2025-12-14"), "{}", card.note);
        assert!(card.note.contains("6.18"), "{}", card.note);
    }

    #[test]
    fn the_built_in_intel_part_is_listed_as_listening_only() {
        let card = lookup("iwlwifi").expect("the built-in Intel driver should be in the table");
        assert_eq!(card.monitor, Status::Reported, "monitor mode does work on iwlwifi");
        assert_eq!(card.injection, Status::No, "iwlwifi does not inject frames");
        assert!(card.note.contains("listening only"), "{}", card.note);
        assert!(card.note.contains("laptop"), "the note has to say where it turns up: {}", card.note);
        assert!(card.source.contains("hcxdumptool"), "{}", card.source);
    }

    #[test]
    fn monitor_mode_alone_is_not_a_recommendation() {
        // the defect this fixes: preflight said "monitor mode: supported" for
        // iwlwifi, which is true and useless, because the next step that sends
        // a frame fails. the table has to disagree with the monitor column.
        let intel = lookup("iwlwifi").unwrap();
        assert_eq!(intel.monitor, Status::Reported);
        assert_ne!(intel.injection, Status::Reported);
    }
}
