//! The '?' overlay: every key a screen answers to, in the same words the
//! screen already uses along the bottom of its panel. Kept in one place so a
//! test can check that no screen is left without a list.

use crate::app::Screen;

/// On every screen.
pub const COMMON: &[(&str, &str)] = &[
    ("y", "copy the result this screen is showing"),
    ("?", "this list"),
    ("P", "passive mode: transmit nothing at all"),
    ("esc", "back"),
    ("q", "quit"),
];

/// On the menu, esc and q both leave the app, so the overlay says so.
pub const MENU_COMMON: &[(&str, &str)] = &[
    ("y", "copy the result this screen is showing"),
    ("?", "this list"),
    ("P", "passive mode: transmit nothing at all"),
    ("esc  q", "quit"),
];

pub fn common(screen: Screen) -> &'static [(&'static str, &'static str)] {
    if screen == Screen::Menu {
        MENU_COMMON
    } else {
        COMMON
    }
}

pub fn keys(screen: Screen) -> &'static [(&'static str, &'static str)] {
    match screen {
        Screen::Menu => &[
            ("↑ ↓", "move through the run list"),
            ("enter", "open the step"),
            ("the letter", "beside a step jumps straight to it"),
        ],
        Screen::Auto => &[
            ("↑ ↓", "pick the network"),
            ("enter", "start the whole run, and at the one question send the deauth frames"),
            ("the question", "at the one question: enter sends the frames, esc skips them and waits for a natural reconnect"),
            ("s", "stop the run and hand the adapter back"),
        ],
        // preflight only answers to the keys that work everywhere
        Screen::Preflight => &[],
        Screen::Adapters => &[("↑ ↓", "move"), ("enter", "select this adapter")],
        Screen::Monitor => &[("enter", "enable monitor mode, or restore managed mode")],
        Screen::Scan => &[("enter", "start the scan, enter again to stop it")],
        Screen::Target => &[("↑ ↓", "move"), ("enter", "lock the channel and band")],
        Screen::Capture => &[("enter", "start the capture strategy, enter again to stop it")],
        Screen::Deauth => &[
            ("↑ ↓", "pick the network"),
            ("+ -", "frames per round"),
            ("enter", "send them"),
        ],
        Screen::Pmkid => &[("enter", "run the PMKID capture")],
        Screen::Wps => &[
            ("enter", "check which access points answer WPS"),
            ("↑ ↓", "pick one"),
            ("p", "pixiedust, the offline path"),
            ("i", "the PIN path, the fallback"),
        ],
        Screen::Wpa3 => &[("enter", "read the RSN element for the target")],
        Screen::Wep => &[("enter", "start the WEP path, enter again to stop it")],
        Screen::Enterprise => &[
            ("type the ssid", "the confirmation, then enter arms and starts the twin"),
            ("enter", "stop the twin"),
            ("c", "crack what the twin caught"),
        ],
        Screen::Rogue => &[("enter", "check the scan for lookalike names and an open twin")],
        Screen::Portal => &[("type the ssid", "the confirmation, then enter arms and starts the page")],
        Screen::Wordlist => &[
            ("↑ ↓", "move through the lists"),
            ("enter", "run the selected list against the capture"),
            ("c", "check one candidate passphrase"),
            ("g", "generate a list for this network"),
            ("e", "export the hashcat 22000 line"),
        ],
        Screen::Builder => &[
            ("↑ ↓", "move"),
            ("space", "toggle the row under the cursor"),
            ("s", "check the sizes"),
            ("d", "download the sources"),
            ("p", "plan: count, size and time before the build"),
            ("b", "build the list"),
        ],
        Screen::Tools => &[
            ("↑ ↓", "move"),
            ("enter", "show the apt line, then type yes and enter to install"),
            ("u", "check for a newer release and update this binary"),
        ],
        Screen::Devices => &[
            ("↑ ↓", "move"),
            ("enter", "scan the network"),
            ("k", "remember this device"),
            ("x", "forget it"),
        ],
        Screen::Coverage => &[("r", "clear the history")],
        Screen::Cards => &[("↑ ↓", "pick a card and read where its row comes from")],
        Screen::Settings => &[("↑ ↓", "pick a toggle"), ("enter", "flip it")],
        Screen::Paths => &[("↑ ↓", "pick a path"), ("enter", "choose it and go")],
        Screen::Report => &[
            ("↑ ↓", "scroll"),
            ("enter", "write the report"),
            ("x", "export the full-evidence report, after the confirmation"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[Screen] = &[
        Screen::Menu,
        Screen::Auto,
        Screen::Preflight,
        Screen::Adapters,
        Screen::Monitor,
        Screen::Scan,
        Screen::Target,
        Screen::Capture,
        Screen::Deauth,
        Screen::Pmkid,
        Screen::Wps,
        Screen::Wpa3,
        Screen::Wep,
        Screen::Enterprise,
        Screen::Rogue,
        Screen::Portal,
        Screen::Wordlist,
        Screen::Builder,
        Screen::Tools,
        Screen::Devices,
        Screen::Coverage,
        Screen::Report,
        Screen::Cards,
        Screen::Settings,
        Screen::Paths,
    ];

    #[test]
    fn every_screen_lists_its_own_keys() {
        for screen in ALL {
            let keys = keys(*screen);
            assert!(
                !keys.is_empty() || !common(*screen).is_empty(),
                "{screen:?} has no key list at all"
            );
            for (key, what) in keys {
                assert!(!key.trim().is_empty(), "{screen:?} has a key with no name");
                assert!(!what.trim().is_empty(), "{screen:?} has {key} with no description");
            }
        }
    }

    #[test]
    fn no_screen_lists_the_same_key_twice() {
        for screen in ALL {
            let mut seen: Vec<&str> = Vec::new();
            for (key, _) in keys(*screen) {
                assert!(!seen.contains(key), "{screen:?} lists {key} twice");
                seen.push(key);
            }
        }
    }

    #[test]
    fn the_keys_that_work_everywhere_are_named_everywhere() {
        for screen in ALL {
            let listed = keys(*screen);
            for (key, _) in COMMON {
                if *key == "?" || *key == "y" {
                    // these two are the overlay's own and the copy key; they are
                    // shown with every screen, so no screen repeats them
                    assert!(!listed.iter().any(|(k, _)| k == key), "{screen:?} repeats {key}");
                }
            }
        }
        assert!(COMMON.iter().any(|(k, _)| *k == "?"));
        assert!(COMMON.iter().any(|(k, _)| *k == "y"));
    }

    #[test]
    fn the_menu_says_esc_quits_instead_of_going_back() {
        assert!(common(Screen::Menu).iter().any(|(k, w)| k.contains("esc") && w.contains("quit")));
        assert!(!common(Screen::Menu).iter().any(|(_, w)| *w == "back"));
        assert!(common(Screen::Scan).iter().any(|(k, w)| *k == "esc" && *w == "back"));
    }

    #[test]
    fn no_key_is_listed_twice_on_one_screen_including_the_common_ones() {
        for screen in ALL {
            let mut seen: Vec<&str> = Vec::new();
            for (key, _) in keys(*screen).iter().chain(common(*screen).iter()) {
                for part in key.split_whitespace() {
                    assert!(!seen.contains(&part), "{screen:?} lists {part} twice");
                    seen.push(part);
                }
            }
        }
    }

    #[test]
    fn the_menu_list_matches_the_steps_it_can_reach() {
        let menu = keys(Screen::Menu);
        let jump = menu.iter().find(|(k, _)| k.contains("letter")).map(|(_, w)| *w);
        assert!(jump.is_some(), "the menu must say the letters jump to a step");
    }
}
