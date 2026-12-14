//! Passive mode: the tool listens and transmits nothing at all.
//!
//! Every path that puts a frame on the air asks this module first. The point is
//! that a run in passive mode is safe to leave going on a network you do not
//! own: it can still see beacons, read the RSN element, count what is there and
//! write it up, and it cannot deauth, associate, or put a twin on the air.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Deauth,
    Pmkid,
    WpsAttack,
    Wep,
    EnterpriseTwin,
    PortalPage,
}

impl Action {
    /// Every action that sends something, so a new one cannot be added without
    /// being covered here.
    pub const ALL: &'static [Action] = &[
        Action::Deauth,
        Action::Pmkid,
        Action::WpsAttack,
        Action::Wep,
        Action::EnterpriseTwin,
        Action::PortalPage,
    ];

    /// What this action would have done, in the words the refusal uses.
    pub fn label(&self) -> &'static str {
        match self {
            Action::Deauth => "deauth frames are not sent",
            Action::Pmkid => "the PMKID request is not sent",
            Action::WpsAttack => "the WPS attack is not sent",
            Action::Wep => "the WEP path is not started",
            Action::EnterpriseTwin => "the twin is not put on the air",
            Action::PortalPage => "the lookalike page is not put on the air",
        }
    }
}

/// Some text when passive mode stops this action, nothing when it may run.
pub fn refusal(passive: bool, action: Action) -> Option<String> {
    if !passive {
        return None;
    }
    Some(format!(
        "passive mode: {}. press P to allow it again",
        action.label()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_passive_off_nothing_is_refused() {
        for action in Action::ALL {
            assert!(refusal(false, *action).is_none(), "{action:?} was refused");
        }
    }

    #[test]
    fn with_passive_on_every_transmitting_action_is_refused() {
        for action in Action::ALL {
            let why = refusal(true, *action).unwrap_or_else(|| panic!("{action:?} was allowed"));
            assert!(why.contains(action.label()), "{why}");
        }
    }

    #[test]
    fn the_refusal_says_how_to_lift_it() {
        for action in Action::ALL {
            let why = refusal(true, *action).unwrap();
            assert!(why.contains("passive mode"), "{why}");
            assert!(why.contains("press P"), "{why}");
        }
    }

    #[test]
    fn every_action_has_its_own_words() {
        let mut seen: Vec<&str> = Vec::new();
        for action in Action::ALL {
            let label = action.label();
            assert!(!label.trim().is_empty());
            assert!(!seen.contains(&label), "{label} is used twice");
            seen.push(label);
        }
    }
}
