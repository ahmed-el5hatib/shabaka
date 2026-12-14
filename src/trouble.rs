//! What went wrong, and what to do next.
//!
//! Every failure the app can see ends up here: a status line that names the
//! step, says what happened in plain words, and says the one thing to try. The
//! point is that nobody is left with a dead terminal and a raw errno.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// The program this step runs is not on PATH.
    ToolMissing { step: String, tool: String },
    /// The command needed root and did not have it.
    NotRoot { step: String },
    /// The adapter or its monitor interface went away.
    AdapterGone { step: String },
    /// A capture file exists but holds nothing.
    CaptureEmpty { step: String, path: String },
    /// A capture file has frames but no EAPOL in it.
    CaptureNoEapol { step: String, path: String },
    /// The command ran past its deadline and was killed.
    Timeout { step: String, seconds: u64 },
    /// The command exited 0 and printed nothing useful.
    SilentSuccess { step: String },
    /// No space left while writing.
    DiskFull { step: String, path: String },
}

impl Trouble {
    /// What happened, in one plain sentence.
    pub fn what(&self) -> String {
        match self {
            Trouble::ToolMissing { tool, .. } => format!("{tool} is not installed, or not on PATH"),
            Trouble::NotRoot { .. } => "this step needs root and the process is not root".to_string(),
            Trouble::AdapterGone { .. } => {
                "the adapter, or its monitor interface, is gone".to_string()
            }
            Trouble::CaptureEmpty { path, .. } => format!("the capture at {path} is empty"),
            Trouble::CaptureNoEapol { path, .. } => {
                format!("the capture at {path} has frames but no EAPOL in it")
            }
            Trouble::Timeout { seconds, .. } => {
                format!("the command ran past {seconds}s and was stopped")
            }
            Trouble::SilentSuccess { .. } => {
                "the command reported success and printed nothing usable".to_string()
            }
            Trouble::DiskFull { path, .. } => format!("no space left while writing {path}"),
        }
    }

    /// The one thing to do about it.
    pub fn next(&self) -> String {
        match self {
            Trouble::ToolMissing { tool, .. } => format!(
                "press o for Tools and install {tool}, or run: sudo apt install {tool}. the adapter is still in monitor mode, so press m when you are done"
            ),
            Trouble::NotRoot { .. } => {
                "start the tool with sudo: the steps that put the card in monitor mode and send frames need it. if the card is in monitor mode now, press m to hand it back first".to_string()
            }
            Trouble::AdapterGone { .. } => {
                "replug the adapter, then run Preflight (p) and enable monitor mode again with m; the session so far is kept".to_string()
            }
            Trouble::CaptureEmpty { .. } => {
                "run the capture again: an empty file means nothing was written, usually because the interface was wrong or the card was already gone".to_string()
            }
            Trouble::CaptureNoEapol { .. } => {
                "nothing reconnected while the capture ran: stay on the capture screen for another round, or pick a client that is awake".to_string()
            }
            Trouble::Timeout { .. } => {
                "the step was stopped so the card is free: try again, and if it keeps hanging the tool is probably waiting on a prompt or a dead interface".to_string()
            }
            Trouble::SilentSuccess { .. } => {
                "treat the result as unknown rather than good: check the session log for this step, and run it once more before believing it".to_string()
            }
            Trouble::DiskFull { .. } => {
                "free space and the session can be written again; the run does not need restarting".to_string()
            }
        }
    }

    pub fn step(&self) -> &str {
        match self {
            Trouble::ToolMissing { step, .. }
            | Trouble::NotRoot { step }
            | Trouble::AdapterGone { step }
            | Trouble::CaptureEmpty { step, .. }
            | Trouble::CaptureNoEapol { step, .. }
            | Trouble::Timeout { step, .. }
            | Trouble::SilentSuccess { step }
            | Trouble::DiskFull { step, .. } => step,
        }
    }

    /// One line for the status bar and the session log.
    pub fn line(&self) -> String {
        format!("{} failed: {}. next: {}", self.step(), self.what(), self.next())
    }
}

/// Read a failed command's own words and name the trouble. `None` means the
/// text did not match anything known, and the caller should show it as it is
/// rather than pretend to understand it.
pub fn explain(step: &str, detail: &str) -> Option<Trouble> {
    let text = detail.trim();
    let lower = text.to_ascii_lowercase();
    let step = step.to_string();
    if text.is_empty() {
        return Some(Trouble::SilentSuccess { step });
    }
    if lower.contains("no space left on device") {
        return Some(Trouble::DiskFull { step, path: "the session".to_string() });
    }
    if lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("must be root")
        || lower.contains("are you root")
    {
        return Some(Trouble::NotRoot { step });
    }
    if lower.contains("no such device")
        || lower.contains("device not found")
        || lower.contains("does not exist")
        || lower.contains("no such interface")
    {
        return Some(Trouble::AdapterGone { step });
    }
    if lower.contains("no such file or directory") || lower.contains("command not found") {
        // the program name is usually the first word of the message
        let tool = text
            .split([':', ' ', '\''])
            .find(|word| !word.is_empty() && !word.eq_ignore_ascii_case("failed"))
            .unwrap_or("a tool this step needs")
            .to_string();
        return Some(Trouble::ToolMissing { step, tool });
    }
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("deadline") {
        // "timed out after 60s" carries its own number
        let seconds = text
            .split_whitespace()
            .find_map(|word| {
                word.trim_end_matches(['s', '.', ','])
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
            })
            .unwrap_or(30);
        return Some(Trouble::Timeout { step, seconds });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_tool_names_the_tool_and_the_way_to_get_it() {
        let trouble = explain("deauth", "aireplay-ng: No such file or directory").unwrap();
        assert!(matches!(trouble, Trouble::ToolMissing { .. }), "{trouble:?}");
        let line = trouble.line();
        assert!(line.contains("aireplay-ng"), "{line}");
        assert!(line.contains("press o for Tools"), "{line}");
        assert!(line.contains("next:"), "{line}");
    }

    #[test]
    fn not_root_says_to_run_it_with_sudo() {
        let trouble = explain("monitor", "airmon-ng: Operation not permitted").unwrap();
        assert_eq!(trouble, Trouble::NotRoot { step: "monitor".to_string() });
        assert!(trouble.line().contains("sudo"), "{}", trouble.line());
    }

    #[test]
    fn a_missing_interface_is_the_adapter_going_away() {
        for text in ["No such device", "mon0 does not exist", "wlan0mon: No such interface"] {
            let trouble = explain("capture", text).unwrap_or_else(|| panic!("{text} was not understood"));
            assert!(matches!(trouble, Trouble::AdapterGone { .. }), "{text} -> {trouble:?}");
            assert!(trouble.line().contains("replug"), "{}", trouble.line());
        }
    }

    #[test]
    fn a_timeout_says_the_card_is_free_again() {
        let trouble = explain("crack", "the command timed out").unwrap();
        assert!(matches!(trouble, Trouble::Timeout { .. }), "{trouble:?}");
        // our own message carries the deadline it hit
        let ours = explain("crack", "timed out after 60s").unwrap();
        assert_eq!(ours, Trouble::Timeout { step: "crack".to_string(), seconds: 60 });
        assert!(trouble.line().contains("card is free"), "{}", trouble.line());
    }

    #[test]
    fn an_empty_error_is_a_silent_success_and_is_not_called_good() {
        let trouble = explain("report", "   ").unwrap();
        assert_eq!(trouble, Trouble::SilentSuccess { step: "report".to_string() });
        assert!(trouble.line().contains("unknown rather than good"), "{}", trouble.line());
    }

    #[test]
    fn disk_full_is_named_as_disk_full() {
        let trouble = explain("report", "write failed: No space left on device").unwrap();
        assert!(matches!(trouble, Trouble::DiskFull { .. }), "{trouble:?}");
        assert!(trouble.line().contains("free space"), "{}", trouble.line());
    }

    #[test]
    fn an_unrecognised_failure_is_left_alone_rather_than_guessed_at() {
        assert!(explain("scan", "something odd happened").is_none());
    }

    #[test]
    fn every_trouble_says_what_and_what_next() {
        let all = [
            Trouble::ToolMissing { step: "s".into(), tool: "tcpdump".into() },
            Trouble::NotRoot { step: "s".into() },
            Trouble::AdapterGone { step: "s".into() },
            Trouble::CaptureEmpty { step: "s".into(), path: "x.cap".into() },
            Trouble::CaptureNoEapol { step: "s".into(), path: "x.cap".into() },
            Trouble::Timeout { step: "s".into(), seconds: 30 },
            Trouble::SilentSuccess { step: "s".into() },
            Trouble::DiskFull { step: "s".into(), path: "x".into() },
        ];
        for trouble in all {
            assert!(!trouble.what().trim().is_empty(), "{trouble:?}");
            assert!(!trouble.next().trim().is_empty(), "{trouble:?}");
            let line = trouble.line();
            assert!(line.starts_with("s failed:"), "{line}");
            assert!(line.contains("next:"), "{line}");
        }
    }
}
