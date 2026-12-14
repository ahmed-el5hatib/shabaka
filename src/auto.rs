//! The auto test: he picks a network, and every step after that runs itself.
//!
//! The chain is decided from what the app already knows, so the order, the one
//! question it asks and the stop conditions can be tested without a radio or a
//! terminal. The app does the work; this module only says what comes next.

use std::time::Duration;

#[derive(Clone, Copy, Debug, Default)]
pub struct Facts {
    pub monitor_on: bool,
    /// Clients seen on the target. No client means no four-way handshake can
    /// happen, so the chain must not sit and wait for one.
    pub clients: usize,
    /// The locked pass on the target channel has finished, so the client count
    /// above is the one that can be believed.
    pub client_checked: bool,
    pub scanning: bool,
    pub aps: usize,
    pub target_locked: bool,
    pub capturing: bool,
    pub handshakes: u32,
    pub cracked: bool,
    pub reported: bool,
    /// The adapter is out of monitor mode, so a report written now can say so
    /// truthfully. The chain used to write the report first and restore after,
    /// which made every auto report claim the adapter was not restored.
    pub restored: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Tools and wordlists, before anything touches the radio.
    Prepare,
    EnableMonitor,
    StartScan,
    WaitScan,
    LockTarget,
    /// PMKID first: it needs no client and sends nothing at the network.
    RunPmkid,
    /// One channel, one BSSID, for a few seconds: the scan hops by default, so
    /// this is the only pass whose station table can be believed.
    CheckClient,
    StartCapture,
    /// Where the chain decides about frames at this network: the strategy
    /// answers it from evidence, and the only time it stops to ask is when the
    /// "ask before deauth" setting is turned on.
    AskDeauth,
    WaitCapture,
    /// Only when the access point says WPS is on.
    RunWps,
    RunWordlist,
    WriteReport,
    Restore,
    Done,
}

impl Action {
    pub fn label(&self) -> &'static str {
        match self {
            Action::Prepare => "check the tools and the wordlists, install what is missing",
            Action::EnableMonitor => "put the adapter in monitor mode",
            Action::StartScan => "scan for networks",
            Action::WaitScan => "waiting for the scan",
            Action::LockTarget => "lock the network he picked",
            Action::RunPmkid => "try PMKID first (no client needed)",
            Action::CheckClient => "check for a client with the radio locked on the target channel",
            Action::StartCapture => "start the capture",
            Action::AskDeauth => "decide about deauth",
            Action::WaitCapture => "waiting for a handshake",
            Action::RunWps => "try WPS (the access point says it is on)",
            Action::RunWordlist => "run the wordlist",
            Action::WriteReport => "write the report",
            Action::Restore => "hand the adapter back",
            Action::Done => "done",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Auto {
    pub running: bool,
    pub ssid: String,
    pub bssid: String,
    pub frames: u32,
    pub deauth_asked: bool,
    /// Set by the app when the PMKID attempt has finished, and whether it found
    /// anything.
    pub pmkid_done: bool,
    pub pmkid_found: bool,
    /// The cascade's own record: what preparation did, and whether WPS ran.
    pub prepared: bool,
    pub wps_done: bool,
    /// The WPS check is running, and has finished, so the stage decides on its
    /// answer rather than skipping.
    pub wps_checking: bool,
    /// The wait stage has told him to reconnect a device, once.
    pub told_to_reconnect: bool,
    /// When the wait stage actually started, on the real clock. The counter it
    /// used before was incremented per tick, so "60 seconds" of waiting
    /// finished in a second or two and the capture window did not exist.
    pub wait_started: Option<std::time::Instant>,
    /// The last second at which a deauth round was sent during the wait.
    pub last_deauth_round: Option<u64>,
    /// What the capture came to during the wait, said once.
    pub wait_verdict: Option<String>,
    /// The zero-packet line has been said, so it is not repeated every tick.
    pub no_frames_told: bool,
    /// The handshake window was skipped for want of a client, and the reason
    /// has been said. Without it the screen jumped from "start the capture"
    /// to WPS with nothing explaining why no countdown appeared.
    pub skip_told: bool,
    pub wps_checked: bool,
    pub wps_found: bool,
    /// Which path produced the result, for the report.
    pub winner: Option<String>,
    pub deauth_ok: bool,
    pub steps: Vec<String>,
    pub stop: Option<String>,
    /// How long the chain has been waiting for a handshake, so it can give up
    /// and still write what it has.
    pub waited: Duration,
    /// What the app already had when the run began. Handshakes, a crack and a
    /// report from an earlier run are not this run's results, and counting them
    /// is how the chain came to announce "finished" without doing anything.
    pub baseline: Facts,
}

impl Auto {
    /// The wait window, measured on the real clock. It used to be counted in
    /// ticks, so "60 seconds" of waiting finished in a second or two and the
    /// window a person is told to act inside did not exist.
    pub fn wait_elapsed(&mut self) -> Duration {
        let started = *self.wait_started.get_or_insert_with(std::time::Instant::now);
        self.waited = started.elapsed();
        self.waited
    }

    pub fn new() -> Auto {
        Auto { frames: 8, ..Default::default() }
    }

    pub fn begin(&mut self, ssid: &str, bssid: &str, baseline: Facts) {
        self.baseline = baseline;
        self.running = true;
        self.ssid = ssid.to_string();
        self.bssid = bssid.to_string();
        self.deauth_asked = false;
        self.pmkid_done = false;
        self.pmkid_found = false;
        self.prepared = false;
        self.wps_done = false;
        self.wps_checking = false;
        self.told_to_reconnect = false;
        self.wait_started = None;
        self.last_deauth_round = None;
        self.wait_verdict = None;
        self.wps_checked = false;
        self.wps_found = false;
        self.winner = None;
        self.deauth_ok = false;
        self.steps.clear();
        self.stop = None;
        self.waited = Duration::from_secs(0);
        self.steps.push(format!("target: {} {}", ssid, bssid));
    }

    pub fn stop_with(&mut self, why: impl Into<String>) {
        self.running = false;
        self.stop = Some(why.into());
    }

    /// Only called when every stage of this run reported its own result.
    pub fn finish(&mut self) {
        self.running = false;
        self.steps.push("finished: every stage above ran in this run".to_string());
    }

    /// What to do next, given what the app already has.
    pub fn next(&self, facts: &Facts) -> Action {
        if self.stop.is_some() {
            return Action::Done;
        }
        let facts = &Facts {
            monitor_on: facts.monitor_on,
            clients: facts.clients,
            client_checked: facts.client_checked,
            scanning: facts.scanning,
            aps: facts.aps,
            target_locked: facts.target_locked,
            capturing: facts.capturing,
            handshakes: facts.handshakes.saturating_sub(self.baseline.handshakes),
            cracked: facts.cracked && !self.baseline.cracked,
            reported: facts.reported && !self.baseline.reported,
            restored: facts.restored,
        };
        if !self.prepared {
            return Action::Prepare;
        }
        // once the adapter has been handed back, the chain is on its way out:
        // asking for monitor mode again would put it straight back on
        if !facts.monitor_on && !facts.restored {
            return Action::EnableMonitor;
        }
        if facts.aps == 0 {
            return if facts.scanning { Action::WaitScan } else { Action::StartScan };
        }
        if !facts.target_locked {
            return Action::LockTarget;
        }
        if !self.pmkid_done {
            return Action::RunPmkid;
        }
        if self.pmkid_found {
            return if !facts.cracked {
                Action::RunWordlist
            } else if !facts.restored {
                // hand the adapter back first: the report is written after it,
                // so it can say the adapter is out of monitor mode
                Action::Restore
            } else if !facts.reported {
                Action::WriteReport
            } else {
                Action::Done
            };
        }
        if !facts.client_checked {
            // airodump-ng hops channels, so the station table from the wide
            // scan is not evidence either way: one locked pass decides it
            return Action::CheckClient;
        }
        if facts.handshakes == 0 {
            // A handshake only exists when a client associates. With no client
            // visible there is nothing to wait for, so the leg is skipped
            // rather than sat on.
            // once the window has started it runs to the end: his phone going
            // away mid-reconnect is the reconnect, not a reason to bail out
            if facts.clients == 0 && self.wait_started.is_none() {
                return if !self.wps_done {
                    Action::RunWps
                } else if !facts.restored {
                    Action::Restore
                } else if !facts.reported {
                    Action::WriteReport
                } else {
                    Action::Done
                };
            }
            if !facts.capturing {
                return Action::StartCapture;
            }
            if !self.deauth_asked {
                return Action::AskDeauth;
            }
            if self.waited > Duration::from_secs(120) {
                // Nothing came. Hand the adapter back, then write up what there is.
                return if !facts.restored {
                    Action::Restore
                } else if !facts.reported {
                    Action::WriteReport
                } else {
                    Action::Done
                };
            }
            return Action::WaitCapture;
        }
        if !self.wps_done {
            // WPS only when the access point says it is on; the app records
            // "skipped" with the reason when it is not
            return Action::RunWps;
        }
        if !facts.cracked {
            return Action::RunWordlist;
        }
        if !facts.restored {
            return Action::Restore;
        }
        if !facts.reported {
            return Action::WriteReport;
        }
        Action::Done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Facts for a run that has already passed the locked client check: the
    /// chain's capture and wait tests are about what happens after it.
    fn after_client_check() -> Facts {
        Facts { client_checked: true, ..Default::default() }
    }

    fn picked() -> Auto {
        let mut auto = Auto::new();
        auto.begin("Ahmed_Home", "5C:A6:E6:1B:22:0A", after_client_check());
        // these tests are about the chain after the PMKID attempt; the PMKID,
        // preparation and WPS stages have their own tests
        auto.prepared = true;
        auto.wps_done = true;
        auto.pmkid_done = true;
        auto
    }

    #[test]
    fn a_second_run_does_not_inherit_the_first_ones_results() {
        let mut auto = Auto::new();
        let stale = Facts {
            client_checked: true,
            monitor_on: true,
            aps: 6,
            target_locked: true,
            handshakes: 2,
            cracked: true,
            reported: true,
            ..Default::default()
        };
        auto.begin("Aryam 14", "70:1F:3C:3B:44:8F", stale);
        auto.prepared = true;
        // before the baseline was subtracted this returned Restore, which is
        // how a run with no capture and no report announced "finished"
        assert_ne!(auto.next(&stale), Action::Restore);
        // PMKID comes first in a fresh run, whatever an earlier run left behind
        assert_eq!(auto.next(&stale), Action::RunPmkid);
    }

    #[test]
    fn a_stage_that_fails_stops_the_run_instead_of_finishing() {
        let mut auto = picked();
        auto.stop_with("monitor mode did not come on");
        let facts = Facts { client_checked: true, monitor_on: false, ..Default::default() };
        assert_eq!(auto.next(&facts), Action::Done);
        assert!(auto.stop.is_some());
    }

    #[test]
    fn the_chain_runs_in_the_order_a_person_would() {
        let mut auto = picked();
        let mut facts = after_client_check();
        assert_eq!(auto.next(&facts), Action::EnableMonitor);

        facts.monitor_on = true;
        facts.clients = 1;
        assert_eq!(auto.next(&facts), Action::StartScan);

        facts.scanning = true;
        assert_eq!(auto.next(&facts), Action::WaitScan);

        facts.aps = 6;
        assert_eq!(auto.next(&facts), Action::LockTarget);

        facts.target_locked = true;
        assert_eq!(auto.next(&facts), Action::StartCapture);

        facts.capturing = true;
        assert_eq!(auto.next(&facts), Action::AskDeauth);

        auto.deauth_asked = true;
        assert_eq!(auto.next(&facts), Action::WaitCapture);

        facts.handshakes = 1;
        assert_eq!(auto.next(&facts), Action::RunWordlist);

        facts.cracked = true;
        // the adapter comes back first, so the report can say it did
        assert_eq!(auto.next(&facts), Action::Restore);

        facts.restored = true;
        assert_eq!(auto.next(&facts), Action::WriteReport);

        facts.reported = true;
        assert_eq!(auto.next(&facts), Action::Done);
    }

    #[test]
    fn pmkid_runs_before_any_capture() {
        let mut auto = picked();
        auto.pmkid_done = false;
        let facts = Facts { client_checked: true, monitor_on: true, clients: 1, aps: 4, target_locked: true, ..Default::default() };
        assert_eq!(auto.next(&facts), Action::RunPmkid);
        auto.pmkid_done = true;
        assert_eq!(auto.next(&facts), Action::StartCapture, "nothing found, a client is there");
        auto.pmkid_found = true;
        assert_eq!(auto.next(&facts), Action::RunWordlist, "found, so the list is next");
    }

    #[test]
    fn no_client_means_no_waiting_for_a_handshake() {
        let mut auto = picked();
        let facts = Facts {
            client_checked: true,
            monitor_on: true,
            aps: 4,
            target_locked: true,
            clients: 0,
            capturing: true,
            restored: true,
            ..Default::default()
        };
        auto.wps_done = false;
        assert_eq!(auto.next(&facts), Action::RunWps);
        auto.wps_done = true;
        assert_eq!(auto.next(&facts), Action::WriteReport);
    }

    #[test]
    fn the_window_runs_to_the_end_even_if_the_client_disappears() {
        let mut auto = picked();
        auto.deauth_asked = true;
        auto.wait_started = Some(std::time::Instant::now());
        auto.waited = Duration::from_secs(10);
        let facts = Facts {
            client_checked: true,
            monitor_on: true,
            clients: 0,
            aps: 4,
            target_locked: true,
            capturing: true,
            ..Default::default()
        };
        assert_eq!(
            auto.next(&facts),
            Action::WaitCapture,
            "mid-wait, the phone toggling is the point"
        );
    }

    #[test]
    fn a_visible_client_gets_a_capture_and_a_wait() {
        let facts = Facts {
            client_checked: true,
            monitor_on: true,
            aps: 4,
            target_locked: true,
            clients: 1,
            ..Default::default()
        };
        let mut auto = picked();
        assert_eq!(auto.next(&facts), Action::StartCapture);
        auto.deauth_asked = true;
        let mut capturing = facts;
        capturing.capturing = true;
        assert_eq!(auto.next(&capturing), Action::WaitCapture);
    }

    #[test]
    fn the_deauth_question_is_asked_once_and_only_once() {
        let mut auto = picked();
        let facts = Facts { client_checked: true, monitor_on: true, clients: 1, aps: 4, target_locked: true, capturing: true, ..Default::default() };
        assert_eq!(auto.next(&facts), Action::AskDeauth);
        auto.deauth_asked = true;
        assert_eq!(auto.next(&facts), Action::WaitCapture);
        assert_eq!(auto.next(&facts), Action::WaitCapture);
    }

    #[test]
    fn saying_no_to_deauth_keeps_the_chain_going() {
        let mut auto = picked();
        auto.deauth_asked = true;
        auto.deauth_ok = false;
        let facts = Facts { client_checked: true, monitor_on: true, clients: 1, aps: 4, target_locked: true, capturing: true, ..Default::default() };
        assert_eq!(auto.next(&facts), Action::WaitCapture);
        let mut with_handshake = facts;
        with_handshake.handshakes = 1;
        assert_eq!(auto.next(&with_handshake), Action::RunWordlist);
    }

    #[test]
    fn a_handshake_that_never_comes_still_ends_in_a_report() {
        let mut auto = picked();
        auto.deauth_asked = true;
        auto.waited = Duration::from_secs(121);
        let facts = Facts { client_checked: true, monitor_on: true, clients: 1, aps: 4, target_locked: true, capturing: true, restored: true, ..Default::default() };
        assert_eq!(auto.next(&facts), Action::WriteReport);
    }

    #[test]
    fn a_stopped_chain_does_nothing_more() {
        let mut auto = picked();
        auto.stop_with("the scan found nothing");
        assert_eq!(auto.next(&after_client_check()), Action::Done);
        assert!(auto.stop.unwrap().contains("nothing"));
    }

    #[test]
    fn every_step_says_what_it_is_doing() {
        for action in [
            Action::EnableMonitor,
            Action::StartScan,
            Action::LockTarget,
            Action::StartCapture,
            Action::AskDeauth,
            Action::RunWordlist,
            Action::WriteReport,
            Action::Restore,
        ] {
            assert!(!action.label().is_empty());
        }
    }

    #[test]
    fn the_locked_client_check_comes_after_pmkid_and_before_the_capture() {
        let mut auto = picked();
        auto.pmkid_done = false;
        let mut facts = Facts {
            client_checked: false,
            monitor_on: true,
            clients: 1,
            aps: 4,
            target_locked: true,
            ..Default::default()
        };
        assert_eq!(auto.next(&facts), Action::RunPmkid, "PMKID needs no client, so it is still first");
        auto.pmkid_done = true;
        // the wide scan hops channels, so its station count is not evidence
        assert_eq!(auto.next(&facts), Action::CheckClient);
        facts.client_checked = true;
        assert_eq!(auto.next(&facts), Action::StartCapture);
    }

    #[test]
    fn a_locked_pass_that_sees_no_client_skips_the_handshake_wait() {
        let auto = picked();
        let facts = Facts {
            client_checked: true,
            monitor_on: true,
            aps: 4,
            target_locked: true,
            clients: 0,
            restored: true,
            ..Default::default()
        };
        assert_eq!(auto.next(&facts), Action::WriteReport, "no client, so no handshake to wait for");
    }

    #[test]
    fn the_wait_window_is_measured_on_the_real_clock_not_counted_in_ticks() {
        let mut auto = picked();
        auto.wait_started = None;
        let first = auto.wait_elapsed();
        assert!(first < Duration::from_millis(50), "a fresh window has just started");
        std::thread::sleep(Duration::from_millis(1100));
        let second = auto.wait_elapsed();
        assert!(
            second >= Duration::from_millis(1000),
            "a second of waiting has to be a second: {second:?}"
        );
    }

    #[test]
    fn a_window_that_has_run_its_full_two_minutes_moves_on_to_the_report() {
        let mut auto = picked();
        auto.deauth_asked = true;
        auto.wait_started = Some(std::time::Instant::now() - Duration::from_secs(130));
        let waited = auto.wait_elapsed();
        assert!(waited >= Duration::from_secs(120), "130 seconds of real time is past the window");
        let facts = Facts {
            client_checked: true,
            monitor_on: true,
            clients: 1,
            aps: 4,
            target_locked: true,
            capturing: true,
            restored: true,
            ..Default::default()
        };
        assert_eq!(auto.next(&facts), Action::WriteReport);
    }

    #[test]
    fn the_report_is_written_after_the_adapter_is_back_so_it_can_say_so() {
        let mut auto = picked();
        let facts = Facts {
            client_checked: true,
            monitor_on: true,
            clients: 1,
            aps: 4,
            target_locked: true,
            handshakes: 1,
            cracked: true,
            restored: false,
            ..Default::default()
        };
        assert_eq!(auto.next(&facts), Action::Restore, "the adapter is handed back first");
        let back = Facts { restored: true, ..facts };
        assert_eq!(auto.next(&back), Action::WriteReport);
        let done = Facts { reported: true, ..back };
        assert_eq!(auto.next(&done), Action::Done);
    }
}
