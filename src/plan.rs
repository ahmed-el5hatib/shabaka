//! The capture strategy, as decisions rather than commands.
//!
//! The order matters: read PMF first, pick one client, send a stated number of
//! frames, wait, and verify the capture before claiming anything.

use std::time::{Duration, Instant};

use crate::capture::{Pmf, Verify};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Waiting,
    Deauthing,
    Verifying,
    Done,
}

impl Phase {
    pub fn label(&self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Waiting => "waiting for a handshake",
            Phase::Deauthing => "deauth round running",
            Phase::Verifying => "checking the capture",
            Phase::Done => "done",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Deauth { frames: u32, client: Option<String> },
    Verify,
}

pub struct CaptureRun {
    pub phase: Phase,
    pub pmf: Pmf,
    pub client: Option<String>,
    pub rounds: u32,
    pub max_rounds: u32,
    pub frames: u32,
    pub verify: Option<Verify>,
    pub note: String,
    pub path: &'static str,
    since: Instant,
}

impl CaptureRun {
    pub fn new() -> Self {
        CaptureRun {
            phase: Phase::Idle,
            pmf: Pmf::Unknown,
            client: None,
            rounds: 0,
            max_rounds: 3,
            frames: 8,
            verify: None,
            note: String::new(),
            path: "wait",
            since: Instant::now(),
        }
    }

    pub fn begin(&mut self, pmf: Pmf, client: Option<String>) {
        self.pmf = pmf;
        self.client = client;
        self.rounds = 0;
        self.verify = None;
        self.phase = Phase::Waiting;
        self.since = Instant::now();
        self.path = if pmf == Pmf::On {
            "PMF is on: deauth will be ignored, so this waits for a natural reconnect and goes for PMKID"
        } else if self.client.is_some() {
            "PMF is off: one client, a few spaced frames, then verify"
        } else {
            "PMF is off but no client is visible yet: wait for one to appear"
        }
        .into();
        self.note = self.path.to_string();
    }

    pub fn reset(&mut self) {
        self.phase = Phase::Idle;
        self.rounds = 0;
        self.verify = None;
        self.note.clear();
    }

    pub fn mark_deauth_done(&mut self) {
        self.phase = Phase::Waiting;
        self.since = Instant::now();
    }

    pub fn mark_verified(&mut self, verify: Verify) {
        self.verify = Some(verify);
        self.phase = Phase::Done;
    }

    /// What the app should do next, given what the capture shows right now.
    pub fn decide(&mut self, handshakes: u32, elapsed_wait: Duration) -> Action {
        match self.phase {
            Phase::Waiting => {
                if handshakes > 0 {
                    self.phase = Phase::Verifying;
                    return Action::Verify;
                }
                if elapsed_wait >= Duration::from_secs(12) {
                    if self.pmf == Pmf::On {
                        self.note = "PMF on: deauth skipped, nothing natural yet".to_string();
                        self.phase = Phase::Verifying;
                        return Action::Verify;
                    }
                    if self.rounds < self.max_rounds && self.client.is_some() {
                        self.rounds += 1;
                        self.phase = Phase::Deauthing;
                        self.since = Instant::now();
                        return Action::Deauth { frames: self.frames, client: self.client.clone() };
                    }
                    self.phase = Phase::Verifying;
                    return Action::Verify;
                }
                Action::None
            }
            _ => Action::None,
        }
    }

    pub fn waited(&self) -> Duration {
        self.since.elapsed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_pmf_on_it_never_deauths() {
        let mut run = CaptureRun::new();
        run.begin(Pmf::On, Some("f0:18:98:11:22:33".into()));
        assert_eq!(run.decide(0, Duration::from_secs(13)), Action::Verify);
        assert_eq!(run.rounds, 0);
        assert!(run.path.contains("PMF"));
    }

    #[test]
    fn with_pmf_off_it_deauths_one_client_then_verifies() {
        let mut run = CaptureRun::new();
        run.begin(Pmf::Off, Some("f0:18:98:11:22:33".into()));
        assert_eq!(run.decide(0, Duration::from_secs(1)), Action::None);
        match run.decide(0, Duration::from_secs(13)) {
            Action::Deauth { frames, client } => {
                assert_eq!(frames, 8);
                assert_eq!(client.as_deref(), Some("f0:18:98:11:22:33"));
            }
            other => panic!("expected a deauth round, got {other:?}"),
        }
        assert_eq!(run.rounds, 1);
        run.mark_deauth_done();
        assert_eq!(run.decide(1, Duration::from_secs(1)), Action::Verify);
    }

    #[test]
    fn it_stops_after_the_round_budget() {
        let mut run = CaptureRun::new();
        run.begin(Pmf::Off, Some("f0:18:98:11:22:33".into()));
        for _ in 0..run.max_rounds {
            let _ = run.decide(0, Duration::from_secs(13));
            run.mark_deauth_done();
        }
        assert_eq!(run.decide(0, Duration::from_secs(13)), Action::Verify);
        assert_eq!(run.rounds, run.max_rounds);
    }
}
