//! The named paths: what a run is for, which engines it uses, and what to do
//! when the tools for it are not installed.
//!
//! Each path is a list of steps, and every step names the engine it runs on.
//! The engine is a property of the step, not a parallel code path, so a fix in
//! a step lands in every path that uses it and the auto chain and the manual
//! screens cannot drift apart.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Airodump,
    Dumpcap,
    Tshark,
    Hcxpcapngtool,
    Aircrack,
    Hashcat,
    /// A step the app does itself, with no external program.
    Builtin,
}

impl Engine {
    pub fn tool(&self) -> Option<&'static str> {
        match self {
            Engine::Airodump => Some("airodump-ng"),
            Engine::Dumpcap => Some("dumpcap"),
            Engine::Tshark => Some("tshark"),
            Engine::Hcxpcapngtool => Some("hcxpcapngtool"),
            Engine::Aircrack => Some("aircrack-ng"),
            Engine::Hashcat => Some("hashcat"),
            Engine::Builtin => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Engine::Airodump => "airodump-ng",
            Engine::Dumpcap => "dumpcap",
            Engine::Tshark => "tshark",
            Engine::Hcxpcapngtool => "hcxpcapngtool",
            Engine::Aircrack => "aircrack-ng",
            Engine::Hashcat => "hashcat",
            Engine::Builtin => "built in",
        }
    }
}

pub struct StepSpec {
    pub name: &'static str,
    pub engine: Engine,
    /// True for a step that puts a frame on the air.
    pub transmits: bool,
}

pub struct PathSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub blurb: &'static str,
    /// Minutes, as a range: the honest shape of an estimate.
    pub minutes: (u64, u64),
    pub steps: &'static [StepSpec],
    /// The path to offer when this one's tools are missing.
    pub fallback: &'static str,
}

const QUICK: &[StepSpec] = &[
    StepSpec { name: "monitor mode", engine: Engine::Builtin, transmits: false },
    StepSpec { name: "scan", engine: Engine::Airodump, transmits: false },
    StepSpec { name: "read the RSN element", engine: Engine::Builtin, transmits: false },
    StepSpec { name: "devices", engine: Engine::Builtin, transmits: false },
    StepSpec { name: "report", engine: Engine::Builtin, transmits: false },
];

const FULL: &[StepSpec] = &[
    StepSpec { name: "monitor mode", engine: Engine::Builtin, transmits: false },
    StepSpec { name: "scan", engine: Engine::Airodump, transmits: false },
    StepSpec { name: "capture", engine: Engine::Airodump, transmits: false },
    StepSpec { name: "deauth", engine: Engine::Aircrack, transmits: true },
    StepSpec { name: "verify the capture", engine: Engine::Builtin, transmits: false },
    StepSpec { name: "wordlist", engine: Engine::Aircrack, transmits: false },
    StepSpec { name: "report", engine: Engine::Builtin, transmits: false },
];

const MODERN: &[StepSpec] = &[
    StepSpec { name: "monitor mode", engine: Engine::Builtin, transmits: false },
    StepSpec { name: "scan", engine: Engine::Dumpcap, transmits: false },
    StepSpec { name: "capture", engine: Engine::Dumpcap, transmits: false },
    StepSpec { name: "verify the capture", engine: Engine::Tshark, transmits: false },
    StepSpec { name: "convert to 22000", engine: Engine::Hcxpcapngtool, transmits: false },
    StepSpec { name: "crack", engine: Engine::Hashcat, transmits: false },
    StepSpec { name: "report", engine: Engine::Builtin, transmits: false },
];

const MANUAL: &[StepSpec] = &[StepSpec { name: "every screen, driven by hand", engine: Engine::Builtin, transmits: false }];

pub const PATHS: &[PathSpec] = &[
    PathSpec {
        id: "quick",
        label: "Quick check",
        blurb: "passive only: listen, read what is there, write the report",
        minutes: (1, 2),
        steps: QUICK,
        fallback: "manual",
    },
    PathSpec {
        id: "full",
        label: "Full audit",
        blurb: "the whole chain on the aircrack-ng path",
        minutes: (5, 20),
        steps: FULL,
        fallback: "modern",
    },
    PathSpec {
        id: "modern",
        label: "Modern path",
        blurb: "dumpcap and tshark to capture, hcxpcapngtool and hashcat to crack",
        minutes: (5, 25),
        steps: MODERN,
        fallback: "full",
    },
    PathSpec {
        id: "manual",
        label: "Manual",
        blurb: "every step on its own screen, driven by hand",
        minutes: (5, 40),
        steps: MANUAL,
        fallback: "quick",
    },
];

pub fn path(id: &str) -> Option<&'static PathSpec> {
    PATHS.iter().find(|p| p.id == id)
}

/// The tools a path needs, in the order they appear, without repeats.
pub fn tools_needed(spec: &PathSpec) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for step in spec.steps {
        if let Some(tool) = step.engine.tool() {
            if !out.contains(&tool) {
                out.push(tool);
            }
        }
    }
    out
}

/// One line naming the engines, for the screen before the run starts.
pub fn engine_line(spec: &PathSpec) -> String {
    let tools = tools_needed(spec);
    if tools.is_empty() {
        return "uses no external tool".to_string();
    }
    format!("uses {}", tools.join(", "))
}

pub fn duration_line(spec: &PathSpec) -> String {
    let (low, high) = spec.minutes;
    format!("about {low} to {high} minutes")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    /// Every tool the path needs is installed.
    Ready,
    /// Some are missing, and this other path needs only what is here.
    Missing { tools: Vec<&'static str>, instead: &'static str },
}

/// Whether a path can run with what is installed, and if not, which path can.
/// The fallback is chosen from what is actually present rather than guessed.
pub fn availability(spec: &PathSpec, installed: &dyn Fn(&str) -> bool) -> Availability {
    let missing: Vec<&'static str> = tools_needed(spec)
        .into_iter()
        .filter(|tool| !installed(tool))
        .collect();
    if missing.is_empty() {
        return Availability::Ready;
    }
    let instead = fallback_that_works(spec, installed);
    Availability::Missing { tools: missing, instead }
}

fn fallback_that_works(spec: &PathSpec, installed: &dyn Fn(&str) -> bool) -> &'static str {
    // its own fallback first, then anything else that needs nothing missing
    if let Some(candidate) = path(spec.fallback) {
        if tools_needed(candidate).iter().all(|tool| installed(tool)) {
            return candidate.id;
        }
    }
    for candidate in PATHS {
        if candidate.id == spec.id {
            continue;
        }
        if tools_needed(candidate).iter().all(|tool| installed(tool)) {
            return candidate.id;
        }
    }
    // nothing is fully installed: the manual screens always open
    "manual"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: &str) -> bool {
        false
    }
    fn everything(_: &str) -> bool {
        true
    }
    fn only(names: &'static [&'static str]) -> impl Fn(&str) -> bool {
        move |tool: &str| names.contains(&tool)
    }

    #[test]
    fn the_four_paths_are_there_with_their_names() {
        let labels: Vec<&str> = PATHS.iter().map(|p| p.label).collect();
        assert_eq!(labels, vec!["Quick check", "Full audit", "Modern path", "Manual"]);
    }

    #[test]
    fn the_quick_check_transmits_nothing_at_all() {
        let quick = path("quick").unwrap();
        assert!(quick.steps.iter().all(|s| !s.transmits), "a passive path must not transmit");
        assert!(!tools_needed(quick).contains(&"aireplay-ng"));
    }

    #[test]
    fn the_modern_path_names_its_own_engines() {
        let modern = path("modern").unwrap();
        let tools = tools_needed(modern);
        for tool in ["dumpcap", "tshark", "hcxpcapngtool", "hashcat"] {
            assert!(tools.contains(&tool), "{tool} is missing from {tools:?}");
        }
        assert!(!tools.contains(&"aircrack-ng"), "the modern path should not need aircrack");
        assert!(engine_line(modern).contains("dumpcap"));
    }

    #[test]
    fn the_full_audit_stays_on_the_aircrack_path() {
        let full = path("full").unwrap();
        let tools = tools_needed(full);
        assert!(tools.contains(&"airodump-ng"));
        assert!(tools.contains(&"aircrack-ng"));
        assert!(!tools.contains(&"hashcat"));
    }

    #[test]
    fn a_path_with_everything_installed_is_ready() {
        for spec in PATHS {
            assert_eq!(availability(spec, &everything), Availability::Ready, "{}", spec.id);
        }
    }

    #[test]
    fn a_path_whose_tools_are_missing_names_them_and_offers_one_that_works() {
        // only the aircrack tools are installed, so the modern path cannot run
        let installed = only(&["airodump-ng", "aircrack-ng"]);
        match availability(path("modern").unwrap(), &installed) {
            Availability::Missing { tools, instead } => {
                assert!(tools.contains(&"dumpcap"), "{tools:?}");
                assert_eq!(instead, "full", "the offer must be a path that can actually run");
                assert_eq!(
                    availability(path(instead).unwrap(), &installed),
                    Availability::Ready,
                    "the offered path has to be ready with the same tools"
                );
            }
            other => panic!("expected a missing answer, got {other:?}"),
        }
    }

    #[test]
    fn with_nothing_installed_the_offer_is_the_manual_screens() {
        match availability(path("full").unwrap(), &none) {
            Availability::Missing { instead, .. } => assert_eq!(instead, "manual"),
            other => panic!("expected a missing answer, got {other:?}"),
        }
    }

    #[test]
    fn every_path_says_how_long_it_takes_and_what_it_uses() {
        for spec in PATHS {
            let duration = duration_line(spec);
            assert!(duration.contains("minute"), "{duration}");
            assert!(!engine_line(spec).is_empty(), "{}", spec.id);
            assert!(!spec.blurb.trim().is_empty(), "{}", spec.id);
        }
    }
}
