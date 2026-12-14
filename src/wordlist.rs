//! Wordlists: the shipped starter list, the SSID-targeted generator, and the
//! builder that downloads, merges, dedupes and mutates.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Tries per second assumed for the time estimate. A WPA handshake check on a
/// CPU runs in the low tens of thousands; the number shown is an order of
/// magnitude, not a measurement.
pub const CRACK_RATE: f64 = 10_000.0;

/// A file inside a git repository, pinned to a commit.
pub struct Pinned {
    pub repo: &'static str,
    pub dir: &'static str,
    pub file: &'static str,
    pub sha: &'static str,
}

pub struct Source {
    pub id: &'static str,
    pub label: &'static str,
    pub url: &'static str,
    /// The size the source itself reports, in bytes, measured on 2026-12-14.
    /// None when the source does not state one.
    pub bytes: Option<u64>,
    /// What can be checked after the download, stated as it is.
    pub integrity: Integrity,
    /// Not part of the default set: only downloaded when he asks for it.
    pub optional: bool,
    /// When the list lives inside a repository, the file and the commit to
    /// resolve it at. The url is then only for showing.
    pub pinned: Option<Pinned>,
    pub note: &'static str,
}

pub const SOURCES: &[Source] = &[
    Source {
        id: "rockyou",
        label: "rockyou.txt",
        url: "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt",
        bytes: Some(139_921_497),
        integrity: Integrity::NonePublished,
        optional: false,
        pinned: None,
        note: "the classic leak, 14.3M lines",
    },
    Source {
        id: "weakpass",
        label: "weakpass_3",
        url: "https://weakpass.com/download/90/weakpass_3.txt",
        bytes: None,
        integrity: Integrity::NonePublished,
        optional: true,
        pinned: None,
        note: "weakpass aggregated list",
    },
    Source {
        id: "seclists",
        label: "SecLists 10k most common",
        url: "https://github.com/danielmiessler/SecLists",
        bytes: None,
        integrity: Integrity::GitCommit("b4f3f3a96fb3"),
        optional: true,
        pinned: Some(Pinned {
            repo: "danielmiessler/SecLists",
            dir: "Passwords/Common-Credentials",
            file: "10k-most-common.txt",
            sha: "b4f3f3a96fb3",
        }),
        note: "one file out of the repository, resolved at a pinned commit rather than a branch",
    },
];

#[cfg(test)]
pub fn source(id: &str) -> Option<&'static Source> {
    SOURCES.iter().find(|s| s.id == id)
}

pub fn head_size(url: &str) -> Option<u64> {
    let out = Command::new("curl").args(["-sIL", "--max-time", "15", url]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("content-length:"))
        .filter_map(|l| l.split(':').nth(1).map(|v| v.trim().to_string()))
        .filter_map(|v| v.parse::<u64>().ok())
        .next_back()
}

/// Download to a temporary name and move it into place only when it is
/// complete. A failed or partial download leaves nothing behind under the real
/// name, so a half file is never mistaken for a list.
pub fn download_checked(url: &str, dest: &Path, expected: Option<u64>) -> Result<u64, String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // resumable: a file that is already there and the right size is left alone
    if let Ok(meta) = fs::metadata(dest) {
        if meta.len() > 0 && expected.map(|want| want == meta.len()).unwrap_or(true) {
            return Ok(meta.len());
        }
    }
    let part = dest.with_extension("part");
    let _ = fs::remove_file(&part);
    let status = Command::new("curl")
        .args(["-L", "--fail", "--silent", "--show-error", "-o"])
        .arg(&part)
        .arg(url)
        .status()
        .map_err(|e| format!("could not run curl: {e}"))?;
    if !status.success() {
        let _ = fs::remove_file(&part);
        return Err(format!("curl failed ({status})"));
    }
    let size = fs::metadata(&part).map(|m| m.len()).map_err(|e| e.to_string())?;
    if let Some(want) = expected {
        if size != want {
            let _ = fs::remove_file(&part);
            return Err(format!(
                "the download is {size} bytes and the source says {want}: left nothing in place"
            ));
        }
    }
    fs::rename(&part, dest).map_err(|e| e.to_string())?;
    Ok(size)
}

/// Download and record the hash of what actually arrived.
pub fn download_with_hash(url: &str, dest: &Path, expected: Option<u64>) -> Result<(u64, String), String> {
    let size = download_checked(url, dest, expected)?;
    let hash = write_hash_sidecar(dest)?;
    Ok((size, hash))
}

/// The SHA-256 of a file, as coreutils prints it.
pub fn sha256_of(path: &Path) -> Result<String, String> {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .map_err(|e| format!("could not run sha256sum: {e}"))?;
    if !out.status.success() {
        return Err("sha256sum failed".to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    text.split_whitespace()
        .next()
        .map(|hash| hash.to_string())
        .ok_or_else(|| "sha256sum printed nothing".to_string())
}

/// Write the hash next to the list, in the format `sha256sum -c` reads, so a
/// later corruption is detectable and two machines can be compared. Even where
/// the source publishes nothing, this is our own record of what arrived.
pub fn write_hash_sidecar(path: &Path) -> Result<String, String> {
    let hash = sha256_of(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "list".to_string());
    let sidecar = path.with_extension("sha256");
    fs::write(&sidecar, format!("{hash}  {name}\n")).map_err(|e| e.to_string())?;
    Ok(hash)
}

/// The steps that put one repository at one commit on disk, shallow: init, add
/// the remote, fetch that one commit, check it out. A branch name never
/// appears, so the tree is the same every time.
pub fn clone_steps(dir: &Path, repo_url: &str, sha: &str) -> Vec<Vec<String>> {
    let dir = dir.display().to_string();
    vec![
        vec!["init".to_string(), dir.clone()],
        vec![
            "-C".to_string(),
            dir.clone(),
            "remote".to_string(),
            "add".to_string(),
            "origin".to_string(),
            repo_url.to_string(),
        ],
        vec![
            "-C".to_string(),
            dir.clone(),
            "fetch".to_string(),
            "--depth".to_string(),
            "1".to_string(),
            "origin".to_string(),
            sha.to_string(),
        ],
        vec!["-C".to_string(), dir, "checkout".to_string(), "FETCH_HEAD".to_string()],
    ]
}

/// Run the clone steps in order, and say which step failed rather than just
/// that something did.
pub fn clone_pinned(dir: &Path, repo_url: &str, sha: &str) -> Result<String, String> {
    for step in clone_steps(dir, repo_url, sha) {
        let out = Command::new("git")
            .args(&step)
            .output()
            .map_err(|e| format!("could not run git: {e}"))?;
        if !out.status.success() {
            let tail = String::from_utf8_lossy(&out.stderr).lines().last().unwrap_or("").to_string();
            return Err(format!("git {} failed: {tail}", step.first().cloned().unwrap_or_default()));
        }
    }
    Ok(format!("{} cloned at {sha}", dir.display()))
}

/// The API url for one folder inside a repository at a pinned commit. The
/// branch name never appears, so the listing does not move under us.
pub fn pinned_listing_url(repo: &str, dir: &str, sha: &str) -> String {
    format!("https://api.github.com/repos/{repo}/contents/{dir}?ref={sha}")
}

/// Pick one file out of a GitHub contents listing by its exact name. A name
/// that is merely close is not a match: a wrong wordlist is worse than a
/// missing one.
pub fn pick_from_listing(listing: &str, file: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(listing).ok()?;
    let entries = parsed.as_array()?;
    for entry in entries {
        if entry.get("name").and_then(|n| n.as_str()) == Some(file) {
            return entry
                .get("download_url")
                .and_then(|u| u.as_str())
                .map(|u| u.to_string());
        }
    }
    None
}

/// Resolve a file inside a repository at a pinned commit, and say plainly when
/// it is not there rather than reaching for something similar.
pub fn resolve_pinned(repo: &str, dir: &str, file: &str, sha: &str) -> Result<String, String> {
    let url = pinned_listing_url(repo, dir, sha);
    let out = Command::new("curl")
        .args(["-sSL", "--fail", "--max-time", "30"])
        .arg(&url)
        .output()
        .map_err(|e| format!("could not run curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("the listing at {sha} could not be read ({url})"));
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    pick_from_listing(&text, file).ok_or_else(|| {
        format!("{file} is not in {dir} at {sha}: skipped rather than substituted")
    })
}

/// What a source publishes that a download can be checked against. This is
/// stated as it is: a source with no checksum says so rather than showing a
/// tick that means nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Integrity {
    /// The source publishes a checksum for the file. No source in the table
    /// does today; the wording is here and tested so it is ready when one does.
    #[allow(dead_code)]
    Checksum(&'static str),
    /// The source is a git repository, so the commit is the anchor.
    GitCommit(&'static str),
    /// The source publishes nothing to check against.
    NonePublished,
}

impl Integrity {
    pub fn says(&self) -> String {
        match self {
            Integrity::Checksum(value) => format!("checked against the published sha256 {value}"),
            Integrity::GitCommit(sha) => {
                format!("a git repository, so the commit {sha} is the only integrity anchor")
            }
            Integrity::NonePublished => {
                "no checksum published by the source: the size is checked and nothing else".to_string()
            }
        }
    }
}

/// The set downloaded by default: the starter list ships with the binary, so
/// this is just rockyou. Nothing bigger without him choosing it.
pub fn default_set() -> Vec<&'static Source> {
    SOURCES.iter().filter(|s| !s.optional).collect()
}

pub fn optional_set() -> Vec<&'static Source> {
    SOURCES.iter().filter(|s| s.optional).collect()
}

pub struct FetchPlan {
    pub sources: Vec<&'static Source>,
    pub known_bytes: u64,
    pub unknown: usize,
}

pub fn fetch_plan(sources: Vec<&'static Source>) -> FetchPlan {
    let known_bytes = sources.iter().filter_map(|s| s.bytes).sum();
    let unknown = sources.iter().filter(|s| s.bytes.is_none()).count();
    FetchPlan { sources, known_bytes, unknown }
}

impl FetchPlan {
    /// The size line shown before anything is downloaded.
    pub fn size_line(&self) -> String {
        let mut line = format!("{} list(s), {}", self.sources.len(), human_bytes(self.known_bytes));
        if self.unknown > 0 {
            line.push_str(&format!(
                ", and {} whose size the source does not state",
                self.unknown
            ));
        }
        line
    }
}

#[cfg(test)]
mod source_tests {
    use super::*;

    #[test]
    fn the_default_set_is_the_starter_list_plus_rockyou_and_nothing_else() {
        let ids: Vec<&str> = default_set().iter().map(|s| s.id).collect();
        assert_eq!(ids, vec!["rockyou"]);
        assert!(default_set().iter().all(|s| !s.optional));
    }

    #[test]
    fn the_total_is_the_real_size_the_source_reports() {
        let plan = fetch_plan(default_set());
        assert_eq!(plan.known_bytes, 139_921_497);
        assert_eq!(plan.unknown, 0);
        assert!(plan.size_line().contains("133.4 MB"), "{}", plan.size_line());
    }

    #[test]
    fn a_source_with_nothing_to_check_against_says_so_instead_of_a_tick() {
        let says = source("rockyou").unwrap().integrity.says();
        assert!(says.contains("no checksum published"), "{says}");
        assert!(!says.contains("verified"), "{says}");
    }

    #[test]
    fn seclists_is_honest_about_being_a_repository() {
        let says = source("seclists").unwrap().integrity.says();
        assert!(says.contains("commit"), "{says}");
        assert_eq!(source("seclists").unwrap().bytes, None, "the source states no size");
        let plan = fetch_plan(optional_set());
        assert!(plan.unknown >= 1);
        assert!(plan.size_line().contains("does not state"), "{}", plan.size_line());
    }

    #[test]
    fn a_download_that_is_the_wrong_size_leaves_nothing_in_place() {
        let dir = std::env::temp_dir().join(format!("shabaka-dl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("list.txt");
        fs::write(&dest, b"already here").unwrap();
        // a file of the wrong size is re-fetched; with an unreachable url that
        // fails, and the old file must still be the only thing there
        let err = download_checked("file:///nonexistent-such-file", &dest, Some(999)).unwrap_err();
        assert!(err.contains("curl failed") || err.contains("could not run curl"), "{err}");
        assert!(dest.exists(), "the file that was there must not be deleted");
        assert!(!dir.join("list.part").exists(), "a partial file must not be left behind");
        let _ = fs::remove_dir_all(&dir);
    }
}

pub fn human_bytes(n: u64) -> String {
    let f = n as f64;
    if f >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} GB", f / (1024.0 * 1024.0 * 1024.0))
    } else if f >= 1024.0 * 1024.0 {
        format!("{:.1} MB", f / (1024.0 * 1024.0))
    } else if f >= 1024.0 {
        format!("{:.0} KB", f / 1024.0)
    } else {
        format!("{n} B")
    }
}

pub fn human_secs(secs: f64) -> String {
    if secs < 60.0 {
        format!("{:.0} s", secs.max(1.0))
    } else if secs < 3600.0 {
        format!("{:.0} min", secs / 60.0)
    } else if secs < 86400.0 {
        format!("{:.1} h", secs / 3600.0)
    } else {
        format!("{:.1} days", secs / 86400.0)
    }
}

pub const ARABIC_NAMES: &[&str] = &[
    "ahmed", "mohamed", "mohammed", "mahmoud", "mostafa", "ali", "omar", "khaled", "hassan", "hussein",
    "ibrahim", "youssef", "karim", "tarek", "sherif", "amr", "adel", "ashraf", "hany", "wael", "ramy",
    "emad", "islam", "sayed", "abdelrahman", "abdullah", "mohsen", "nader", "nabil", "osama", "samir",
    "shadi", "walid", "yasser", "ziad", "faris", "hossam", "marwan", "amir", "anas", "bilal", "sameh",
    "magdy", "nasser", "tamer", "hamada", "seif", "reda", "fatma", "fatima", "aya", "mona", "sara",
    "nour", "nora", "hoda", "heba", "shaimaa", "doaa", "asmaa", "amira", "dalia", "dina", "ghada",
    "hanan", "iman", "lamia", "lina", "mai", "mariam", "menna", "mirna", "nancy", "nesma", "nihal",
    "rana", "reem", "salma", "shahd", "soha", "yasmin", "youmna", "zeinab", "amal", "basma", "hala",
    "manar", "rania", "rehab", "samar", "sana", "tasneem", "wafaa", "yara", "naglaa",
];

pub const ISP_PREFIXES: &[&str] = &["WE", "WE_", "TE-", "Orange", "Orange-", "Vodafone", "VF-", "Etisalat", "e&"];

const ISP_SUFFIXES: &[&str] = &[
    "0", "1", "12", "123", "1234", "12345", "123456", "1234567", "12345678", "0000", "1111", "2222",
    "3333", "4444", "5555", "6666", "7777", "8888", "9999", "2020", "2021", "2022", "2023", "2024",
    "2025", "2026",
];

pub const COMMON: &[&str] = &[
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111", "1234567",
    "dragon", "123123", "baseball", "abc123", "football", "monkey", "letmein", "shadow", "master",
    "666666", "qwertyuiop", "123321", "mustang", "1234567890", "michael", "654321", "superman",
    "1qaz2wsx", "7777777", "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1", "jordan",
    "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster", "soccer", "harley", "batman", "andrew",
    "tigger", "sunshine", "iloveyou", "charlie", "robert", "thomas", "hockey", "ranger", "daniel",
    "starwars", "klaster", "112233", "george", "computer", "michelle", "jessica", "pepper", "1111",
    "zxcvbn", "555555", "11111111", "131313", "freedom", "777777", "pass", "maggie", "159753",
    "aaaaaa", "ginger", "princess", "joshua", "cheese", "amanda", "summer", "love", "ashley",
    "nicole", "chelsea", "biteme", "matthew", "access", "yankees", "987654321", "dallas", "austin",
    "thunder", "taylor", "matrix", "monitor", "montana", "moon", "moscow", "123abc", "1q2w3e4r",
    "qwerty123", "password1", "password123", "admin", "root", "toor", "guest", "changeme",
    "welcome", "abcd1234", "test", "test123", "wifi", "internet", "network", "router", "modem",
    "egypt", "cairo", "giza", "alexandria", "nile", "nokia", "samsung", "iphone", "huawei",
];

pub fn starter_text() -> &'static str {
    include_str!("../data/starter.txt")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    Egyptian,
    International,
}

impl Profile {
    pub fn label(&self) -> &'static str {
        match self {
            Profile::Egyptian => "Egyptian",
            Profile::International => "International",
        }
    }
    pub fn detail(&self) -> &'static str {
        match self {
            Profile::Egyptian => "Arabic given names, local ISP router shapes, years, digits",
            Profile::International => "common international passwords and patterns",
        }
    }
    pub fn next(&self) -> Profile {
        match self {
            Profile::Egyptian => Profile::International,
            Profile::International => Profile::Egyptian,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mutation {
    Capitalise,
    Leet,
    Years,
    Digits,
    Symbols,
}

pub const MUTATIONS: &[Mutation] = &[
    Mutation::Capitalise,
    Mutation::Leet,
    Mutation::Years,
    Mutation::Digits,
    Mutation::Symbols,
];

impl Mutation {
    pub fn label(&self) -> &'static str {
        match self {
            Mutation::Capitalise => "capitalisation",
            Mutation::Leet => "leet",
            Mutation::Years => "years 2018-2026",
            Mutation::Digits => "digits",
            Mutation::Symbols => "symbols",
        }
    }
    pub fn apply(&self, word: &str) -> Vec<String> {
        match self {
            Mutation::Capitalise => {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => vec![format!("{}{}", first.to_uppercase(), chars.as_str()), word.to_uppercase()],
                    None => Vec::new(),
                }
            }
            Mutation::Leet => vec![word
                .chars()
                .map(|c| match c {
                    'a' => '4',
                    'e' => '3',
                    'i' => '1',
                    'o' => '0',
                    's' => '5',
                    other => other,
                })
                .collect()],
            Mutation::Years => (2018..=2026).map(|y| format!("{word}{y}")).collect(),
            Mutation::Digits => ["1", "12", "123", "1234", "12345", "123456", "007", "111", "0", "01"]
                .iter()
                .map(|d| format!("{word}{d}"))
                .collect(),
            Mutation::Symbols => ["!", "@", "#", ".", "!@#", "123!"].iter().map(|s| format!("{word}{s}")).collect(),
        }
    }
}

/// Bases taken from the SSID itself: as written, lowered, upper-cased, with the
/// separators dropped, and each word on its own.
pub fn ssid_seeds(ssid: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let trimmed = ssid.trim();
    if trimmed.is_empty() {
        return out;
    }
    let mut push = |s: String| {
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };
    push(trimmed.to_string());
    push(trimmed.to_lowercase());
    push(trimmed.to_uppercase());
    let joined: String = trimmed.chars().filter(|c| !matches!(c, '_' | '-' | '.' | ' ')).collect();
    push(joined.clone());
    for part in trimmed.split(|c: char| matches!(c, '_' | '-' | '.' | ' ')) {
        if part.len() >= 3 {
            push(part.to_string());
            push(part.to_lowercase());
        }
    }
    out
}

/// A list built from the SSID alone, in memory.
pub fn generate_from_ssid(ssid: &str, profile: Profile) -> Vec<String> {
    let mut seen: HashSet<u64> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    let mut push = |word: &str| {
        let w = word.trim();
        if w.is_empty() || w.len() > 32 || !seen.insert(hash(w)) {
            return;
        }
        out.push(w.to_string());
    };
    let mutations = MUTATIONS;
    let mut push_mutated = |word: &str| {
        push(word);
        for m in mutations {
            for v in m.apply(word) {
                push(&v);
            }
        }
    };
    for seed in ssid_seeds(ssid) {
        push_mutated(&seed);
    }
    match profile {
        Profile::Egyptian => {
            for n in ARABIC_NAMES {
                push_mutated(n);
            }
            for p in ISP_PREFIXES {
                for s in ISP_SUFFIXES {
                    push(&format!("{p}{s}"));
                }
            }
        }
        Profile::International => {
            for c in COMMON {
                push_mutated(c);
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct BuildSpec {
    pub profile: Profile,
    pub sources: Vec<&'static str>,
    pub use_starter: bool,
    pub use_ssid: bool,
    pub ssid: String,
    pub mutations: Vec<Mutation>,
    pub max_entries: usize,
}

impl Default for BuildSpec {
    fn default() -> Self {
        Self {
            profile: Profile::Egyptian,
            sources: vec!["rockyou", "weakpass"],
            use_starter: true,
            use_ssid: true,
            ssid: String::new(),
            mutations: MUTATIONS.to_vec(),
            max_entries: 2_000_000,
        }
    }
}

#[derive(Debug)]
pub struct Plan {
    pub entries: usize,
    pub bytes: u64,
    pub tmp: PathBuf,
    pub est_secs: f64,
    pub capped: bool,
}

impl Plan {
    pub fn summary(&self) -> String {
        format!(
            "{} entries, {}, about {} at {:.0}k tries/s",
            self.entries,
            human_bytes(self.bytes),
            human_secs(self.est_secs),
            CRACK_RATE / 1000.0
        )
    }
}

fn hash(word: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    word.hash(&mut h);
    h.finish()
}

struct Builder<'a> {
    out: BufWriter<File>,
    seen: HashSet<u64>,
    entries: usize,
    bytes: u64,
    spec: &'a BuildSpec,
    stopped: bool,
}

impl<'a> Builder<'a> {
    fn push(&mut self, word: &str) {
        if self.stopped || word.is_empty() || word.len() > 32 {
            return;
        }
        if !self.seen.insert(hash(word)) {
            return;
        }
        if self.out.write_all(word.as_bytes()).is_ok() && self.out.write_all(b"\n").is_ok() {
            self.entries += 1;
            self.bytes += word.len() as u64 + 1;
        }
        if self.entries >= self.spec.max_entries {
            self.stopped = true;
        }
    }
    fn push_mutated(&mut self, word: &str) {
        self.push(word);
        for m in &self.spec.mutations {
            for v in m.apply(word) {
                self.push(&v);
            }
        }
    }
}

/// Writes the merged, deduped, mutated list to a temp file and reports what it
/// would be: count, size, and a rough time at the stated rate.
pub fn plan(spec: &BuildSpec, dir: &Path, mut progress: impl FnMut(usize)) -> Result<Plan, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let tmp = dir.join("build.tmp");
    let file = File::create(&tmp).map_err(|e| e.to_string())?;
    let mut b = Builder { out: BufWriter::new(file), seen: HashSet::new(), entries: 0, bytes: 0, spec, stopped: false };

    if spec.use_starter {
        for line in starter_text().lines() {
            b.push_mutated(line.trim());
        }
        progress(b.entries);
    }
    match spec.profile {
        Profile::Egyptian => {
            for name in ARABIC_NAMES {
                b.push_mutated(name);
            }
            for prefix in ISP_PREFIXES {
                for suffix in ISP_SUFFIXES {
                    b.push(&format!("{prefix}{suffix}"));
                }
            }
        }
        Profile::International => {
            for word in COMMON {
                b.push_mutated(word);
            }
        }
    }
    progress(b.entries);
    if spec.use_ssid {
        for seed in ssid_seeds(&spec.ssid) {
            b.push_mutated(&seed);
        }
        progress(b.entries);
    }
    for id in &spec.sources {
        if b.stopped {
            break;
        }
        let path = dir.join(format!("downloads/{id}.txt"));
        if !path.exists() {
            return Err(format!("{id} is not downloaded yet"));
        }
        let handle = File::open(&path).map_err(|e| format!("{id}: {e}"))?;
        for line in BufReader::new(handle).lines().map_while(Result::ok) {
            b.push_mutated(line.trim());
            if b.stopped {
                break;
            }
        }
        progress(b.entries);
    }

    let capped = b.stopped;
    let entries = b.entries;
    let bytes = b.bytes;
    b.out.flush().map_err(|e| e.to_string())?;
    drop(b);
    Ok(Plan { entries, bytes, tmp, est_secs: entries as f64 / CRACK_RATE, capped })
}

pub fn commit(plan: &Plan, final_path: &Path) -> Result<(), String> {
    if let Some(parent) = final_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::rename(&plan.tmp, final_path).map_err(|e| e.to_string())
}

pub fn count_lines(path: &Path) -> usize {
    File::open(path)
        .map(|f| BufReader::new(f).lines().map_while(Result::ok).count())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssid_seeds_cover_common_shapes() {
        let seeds = ssid_seeds("Ahmed_Home");
        assert!(seeds.contains(&"Ahmed_Home".to_string()));
        assert!(seeds.contains(&"ahmed_home".to_string()));
        assert!(seeds.contains(&"AhmedHome".to_string()));
        assert!(seeds.contains(&"Ahmed".to_string()));
    }

    #[test]
    fn generated_list_carries_name_year_patterns() {
        let list = generate_from_ssid("Ahmed_Home", Profile::Egyptian);
        assert!(list.iter().any(|w| w == "Ahmed2024"), "name+year pattern missing");
        assert!(list.iter().any(|w| w == "ahmed2024"), "lowercase name+year missing");
        assert!(list.iter().any(|w| w.starts_with("WE")), "isp shape missing");
        assert!(list.len() > 500, "list too small: {}", list.len());
    }

    #[test]
    fn starter_list_is_shipped_and_big_enough() {
        let n = starter_text().lines().count();
        assert!(n > 3000, "starter list has only {n} lines");
    }

    #[test]
    fn plan_reports_count_size_and_time() {
        let dir = std::env::temp_dir().join(format!("shabaka-test-{}", std::process::id()));
        let spec = BuildSpec { profile: Profile::Egyptian, sources: vec![], ssid: "Ahmed_Home".into(), ..Default::default() };
        let p = plan(&spec, &dir, |_| {}).unwrap();
        assert!(p.entries > 1000);
        assert!(p.bytes > 0);
        assert!(p.est_secs > 0.0);
        commit(&p, &dir.join("built.txt")).unwrap();
        assert_eq!(count_lines(&dir.join("built.txt")), p.entries);
        let _ = fs::remove_dir_all(&dir);
    }
}

// ---- where the lists live -------------------------------------------------

/// A size a person can read at a glance.
pub fn human_size(bytes: u64) -> String {
    if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// The one place wordlists live, shared by every session, so a list is
/// downloaded once and used by every run after it.
pub fn shared_dir() -> std::path::PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    std::path::PathBuf::from(home).join(".local/share/shabaka/wordlists")
}

/// Create the folder if it is missing, 0700 like the session folder, so lists
/// he drops in himself are not readable by anyone else on the machine.
pub fn ensure_dir_at(root: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let dir = root.join("wordlists");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

/// The shared folder, created if it is missing.
pub fn ensure_shared() -> std::io::Result<std::path::PathBuf> {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    ensure_dir_at(&std::path::PathBuf::from(home).join(".local/share/shabaka"))
}

#[derive(Clone, Debug)]
pub struct Installed {
    pub name: String,
    pub path: std::path::PathBuf,
    pub bytes: u64,
    pub lines: u64,
}

/// Every list already in the folder, by name, with its real size.
pub fn installed(dir: &std::path::Path) -> Vec<Installed> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<Installed> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().map(|e| e == "txt").unwrap_or(false))
        .filter_map(|path| {
            let name = path.file_name()?.to_string_lossy().to_string();
            let bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            Some(Installed { name, lines: count_lines(&path) as u64, path, bytes })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(test)]
mod shared_tests {
    use super::*;

    #[test]
    fn the_shared_folder_is_created_private() {
        let root = std::env::temp_dir().join(format!("shabaka-wl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = ensure_dir_at(&root).expect("the folder should be created");
        assert!(dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "the wordlist folder must be private");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn what_is_in_the_folder_is_listed_with_its_real_size() {
        let root = std::env::temp_dir().join(format!("shabaka-wl2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = ensure_dir_at(&root).unwrap();
        std::fs::write(dir.join("mine.txt"), "one\ntwo\nthree\n").unwrap();
        std::fs::write(dir.join("notes.md"), "not a list").unwrap();
        let found = installed(&dir);
        assert_eq!(found.len(), 1, "only .txt files are lists: {found:?}");
        assert_eq!(found[0].name, "mine.txt");
        assert_eq!(found[0].lines, 3);
        assert_eq!(found[0].bytes, 14);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_empty_folder_lists_nothing_rather_than_failing() {
        let root = std::env::temp_dir().join(format!("shabaka-wl3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = ensure_dir_at(&root).unwrap();
        assert!(installed(&dir).is_empty());
        assert!(installed(&root.join("nowhere")).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod hash_tests {
    use super::*;

    #[test]
    fn the_hash_of_what_arrived_is_written_next_to_the_list() {
        let dir = std::env::temp_dir().join(format!("shabaka-hash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mine.txt");
        fs::write(&path, "abc").unwrap();
        let hash = write_hash_sidecar(&path).expect("the hash should be written");
        // sha256 of "abc"
        assert_eq!(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let sidecar = fs::read_to_string(dir.join("mine.sha256")).unwrap();
        assert!(sidecar.contains(&hash), "{sidecar}");
        assert!(sidecar.contains("mine.txt"), "{sidecar}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_pinned_url_carries_the_commit_and_not_a_branch() {
        let url = pinned_listing_url("danielmiessler/SecLists", "Passwords/Common-Credentials", "b4f3f3a96fb3");
        assert!(url.contains("?ref=b4f3f3a96fb3"), "{url}");
        assert!(!url.contains("master"), "a branch name must not be in the url: {url}");
        assert!(url.contains("Passwords/Common-Credentials"), "{url}");
    }

    #[test]
    fn a_file_is_picked_by_its_exact_name() {
        let listing = r#"[
            {"name":"10k-most-common.txt","download_url":"https://example/10k"},
            {"name":"10k-most-common-passwords.txt","download_url":"https://example/other"}
        ]"#;
        assert_eq!(pick_from_listing(listing, "10k-most-common.txt"), Some("https://example/10k".to_string()));
    }

    #[test]
    fn a_name_that_is_only_close_is_not_substituted() {
        let listing = r#"[{"name":"10k-most-common-passwords.txt","download_url":"https://example/other"}]"#;
        assert_eq!(pick_from_listing(listing, "10k-most-common.txt"), None);
        assert_eq!(pick_from_listing("not json", "anything.txt"), None);
    }
}

#[cfg(test)]
mod clone_tests {
    use super::*;

    #[test]
    fn the_clone_is_shallow_and_pinned_to_one_commit() {
        let dir = Path::new("/tmp/shabaka-seclists");
        let steps = clone_steps(dir, "https://github.com/danielmiessler/SecLists", "b4f3f3a96fb3");
        assert_eq!(steps.len(), 4, "init, remote, fetch, checkout");
        assert_eq!(steps[0][0], "init");
        let fetch = steps.iter().find(|s| s.contains(&"fetch".to_string())).expect("a fetch step");
        assert!(fetch.contains(&"--depth".to_string()), "{fetch:?}");
        assert!(fetch.contains(&"b4f3f3a96fb3".to_string()), "{fetch:?}");
        let checkout = steps.last().unwrap();
        assert_eq!(checkout.last().unwrap(), "FETCH_HEAD");
        for step in &steps {
            assert!(
                !step.iter().any(|arg| arg == "master" || arg == "main"),
                "a branch name must not appear: {step:?}"
            );
        }
        // the fetch has to come before the checkout
        let fetch_at = steps.iter().position(|s| s.contains(&"fetch".to_string())).unwrap();
        assert!(fetch_at < steps.len() - 1);
    }
}
