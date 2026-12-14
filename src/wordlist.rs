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

pub struct Source {
    pub id: &'static str,
    pub label: &'static str,
    pub url: &'static str,
    pub note: &'static str,
}

pub const SOURCES: &[Source] = &[
    Source {
        id: "rockyou",
        label: "rockyou.txt",
        url: "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt",
        note: "the classic leak, 14.3M lines",
    },
    Source {
        id: "weakpass",
        label: "weakpass_3",
        url: "https://weakpass.com/download/90/weakpass_3.txt",
        note: "weakpass aggregated list",
    },
    Source {
        id: "seclists",
        label: "SecLists 10k most common",
        url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt",
        note: "small, quick, good first pass",
    },
];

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

pub fn download(url: &str, dest: &Path) -> Result<u64, String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let status = Command::new("curl")
        .args(["-L", "--fail", "--silent", "--show-error", "-o"])
        .arg(dest)
        .arg(url)
        .status()
        .map_err(|e| format!("could not run curl: {e}"))?;
    if !status.success() {
        return Err(format!("curl failed ({status})"));
    }
    fs::metadata(dest).map(|m| m.len()).map_err(|e| e.to_string())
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
