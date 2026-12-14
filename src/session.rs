//! The session folder: every step timestamped, captures and wordlists kept
//! together, so a run can be read back afterwards.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use chrono::Local;
use serde::Serialize;

#[derive(Serialize, Clone)]
pub struct Entry {
    pub ts: String,
    pub step: String,
    pub detail: String,
    pub ok: bool,
    pub backend: String,
}

pub struct Session {
    pub dir: PathBuf,
    pub started: String,
    pub backend: String,
    pub entries: Vec<Entry>,
    clock: Instant,
}

impl Session {
    pub fn new(backend: &str) -> std::io::Result<Self> {
        let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let dir = PathBuf::from(home).join(".local/share/shabaka/sessions").join(&stamp);
        fs::create_dir_all(dir.join("captures"))?;
        fs::create_dir_all(dir.join("wordlists"))?;
        let mut session = Session {
            dir,
            started: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            backend: backend.to_string(),
            entries: Vec::new(),
            clock: Instant::now(),
        };
        let dir = session.dir.display().to_string();
        session.log("session", format!("started, backend {backend}, folder {dir}"), true);
        Ok(session)
    }

    pub fn log(&mut self, step: &str, detail: impl Into<String>, ok: bool) {
        let entry = Entry {
            ts: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            step: step.to_string(),
            detail: detail.into(),
            ok,
            backend: self.backend.clone(),
        };
        let path = self.dir.join("session.jsonl");
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{}", serde_json::to_string(&entry).unwrap_or_default());
        }
        self.entries.push(entry);
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    pub fn log_path(&self) -> PathBuf {
        self.dir.join("session.jsonl")
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.clock.elapsed().as_secs()
    }

    pub fn recent(&self, n: usize) -> Vec<String> {
        self.entries
            .iter()
            .rev()
            .take(n)
            .rev()
            .map(|e| {
                let clock = e.ts.get(11..).unwrap_or(&e.ts);
                format!("{clock}  {:<16} {}", e.step, e.detail)
            })
            .collect()
    }

    pub fn write_text(&self, rel: &str, body: &str) -> std::io::Result<PathBuf> {
        let path = self.path(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, body)?;
        Ok(path)
    }
}
