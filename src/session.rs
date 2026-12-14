//! The session folder: every step timestamped, captures and wordlists kept
//! together, so a run can be read back afterwards.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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
        // A session folder holds recovered credentials in the clear, by the
        // owner's decision. It is created 0700 and every file in it 0600, so it
        // is his to read and nobody else's, and the README says to delete it
        // when the assessment is done.
        private_dir(&dir)?;
        private_dir(&dir.join("captures"))?;
        private_dir(&dir.join("wordlists"))?;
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

    #[cfg(test)]
    /// A session in a folder of the caller's choosing, instead of the default
    /// one under the home folder. The tests use it, and so can anything that
    /// wants the session somewhere else.
    pub fn at(dir: &std::path::Path, backend: &str) -> Session {
        let dir = dir.to_path_buf();
        let _ = private_dir(&dir);
        Session {
            dir,
            started: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            backend: backend.to_string(),
            entries: Vec::new(),
            clock: Instant::now(),
        }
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
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
        {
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
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        Ok(path)
    }
}

fn private_dir(path: &std::path::Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_session_folder_and_every_file_in_it_are_private() {
        let home = std::env::temp_dir().join(format!("shabaka-session-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let old = std::env::var("HOME").ok();
        std::env::set_var("HOME", &home);

        let mut session = Session::new("test").unwrap();
        session.log("test", "one line", true);
        let written = session.write_text("report.md", "# report\n").unwrap();

        let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&session.dir), 0o700, "the session folder is not 0700");
        assert_eq!(mode(&session.log_path()), 0o600, "session.jsonl is not 0600");
        assert_eq!(mode(&written), 0o600, "a written file is not 0600");

        if let Some(old) = old {
            std::env::set_var("HOME", old);
        }
        let _ = fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod write_failure_tests {
    use super::*;

    #[test]
    fn a_write_into_a_folder_we_cannot_write_comes_back_as_an_error() {
        // the same path a full disk takes: the write fails and the caller is
        // told, rather than the session pretending it was written
        let root = std::env::temp_dir().join(format!("shabaka-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let session = Session::at(&root, "test");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.join("sub"), std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        let result = session.write_text("sub/report.md", "body");
        assert!(result.is_err(), "writing into a read-only folder must fail loudly");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.join("sub"), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
