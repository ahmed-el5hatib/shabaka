//! Self-update: ask GitHub for the latest release, download the tarball,
//! verify it against the published checksum, and replace the running binary.
//!
//! Nothing is replaced until the checksum matches: the new binary is written
//! beside the old one, so the rename that installs it is one atomic step and a
//! failure anywhere before it leaves the old binary exactly as it was.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const REPO: &str = "ahmed-el5hatib/shabaka";
const API: &str = "https://api.github.com/repos/ahmed-el5hatib/shabaka/releases/latest";

/// The release as GitHub describes it, reduced to what an update needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub tarball: String,
    pub checksum: String,
}

/// Reads the release JSON. The tarball is the asset whose name ends with
/// `-x86_64-linux.tar.gz`, and its checksum is the asset with `.sha256`
/// appended, so a renamed release still updates.
pub fn parse_release(json: &str) -> Option<Release> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let tag = value.get("tag_name")?.as_str()?.to_string();
    let assets = value.get("assets")?.as_array()?;
    let mut tarball = None;
    let mut checksum = None;
    for asset in assets {
        let name = asset.get("name").and_then(|n| n.as_str()).unwrap_or("");
        let url = asset
            .get("browser_download_url")
            .and_then(|u| u.as_str())
            .unwrap_or("")
            .to_string();
        if name.ends_with("-x86_64-linux.tar.gz") {
            tarball = Some(url);
        } else if name.ends_with("-x86_64-linux.tar.gz.sha256") {
            checksum = Some(url);
        }
    }
    Some(Release { tag, tarball: tarball?, checksum: checksum? })
}

fn version_parts(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches('v')
        .split('.')
        .map(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>())
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

/// True when `latest` is a later version than `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    let a = version_parts(latest);
    let b = version_parts(current);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

/// The published checksum line is "<hex>  <filename>"; the hex is what matters.
pub fn checksum_of(text: &str) -> Option<String> {
    text.split_whitespace()
        .next()
        .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|h| h.to_ascii_lowercase())
}

/// Refuses on any difference, and says both values so a wrong download is
/// obvious rather than mysterious.
pub fn verify(expected: &str, actual: &str) -> Result<(), String> {
    if expected.eq_ignore_ascii_case(actual) {
        Ok(())
    } else {
        Err(format!(
            "the download does not match the published checksum, so nothing was replaced: published {expected}, downloaded {actual}"
        ))
    }
}

/// The new binary is written here first: same directory as the running binary,
/// so installing it is a rename on one filesystem and never a partial write.
pub fn staging_path(exe: &Path) -> PathBuf {
    let dir = exe.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!(".shabaka-update-{}", std::process::id()))
}

/// Writes the new binary beside the old one and renames it into place.
pub fn install(exe: &Path, new_binary: &Path) -> Result<(), String> {
    let staging = staging_path(exe);
    fs::copy(new_binary, &staging)
        .map_err(|e| format!("could not write {}: {e}", staging.display()))?;
    let mut perms = fs::metadata(&staging)
        .map_err(|e| format!("could not read {}: {e}", staging.display()))?
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&staging, perms)
        .map_err(|e| format!("could not make {} runnable: {e}", staging.display()))?;
    // the one step that changes anything for the user
    if let Err(e) = fs::rename(&staging, exe) {
        let _ = fs::remove_file(&staging);
        return Err(format!("could not replace {}: {e}", exe.display()));
    }
    Ok(())
}

/// Whether the running binary's directory can be written without sudo, and the
/// sentence to show when it cannot.
pub fn writable_note(exe: &Path) -> Option<String> {
    let dir = exe.parent()?;
    let probe = dir.join(format!(".shabaka-write-test-{}", std::process::id()));
    match fs::write(&probe, b"") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            None
        }
        Err(_) => Some(format!(
            "{} is not writable by this user, so the update needs sudo: run sudo {} --update",
            dir.display(),
            exe.display()
        )),
    }
}

fn run_capture(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("could not run {program}: {e}"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        let tail: String = text.lines().rev().take(3).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ");
        return Err(format!("{program} failed: {tail}"));
    }
    Ok(text)
}

/// Checks, downloads, verifies and installs. Returns the sentence to show.
pub fn run(progress: &mut dyn FnMut(&str)) -> Result<String, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    progress(&format!("checking {} for a newer release than {current}", REPO));
    let json = run_capture("curl", &["-fsSL", API])?;
    let release = parse_release(&json)
        .ok_or_else(|| "the release list came back in a shape this build does not understand, so nothing was downloaded".to_string())?;
    if !is_newer(&release.tag, &current) {
        return Ok(format!("already up to date: {current} is the latest release"));
    }
    let exe = std::env::current_exe()
        .map_err(|e| format!("could not find the running binary: {e}"))?;
    if let Some(note) = writable_note(&exe) {
        return Err(note);
    }
    let folder = std::env::temp_dir().join(format!("shabaka-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).map_err(|e| format!("could not make {}: {e}", folder.display()))?;
    let tarball = folder.join("release.tar.gz");
    progress(&format!("downloading {}", release.tag));
    run_capture("curl", &["-fsSL", "-o", &tarball.display().to_string(), &release.tarball])?;
    let published = run_capture("curl", &["-fsSL", &release.checksum])?;
    let expected = checksum_of(&published)
        .ok_or_else(|| "the published checksum file does not hold a sha256, so nothing was replaced".to_string())?;
    let actual = run_capture("sha256sum", &[&tarball.display().to_string()])?;
    let actual = checksum_of(&actual)
        .ok_or_else(|| "could not read the checksum of the download".to_string())?;
    verify(&expected, &actual)?;
    progress("checksum matches the published one");
    let extract = folder.join("x");
    fs::create_dir_all(&extract).map_err(|e| e.to_string())?;
    run_capture("tar", &["-xzf", &tarball.display().to_string(), "-C", &extract.display().to_string()])?;
    let mut found: Option<PathBuf> = None;
    if let Ok(entries) = fs::read_dir(&extract) {
        for entry in entries.flatten() {
            let candidate = entry.path().join("shabaka");
            if candidate.is_file() {
                found = Some(candidate);
            }
        }
    }
    let new_binary = found.ok_or_else(|| "the tarball did not contain a shabaka binary, so nothing was replaced".to_string())?;
    install(&exe, &new_binary)?;
    let _ = fs::remove_dir_all(&folder);
    Ok(format!(
        "updated from {current} to {}: the next start runs the new build",
        release.tag.trim_start_matches('v')
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = r#"{
      "tag_name": "v0.3.0",
      "assets": [
        {"name": "shabaka-0.3.0-x86_64-linux.tar.gz", "browser_download_url": "https://example.test/shabaka-0.3.0-x86_64-linux.tar.gz"},
        {"name": "shabaka-0.3.0-x86_64-linux.tar.gz.sha256", "browser_download_url": "https://example.test/shabaka-0.3.0-x86_64-linux.tar.gz.sha256"}
      ]
    }"#;

    #[test]
    fn the_release_names_its_tarball_and_its_checksum() {
        let release = parse_release(JSON).expect("the release must parse");
        assert_eq!(release.tag, "v0.3.0");
        assert!(release.tarball.ends_with("shabaka-0.3.0-x86_64-linux.tar.gz"));
        assert!(release.checksum.ends_with(".sha256"));
    }

    #[test]
    fn a_release_without_a_checksum_asset_is_not_usable() {
        let json = r#"{"tag_name":"v0.3.0","assets":[{"name":"shabaka-0.3.0-x86_64-linux.tar.gz","browser_download_url":"u"}]}"#;
        assert!(parse_release(json).is_none(), "no checksum means no verified download");
    }

    #[test]
    fn only_a_later_version_counts_as_an_update() {
        assert!(is_newer("v0.3.0", "0.2.0"));
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(!is_newer("v0.2.0", "0.2.0"));
        assert!(!is_newer("v0.1.9", "0.2.0"));
    }

    #[test]
    fn a_checksum_that_does_not_match_refuses_and_says_both_values() {
        let published = "fa258c1b7eb945da374b8bf557d72d034991f124f88b6143f50c649bbeee129b";
        let other = "0000000000000000000000000000000000000000000000000000000000000000";
        let err = verify(published, other).expect_err("a different checksum must be refused");
        assert!(err.contains("nothing was replaced"));
        assert!(err.contains(published));
        assert!(err.contains(other));
        assert!(verify(published, &published.to_uppercase()).is_ok());
    }

    #[test]
    fn the_checksum_file_is_read_as_a_sha256_line() {
        let line = "fa258c1b7eb945da374b8bf557d72d034991f124f88b6143f50c649bbeee129b  shabaka-0.2.0-x86_64-linux.tar.gz\n";
        assert_eq!(
            checksum_of(line).as_deref(),
            Some("fa258c1b7eb945da374b8bf557d72d034991f124f88b6143f50c649bbeee129b")
        );
        assert!(checksum_of("not a checksum").is_none());
    }

    #[test]
    fn the_new_binary_is_staged_beside_the_old_one_so_the_swap_is_a_rename() {
        let exe = Path::new("/home/ahmed/.local/bin/shabaka");
        let staging = staging_path(exe);
        assert_eq!(staging.parent(), exe.parent(), "same directory, same filesystem");
        assert!(staging.file_name().unwrap().to_string_lossy().starts_with(".shabaka-update-"));
    }

    #[test]
    fn installing_replaces_the_binary_and_leaves_no_staging_file_behind() {
        let dir = std::env::temp_dir().join(format!("shabaka-install-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("shabaka");
        let new = dir.join("new-binary");
        fs::write(&exe, b"old build").unwrap();
        fs::write(&new, b"new build").unwrap();
        install(&exe, &new).expect("the swap must succeed");
        assert_eq!(fs::read(&exe).unwrap(), b"new build");
        let mode = fs::metadata(&exe).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "the replaced binary has to stay runnable");
        let staging = staging_path(&exe);
        assert!(!staging.exists(), "no half-written file may be left beside it");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_directory_the_user_cannot_write_says_the_update_needs_sudo() {
        let note = writable_note(Path::new("/proc/shabaka"));
        let note = note.expect("an unwritable directory must be reported");
        assert!(note.contains("sudo"), "it has to say what to run: {note}");
        assert!(note.contains("--update"));
        assert!(writable_note(Path::new("/tmp/shabaka-writable-check")).is_none());
    }
}
