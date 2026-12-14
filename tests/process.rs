//! The two exits that cannot be tested from inside the process: a panic and a
//! SIGTERM. Both have to leave the adapter in managed mode, and the only way to
//! know is to kill a real process and read the session log it left behind.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn home() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "shabaka-test-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_shabaka")
}

/// Every line of every session log under this HOME, joined.
fn session_log(home: &Path) -> String {
    let root = home.join(".local/share/shabaka/sessions");
    let mut out = String::new();
    let Ok(entries) = fs::read_dir(&root) else { return out };
    for entry in entries.flatten() {
        let path = entry.path().join("session.jsonl");
        if let Ok(text) = fs::read_to_string(path) {
            out.push_str(&text);
        }
    }
    out
}

#[test]
fn a_panic_still_hands_the_adapter_back() {
    let home = home();
    let output = Command::new(binary())
        .args(["--selftest-panic"])
        .env("HOME", &home)
        .env("SHABAKA_SIM", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("could not start the binary");
    let code = output.status.code();
    assert_eq!(code, Some(101), "the run was supposed to panic");

    let log = session_log(&home);
    assert!(
        log.contains("\"step\":\"restore\""),
        "a panic left no restore line in the session log: {log}"
    );
    assert!(
        log.contains("(simulated) airmon-ng stop wlan0mon"),
        "the panic hook did not run the restore plan: {log}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn sigterm_hands_the_adapter_back() {
    let home = home();
    let mut child = Command::new(binary())
        .args(["--selftest-signal"])
        .env("HOME", &home)
        .env("SHABAKA_SIM", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("could not start the binary");

    // give it time to put the card in monitor mode and start waiting
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) {
        if session_log(&home).contains("monitor interface wlan0mon") {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("could not send SIGTERM");
    assert!(killed.success());
    let status = child.wait().expect("the child did not exit");
    assert_eq!(status.code(), Some(0), "SIGTERM should exit cleanly through the shutdown");

    let log = session_log(&home);
    assert!(
        log.contains("(simulated) airmon-ng stop wlan0mon"),
        "SIGTERM left the adapter in monitor mode: {log}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn the_auto_chain_runs_to_a_report_and_restores_the_adapter() {
    let home = home();
    let output = Command::new(binary())
        .args(["--selftest-auto"])
        .env("HOME", &home)
        .env("SHABAKA_SIM", "1")
        .output()
        .expect("could not start the binary");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(output.status.success(), "the auto run did not exit cleanly: {stdout}");
    assert!(
        stdout.contains("report=true"),
        "the chain did not end in a report: {stdout}"
    );
    assert!(
        stdout.contains("monitor=false"),
        "the chain left the adapter in monitor mode: {stdout}"
    );
    assert!(
        stdout.contains("stop=-"),
        "the chain stopped early: {stdout}"
    );
    assert!(
        stdout.contains("prompted=false"),
        "the chain asked something after the run started: {stdout}"
    );

    let log = session_log(&home);
    assert!(log.contains("\"step\":\"auto\""), "the run was not logged as an auto run: {log}");
    assert!(
        log.contains("finished: adapter restored"),
        "the chain did not record the restore: {log}"
    );

    // a second run in the same session has to start from zero
    assert!(
        stdout.contains("selftest-rerun started_clean=true"),
        "the second run inherited the first run's state: {stdout}"
    );
    assert!(
        stdout.contains("selftest-rerun started_clean=true running=false report=true monitor=false"),
        "the second run did not finish with a report and the adapter back: {stdout}"
    );
    let _ = fs::remove_dir_all(&home);
}
