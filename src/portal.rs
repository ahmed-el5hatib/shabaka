//! The portal awareness test: a lookalike network with a page that asks for a
//! password, and a record of who reached it and who typed something into it.
//!
//! The submitted value is never read. The request body is drained straight to
//! the void as it arrives, so no password is kept in memory, in a log, or in
//! the session folder. What is recorded is the time, the device's address and
//! which of the two events happened, because that count is the finding.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Page,
    Submission,
}

impl Kind {
    pub fn label(&self) -> &'static str {
        match self {
            Kind::Page => "reached the page",
            Kind::Submission => "typed something and sent it",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub at: String,
    pub device: String,
    pub kind: Kind,
}

impl Hit {
    pub fn line(&self) -> String {
        format!("{}  {:<15}  {}", self.at, self.device, self.kind.label())
    }
}

/// How many devices reached the page, and how many sent something.
pub fn tally(hits: &[Hit]) -> (usize, usize) {
    let mut devices: Vec<&str> = hits.iter().map(|h| h.device.as_str()).collect();
    devices.sort();
    devices.dedup();
    let submissions = hits.iter().filter(|h| h.kind == Kind::Submission).count();
    (devices.len(), submissions)
}

pub fn page_html() -> &'static str {
    "<!doctype html><html><head><meta charset=\"utf-8\"><title>Sign in</title>\n\
<style>body{font-family:sans-serif;background:#0a1012;color:#ced6d6;display:flex;justify-content:center;padding-top:12vh}\n\
.box{background:#101a1c;border:1px solid #007a68;border-radius:10px;padding:28px;width:320px}\n\
h1{font-size:18px;margin:0 0 8px}p{color:#7a8686;font-size:13px;margin:0 0 18px}\n\
input{width:100%;padding:9px;margin:6px 0 14px;background:#0a1012;border:1px solid #007a68;color:#ced6d6;border-radius:6px}\n\
button{width:100%;padding:9px;background:#00d6b2;border:0;border-radius:6px;font-weight:bold}\n\
</style></head><body><div class=\"box\"><h1>Sign in to continue</h1>\n\
<p>This network needs you to sign in before it will let you through.</p>\n\
<form method=\"post\" action=\"/submit\"><input type=\"password\" name=\"p\" autocomplete=\"off\" placeholder=\"password\">\n\
<button type=\"submit\">Continue</button></form></div></body></html>\n"
}

pub fn thanks_html() -> &'static str {
    "<!doctype html><html><head><meta charset=\"utf-8\"><title>Signed in</title></head>\n\
<body style=\"font-family:sans-serif;background:#0a1012;color:#ced6d6;padding:12vh 20vw\">\n\
<h1>You are signed in</h1><p>You can close this page.</p></body></html>\n"
}

/// hostapd for the lookalike: the target's name, no key, so a device that
/// already trusts that name joins without noticing.
pub fn ap_config(ssid: &str, channel: u16, iface: &str) -> String {
    format!(
        "# written by shabaka for one awareness test: the lookalike is {ssid}\n\
interface={iface}\n\
driver=nl80211\n\
ssid={ssid}\n\
hw_mode={}\n\
channel={channel}\n\
auth_algs=1\n\
wpa=0\n",
        if channel <= 14 { 'g' } else { 'a' }
    )
}

/// The address other devices on the lookalike will use to reach the page.
pub fn local_ip() -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "get", "1.1.1.1"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let fields: Vec<&str> = text.split_whitespace().collect();
    fields
        .iter()
        .position(|f| *f == "src")
        .and_then(|at| fields.get(at + 1))
        .map(|ip| ip.to_string())
}

pub struct Portal {
    hits: Arc<Mutex<Vec<Hit>>>,
    stop: Arc<AtomicBool>,
    pub port: u16,
}

impl Portal {
    pub fn start(port: u16) -> Result<Portal, String> {
        let listener = TcpListener::bind(("0.0.0.0", port))
            .map_err(|e| format!("could not listen on port {port}: {e}"))?;
        let bound = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let hits: Arc<Mutex<Vec<Hit>>> = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let hits = Arc::clone(&hits);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, addr)) => {
                            let hits = Arc::clone(&hits);
                            thread::spawn(move || {
                                let _ = serve(stream, addr.ip().to_string(), hits);
                            });
                        }
                        Err(_) => thread::sleep(Duration::from_millis(120)),
                    }
                }
            });
        }
        Ok(Portal { hits, stop, port: bound })
    }

    pub fn hits(&self) -> Vec<Hit> {
        self.hits.lock().map(|h| h.clone()).unwrap_or_default()
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn record(hits: &Arc<Mutex<Vec<Hit>>>, device: &str, kind: Kind) {
    if let Ok(mut list) = hits.lock() {
        list.push(Hit {
            at: chrono::Local::now().format("%H:%M:%S").to_string(),
            device: device.to_string(),
            kind,
        });
    }
}

fn respond(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.0 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn serve(mut stream: TcpStream, device: String, hits: Arc<Mutex<Vec<Hit>>>) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut first = String::new();
    if reader.read_line(&mut first)? == 0 {
        return Ok(());
    }
    let mut content_length = 0u64;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if line.trim().is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            content_length = rest.trim().parse().unwrap_or(0);
        }
    }
    let method = first.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
    if method == "POST" {
        // the body is the one thing that must not survive this function: it
        // goes into the void in chunks, never into a String
        let mut sink = std::io::sink();
        let _ = std::io::copy(&mut reader.by_ref().take(content_length), &mut sink);
        record(&hits, &device, Kind::Submission);
        respond(&mut stream, thanks_html())
    } else {
        record(&hits, &device, Kind::Page);
        respond(&mut stream, page_html())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn the_page_asks_for_a_password_and_posts_it_away() {
        let page = page_html();
        assert!(page.contains("type=\"password\""));
        assert!(page.contains("method=\"post\""));
        assert!(page.contains("action=\"/submit\""));
        assert!(ap_config("Ahmed_Home", 6, "wlan0mon").contains("wpa=0"));
        assert!(ap_config("Office", 44, "wlan1mon").contains("hw_mode=a"));
    }

    #[test]
    fn a_get_records_a_page_and_a_post_records_a_submission_without_the_value() {
        let portal = Portal::start(0).unwrap();
        let addr: SocketAddr = format!("127.0.0.1:{}", portal.port).parse().unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut reply = String::new();
        let _ = stream.read_to_string(&mut reply);
        assert!(reply.contains("Sign in to continue"));

        let mut stream = TcpStream::connect(addr).unwrap();
        let body = "p=SuperSecret123";
        let request = format!(
            "POST /submit HTTP/1.0\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut reply = String::new();
        let _ = stream.read_to_string(&mut reply);
        assert!(reply.contains("You are signed in"));

        thread::sleep(Duration::from_millis(200));
        let hits = portal.hits();
        portal.stop();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].kind, Kind::Page);
        assert_eq!(hits[1].kind, Kind::Submission);
        assert_eq!(hits[1].device, "127.0.0.1");
        // the submitted value is nowhere in what was kept
        let kept = format!("{hits:?}");
        assert!(!kept.contains("SuperSecret"));
        assert!(!kept.contains("p="));
        let (devices, submissions) = tally(&hits);
        assert_eq!(devices, 1);
        assert_eq!(submissions, 1);
    }

    #[test]
    fn the_tally_counts_devices_and_submissions() {
        let hits = vec![
            Hit { at: "03:20:01".into(), device: "192.168.50.11".into(), kind: Kind::Page },
            Hit { at: "03:20:09".into(), device: "192.168.50.11".into(), kind: Kind::Submission },
            Hit { at: "03:21:02".into(), device: "192.168.50.12".into(), kind: Kind::Page },
        ];
        assert_eq!(tally(&hits), (2, 1));
        assert!(hits[0].line().contains("reached the page"));
    }
}
