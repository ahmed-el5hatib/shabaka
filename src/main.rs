//! shabaka - a guided TUI over the aircrack-ng toolchain.
//!
//! Scaffolding stage: the shell (banner, menu, preflight probe) is real; the
//! attack flow screens are not wired yet.

mod advice;
mod attacks;
mod auto;
mod audit;
mod baseline;
mod app;
mod capture;
mod cards;
mod clipboard;
mod devices;
mod engine;
mod help;
mod enterprise;
mod model;
mod parse;
mod passive;
mod paths;
mod plan;
mod portal;
mod safety;
mod session;
mod strategy;
mod tools;
mod update;
mod trouble;
mod wordlist;
mod probe;
mod ui;

use std::io;

use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

fn main() -> io::Result<()> {
    safety::install_panic_hook();
    let _ = safety::install_signals();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let probe = probe::Probe::run();

    if args.iter().any(|a| a == "--probe") {
        print!("{}", probe.as_text());
        return Ok(());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("shabaka {}", env!("CARGO_PKG_VERSION"));
        println!("el5hatib");
        println!("github.com/ahmed-el5hatib");
        return Ok(());
    }
    if args.iter().any(|a| a == "--update") {
        // Nothing is replaced until the checksum matches the published one.
        let mut said = |line: &str| println!("{line}");
        match update::run(&mut said) {
            Ok(note) => {
                println!("{note}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("shabaka {}", env!("CARGO_PKG_VERSION"));
        println!("el5hatib");
        println!("github.com/ahmed-el5hatib");
        println!();
        println!("usage: shabaka [--sim] [--probe] [--help]");
        println!("  --sim     walk the whole flow with no radio, every step marked simulated");
        println!("  --probe   print the environment report as plain text and exit");
        println!("  --audit   scan the LAN, diff against the stored baseline, write a report and exit");
        println!("  --selftest-panic    internal: monitor mode on, then a deliberate panic, to prove the restore");
        println!("  --selftest-signal   internal: monitor mode on, then wait for SIGTERM");
        println!("  --selftest-auto     internal: run the whole auto chain headless, then exit");
        println!("  --version print the version and exit");
        println!("  --update  check the latest release, verify its checksum, replace this binary");
        return Ok(());
    }

    if args.iter().any(|a| a == "--selftest-auto") {
        // The whole chain, headless, against the simulated engine: the test in
        // tests/process.rs runs this and reads what it leaves behind.
        let engine = engine::Engine::new(true);
        let session = session::Session::new("simulated")?;
        let mut app = app::App::new(probe, session, engine);
        app.iface = Some("wlan0".to_string());
        app.start_scan();
        for _ in 0..60 {
            app.tick();
            std::thread::sleep(std::time::Duration::from_millis(80));
            if !app.aps.is_empty() {
                break;
            }
        }
        if app.aps.is_empty() {
            eprintln!("selftest-auto: the scan found nothing");
            return Ok(());
        }
        app.auto_sel = 0;
        app.auto_start();
        // nothing is answered here: the chain has to reach the report on its own
        let mut prompted = false;
        for _ in 0..600 {
            app.tick();
            if app.auto_prompt {
                prompted = true;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            if !app.auto.running {
                break;
            }
        }
        println!(
            "selftest-auto running={} report={} monitor={} stop={} prompted={}",
            app.auto.running,
            !app.report_text.is_empty(),
            app.mon.is_some(),
            app.auto.stop.clone().unwrap_or_else(|| "-".to_string()),
            prompted
        );
        println!("selftest-auto steps: {:?}", app.auto.steps);

        // A second run in the same session. It has to start from zero: the
        // first run's handshakes, report, PMKID verdict and steps must not
        // carry over, or the chain hangs or reports the previous network.
        let before_handshakes = app.handshakes;
        let before_steps = app.auto.steps.len();
        app.mon = None;
        app.start_scan();
        for _ in 0..60 {
            app.tick();
            std::thread::sleep(std::time::Duration::from_millis(80));
            if !app.aps.is_empty() {
                break;
            }
        }
        app.auto_sel = 0;
        app.auto_start();
        let started_clean = app.handshakes == 0
            && app.report_text.is_empty()
            && !app.pmkid_verified
            && app.auto.steps.len() <= 2;
        for _ in 0..600 {
            app.tick();
            std::thread::sleep(std::time::Duration::from_millis(50));
            if !app.auto.running {
                break;
            }
        }
        println!(
            "selftest-rerun started_clean={} running={} report={} monitor={} stop={} handshakes_before={} steps_before={}",
            started_clean,
            app.auto.running,
            !app.report_text.is_empty(),
            app.mon.is_some(),
            app.auto.stop.clone().unwrap_or_else(|| "-".to_string()),
            before_handshakes,
            before_steps
        );
        app.shutdown();
        return Ok(());
    }

    if args.iter().any(|a| a == "--selftest-panic" || a == "--selftest-signal") {
        // Both of these exist so the restore path can be tested by killing the
        // process, which is the only way to know the panic hook and the signal
        // handler really run.
        let engine = engine::Engine::new(true);
        let session = session::Session::new("simulated")?;
        let mut app = app::App::new(probe, session, engine);
        app.iface = Some("wlan0".to_string());
        app.enable_monitor();
        if args.iter().any(|a| a == "--selftest-panic") {
            panic!("selftest: a deliberate panic with monitor mode on");
        }
        while !safety::terminate_requested() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        app.shutdown();
        println!("selftest: shutdown ran after the signal");
        return Ok(());
    }

    if args.iter().any(|a| a == "--audit") {
        let session = session::Session::new("audit")?;
        let arp = devices::arp_table();
        let found = devices::scan(arp);
        let fresh = baseline::snapshot(
            &found,
            &[],
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        );
        let changes = match baseline::load() {
            Some(old) => baseline::diff(&old, &fresh),
            None => vec!["first snapshot stored as the baseline".to_string()],
        };
        baseline::save(&fresh).ok();
        let mut body = String::from("# shabaka audit\n\n");
        body.push_str(&format!("- taken: {}\n", fresh.taken));
        body.push_str(&format!("- devices: {}\n\n", found.len()));
        for device in &found {
            body.push_str(&format!(
                "- {} {} {} ports {:?} {}\n",
                device.ip,
                device.mac,
                if device.hostname.is_empty() { "-" } else { &device.hostname },
                device.ports,
                if device.known { "known" } else { "STRANGER" }
            ));
        }
        body.push_str("\n## what changed\n\n");
        if changes.is_empty() {
            body.push_str("- nothing changed since the last snapshot\n");
        }
        for change in &changes {
            body.push_str(&format!("- {change}\n"));
        }
        let path = session.write_text("audit.md", &body)?;
        println!("{body}");
        println!("written to {}", path.display());
        return Ok(());
    }

    let simulated = args.iter().any(|a| a == "--sim") || std::env::var("SHABAKA_SIM").is_ok();
    let engine = engine::Engine::new(simulated);
    let session = match session::Session::new(if engine.simulated() { "simulated" } else { "real" }) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("could not create a session folder: {e}");
            return Err(e);
        }
    };
    let mut app = app::App::new(probe, session, engine);

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let result = run(&mut terminal, &mut app);
    app.shutdown();

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}

fn run<B: ratatui::backend::Backend>(terminal: &mut Terminal<B>, app: &mut app::App) -> io::Result<()> {
    loop {
        terminal.draw(|frame| ui::draw(frame, app))?;

        if event::poll(std::time::Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.handle_key(key.code, key.modifiers);
                }
            }
        }
        app.tick();

        if app.should_quit || safety::terminate_requested() {
            return Ok(());
        }
    }
}
