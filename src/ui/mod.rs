//! Drawing. One function per screen; the state lives in `app`.

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::app::{App, Screen, MENU};
use crate::attacks::{Severity, Wpa3Mode};
use crate::probe::Probe;
use crate::wordlist;

pub const ACCENT: Color = Color::Rgb(0, 214, 178);
pub const ACCENT_DIM: Color = Color::Rgb(0, 122, 104);
pub const INK: Color = Color::Rgb(206, 214, 214);
pub const DIM: Color = Color::Rgb(122, 134, 134);
pub const BAD: Color = Color::Rgb(226, 96, 88);
pub const WARN: Color = Color::Rgb(226, 184, 84);
pub const BG: Color = Color::Rgb(10, 16, 18);

const BANNER: [&str; 7] = [
    "",
    "",
    "███████ █     █  █████  ██████   █████  █    █  █████ ",
    "█       █     █ █     █ █     █ █     █ █   █  █     █",
    "███████ ███████ ███████ ██████  ███████ ████   ███████",
    "      █ █     █ █     █ █     █ █     █ █   █  █     █",
    "███████ █     █ █     █ ██████  █     █ █    █ █     █",
];

const SHADE: [Color; 7] = [
    BG,
    BG,
    Color::Rgb(0, 150, 128),
    Color::Rgb(0, 178, 150),
    Color::Rgb(0, 214, 178),
    Color::Rgb(0, 178, 150),
    Color::Rgb(0, 150, 128),
];

pub fn draw(frame: &mut Frame, app: &mut App) {
    paint(frame);
    let area = frame.area();
    let rows = frame_rows(area);

    draw_banner(frame, rows[0]);
    draw_subtitle(frame, rows[1], app);

    match app.screen {
        Screen::Menu => draw_menu(frame, rows[2], app),
        Screen::Preflight => draw_preflight(frame, rows[2], app),
        Screen::Adapters => draw_adapters(frame, rows[2], app),
        Screen::Monitor => draw_monitor(frame, rows[2], app),
        Screen::Scan => draw_scan(frame, rows[2], app),
        Screen::Target => draw_target(frame, rows[2], app),
        Screen::Capture => draw_capture(frame, rows[2], app),
        Screen::Deauth => draw_deauth(frame, rows[2], app),
        Screen::Pmkid => draw_pmkid(frame, rows[2], app),
        Screen::Wps => draw_wps(frame, rows[2], app),
        Screen::Auto => draw_auto(frame, rows[2], app),
        Screen::Wpa3 => draw_wpa3(frame, rows[2], app),
        Screen::Wep => draw_wep(frame, rows[2], app),
        Screen::Enterprise => draw_enterprise(frame, rows[2], app),
        Screen::Rogue => draw_rogue(frame, rows[2], app),
        Screen::Portal => draw_portal(frame, rows[2], app),
        Screen::Wordlist => draw_wordlist(frame, rows[2], app),
        Screen::Builder => draw_builder(frame, rows[2], app),
        Screen::Tools => draw_tools(frame, rows[2], app),
        Screen::Devices => draw_devices(frame, rows[2], app),
        Screen::Coverage => draw_coverage(frame, rows[2], app),
        Screen::Report => draw_report(frame, rows[2], app),
        Screen::Cards => draw_cards(frame, rows[2], app),
        Screen::Settings => draw_settings(frame, rows[2], app),
        Screen::Paths => draw_paths(frame, rows[2], app),
    }

    draw_status(frame, rows[3], app);

    if app.help_open {
        draw_help(frame, area, app);
    }
}

/// The last `max` steps, each said once. The chain and the app both push the
/// same line in places, so the panel used to show the same line twice, one on
/// top of the other.
fn visible_steps(steps: &[String], max: usize) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for step in steps.iter().rev() {
        if kept.iter().any(|k| k == step) {
            continue;
        }
        kept.push(step.clone());
        if kept.len() == max {
            break;
        }
    }
    kept.reverse();
    kept
}

/// The four bands of the screen: banner, subtitle, the screen itself, status.
///
/// A terminal shorter than the sum of the fixed bands used to make the layout
/// hand out overlapping rects, which is how header and status text ended up
/// drawn on top of the panel. The banner gives up its rows first, then the
/// subtitle, so every band stays inside the terminal and none of them overlap.
fn frame_rows(area: Rect) -> Vec<Rect> {
    let banner = 7.min(area.height.saturating_sub(1));
    let left = area.height.saturating_sub(banner);
    let subtitle = 3.min(left.saturating_sub(1));
    let left = left.saturating_sub(subtitle);
    let status = 1.min(left);
    let middle = left.saturating_sub(status);
    Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(banner),
            Constraint::Length(subtitle),
            Constraint::Length(middle),
            Constraint::Length(status),
        ])
        .split(area)
        .to_vec()
}

/// Every draw starts from a clean frame. The background block only sets the
/// style of its cells and leaves whatever symbols were already there, so text
/// from the previous frame stayed visible underneath the new one: that is the
/// garbled screen, with header and status text drawn over the panel and old
/// progress lines showing through.
fn paint(frame: &mut Frame) {
    let area = frame.area();
    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::new().bg(BG)), area);
}

fn draw_help(frame: &mut Frame, area: Rect, app: &App) {
    let own = crate::help::keys(app.screen);
    let rest = crate::help::common(app.screen);
    let rows = own.len() + rest.len() + 2;
    let width = 66.min(area.width);
    let height = (rows as u16 + 2).min(area.height);
    let popup = Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    };
    let mut lines: Vec<Line> = Vec::new();
    for (key, what) in own {
        lines.push(Line::from(vec![
            Span::styled(format!("  {:<11}", key), Style::new().fg(ACCENT)),
            Span::styled(*what, Style::new().fg(INK)),
        ]));
    }
    lines.push(Line::from(""));
    for (key, what) in rest {
        lines.push(Line::from(vec![
            Span::styled(format!("  {:<11}", key), Style::new().fg(ACCENT_DIM)),
            Span::styled(*what, Style::new().fg(DIM)),
        ]));
    }
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel(" keys on this screen "))
            .wrap(Wrap { trim: false })
            .style(Style::new().bg(BG)),
        popup,
    );
}

fn draw_banner(frame: &mut Frame, area: Rect) {
    let lines: Vec<Line> = BANNER
        .iter()
        .enumerate()
        .map(|(i, row)| Line::from(Span::styled(*row, Style::new().fg(SHADE[i]))))
        .collect();
    frame.render_widget(Paragraph::new(lines).alignment(Alignment::Center), area);
}

fn draw_subtitle(frame: &mut Frame, area: Rect, app: &App) {
    let suite = app.probe.suite_present();
    let line = Line::from(vec![
        Span::styled("wifi audit", Style::new().fg(INK).add_modifier(Modifier::BOLD)),
        Span::styled("  ·  ", Style::new().fg(ACCENT_DIM)),
        Span::styled("a guided run over aircrack-ng", Style::new().fg(DIM)),
        Span::styled("  ·  ", Style::new().fg(ACCENT_DIM)),
        Span::styled(
            if app.simulated() {
                "demo".to_string()
            } else if suite {
                "toolchain ready".to_string()
            } else {
                "toolchain not installed".to_string()
            },
            Style::new().fg(if app.simulated() {
                WARN
            } else if suite {
                ACCENT
            } else {
                WARN
            }),
        ),
    ]);
    let credit = Line::from(vec![
        Span::styled("el5hatib", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)),
        Span::styled("   ·   ", Style::new().fg(ACCENT_DIM)),
        Span::styled("github.com/ahmed-el5hatib", Style::new().fg(DIM)),
        // the build he is running, on every screen: the first thing anyone
        // asks when a run misbehaves
        Span::styled("   ·   ", Style::new().fg(ACCENT_DIM)),
        Span::styled(
            format!("v{}", env!("CARGO_PKG_VERSION")),
            Style::new().fg(INK).add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(vec![line, credit, Line::from("")]).alignment(Alignment::Center),
        area,
    );
}

fn draw_menu(frame: &mut Frame, area: Rect, app: &mut App) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
        .split(area);

    let items: Vec<ListItem> = MENU
        .iter()
        .map(|entry| {
            ListItem::new(Line::from(vec![
                Span::styled(format!("{} ", entry.key), Style::new().fg(ACCENT_DIM)),
                Span::styled("● ", Style::new().fg(ACCENT)),
                Span::styled(format!("{:<13}", entry.label), Style::new().fg(INK)),
                Span::styled(entry.note, Style::new().fg(DIM)),
            ]))
        })
        .collect();

    let list = List::new(items)
        .block(panel(" run "))
        .highlight_style(
            Style::new().bg(ACCENT_DIM).fg(Color::Rgb(240, 255, 250)).add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▌");
    frame.render_stateful_widget(list, inset(cols[0]), &mut app.menu);

    draw_env_panel(frame, inset(cols[1]), &app.probe);
}

fn draw_env_panel(frame: &mut Frame, area: Rect, probe: &Probe) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled("this machine", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))));
    if probe.adapters.is_empty() {
        lines.push(Line::from(Span::styled("  no wireless adapter", Style::new().fg(BAD))));
    } else {
        for a in &probe.adapters {
            lines.push(Line::from(Span::styled(format!("  {}", a.name), Style::new().fg(INK))));
            lines.push(Line::from(Span::styled(
                format!("    {}", a.monitor.label()),
                Style::new().fg(status_color(a.monitor.ok())),
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("toolchain", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))));
    for t in &probe.tools {
        let (mark, color) = if t.present { ("found", ACCENT) } else { ("missing", BAD) };
        lines.push(Line::from(vec![
            Span::styled(format!("  {:<12}", t.name), Style::new().fg(INK)),
            Span::styled(mark, Style::new().fg(color)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("privileges", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))));
    lines.push(Line::from(Span::styled(
        format!(
            "  {}",
            if probe.root { "root".to_string() } else { format!("not root, capeff 0x{:x}", probe.capabilities) }
        ),
        Style::new().fg(if probe.root { ACCENT } else { WARN }),
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("session  {}", app_dir_short(probe)),
        Style::new().fg(DIM),
    )));

    frame
        .render_widget(Paragraph::new(lines).block(panel(" environment ")).wrap(Wrap { trim: false }), inset(area));
}

fn app_dir_short(_probe: &Probe) -> String {
    "~/.local/share/shabaka/sessions".to_string()
}

fn draw_preflight(frame: &mut Frame, area: Rect, app: &App) {
    let probe = &app.probe;
    let mut lines: Vec<Line> = Vec::new();
    let adapter_ok = !probe.adapters.is_empty();
    lines.push(check(
        adapter_ok,
        "wireless adapter".into(),
        if adapter_ok { format!("{} found", probe.adapters.len()) } else { "none on this machine".into() },
    ));
    for a in &probe.adapters {
        lines.push(Line::from(Span::styled(
            format!("        {}  driver {}", a.name, a.driver.clone().unwrap_or_else(|| "unknown".into())),
            Style::new().fg(DIM),
        )));
        let ok = a.monitor.ok();
        lines.push(check(
            ok.unwrap_or(false),
            format!("        {}", a.monitor.label()),
            if ok.is_none() { "cannot be read here".into() } else { String::new() },
        ));
    }
    let suite = probe.suite_present();
    lines.push(check(
        suite,
        "aircrack-ng toolchain".into(),
        if suite { "airmon-ng, airodump-ng, aireplay-ng, aircrack-ng".into() } else { format!("{} of {} tools missing", probe.missing_count(), probe.tools.len()) },
    ));
    lines.push(check(
        probe.root,
        "privileges".into(),
        if probe.root { "root".into() } else { format!("not root, capeff 0x{:x}", probe.capabilities) },
    ));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("what this means", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))));
    if probe.notes.is_empty() {
        lines.push(Line::from(Span::styled("  nothing in the way of a run.", Style::new().fg(INK))));
    }
    for note in &probe.notes {
        lines.push(Line::from(Span::styled(format!("  - {note}"), Style::new().fg(WARN))));
    }
    lines.push(Line::from(""));
    if !app.probe.suite_present() {
        lines.push(Line::from(Span::styled(
            "  some tools are missing: press o, then i, to install everything missing in one go",
            Style::new().fg(WARN),
        )));
    }
    lines.push(hint("esc  back to the menu"));
    frame.render_widget(Paragraph::new(lines).block(panel(" preflight ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_adapters(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines = Vec::new();
    if app.probe.adapters.is_empty() {
        lines.push(Line::from(Span::styled("no wireless adapter on this machine.", Style::new().fg(BAD))));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "plug one in, or run with --sim to walk the flow without a radio.",
            Style::new().fg(DIM),
        )));
    } else {
        for (i, adapter) in app.probe.adapters.iter().enumerate() {
            let chosen = app.iface.as_deref() == Some(adapter.name.as_str());
            let cursor = if i == app.adapter_sel { "▌" } else { " " };
            lines.push(Line::from(vec![
                Span::styled(cursor, Style::new().fg(ACCENT)),
                Span::styled(format!(" {:<10}", adapter.name), Style::new().fg(INK).add_modifier(Modifier::BOLD)),
                Span::styled(
                    format!("driver {:<12}", adapter.driver.clone().unwrap_or_else(|| "unknown".into())),
                    Style::new().fg(DIM),
                ),
                Span::styled(
                    adapter.monitor.label(),
                    Style::new().fg(status_color(adapter.monitor.ok())),
                ),
                Span::styled(if chosen { "   selected" } else { "" }, Style::new().fg(ACCENT)),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(hint("↑↓ move   enter select   esc back"));
    }
    frame.render_widget(Paragraph::new(lines).block(panel(" adapters ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_monitor(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines = Vec::new();
    lines.push(kv("adapter", app.iface.clone().unwrap_or_else(|| "-".into()), INK));
    lines.push(kv(
        "monitor interface",
        app.mon.clone().unwrap_or_else(|| "not enabled".into()),
        if app.mon.is_some() { ACCENT } else { DIM },
    ));
    lines.push(kv(
        "network manager",
        if app.nm_released { "released the adapter".into() } else { "untouched".into() },
        DIM,
    ));
    let managers = crate::probe::managers();
    lines.push(kv(
        "holding the card",
        if managers.is_empty() { "nothing detected".to_string() } else { managers.join(", ") },
        if managers.is_empty() { DIM } else { WARN },
    ));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "the adapter is put back to managed mode on exit, on Ctrl+C, and on a panic.",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(Span::styled(
        "a pulled adapter or a SIGKILL cannot be caught; the report says what was restored.",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(""));
    lines.push(hint(if app.mon.is_some() { "enter  restore managed mode   esc back" } else { "enter  enable monitor mode   esc back" }));
    frame.render_widget(Paragraph::new(lines).block(panel(" monitor mode ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_scan(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(4)])
        .split(inset(area));

    let header = Row::new(vec!["ssid", "bssid", "ch", "band", "encryption", "signal", "clients"])
        .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .aps
        .iter()
        .map(|ap| {
            Row::new(vec![
                Cell::from(if ap.ssid.is_empty() { "<hidden>".to_string() } else { ap.ssid.clone() }),
                Cell::from(ap.bssid.clone()),
                Cell::from(ap.channel.to_string()),
                Cell::from(ap.band().label().to_string()),
                Cell::from(ap.encryption()),
                Cell::from(format!("{} dBm", ap.signal)),
                Cell::from(ap.clients.to_string()),
            ])
            .style(Style::new().fg(INK))
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Length(18),
            Constraint::Length(3),
            Constraint::Length(4),
            Constraint::Length(22),
            Constraint::Length(8),
            Constraint::Length(7),
        ],
    )
    .header(header)
    .column_spacing(1)
    .block(panel(" scan "));
    frame.render_widget(table, chunks[0]);

    let mut footer = Vec::new();
    if app.aps.is_empty() {
        footer.push(Line::from(Span::styled(
            if app.scanning { "scanning..." } else { "enter to start a scan" },
            Style::new().fg(DIM),
        )));
    }
    for note in app.twins.iter().take(1) {
        footer.push(Line::from(Span::styled(format!("  evil twin? {note}"), Style::new().fg(BAD))));
    }
    if !app.signal_history.is_empty() {
        footer.push(Line::from(vec![
            Span::styled("  signal ", Style::new().fg(DIM)),
            Span::styled(sparkline(&app.signal_history), Style::new().fg(ACCENT)),
        ]));
    }
    footer.push(hint(if app.scanning { "enter stop   esc back" } else { "enter start   esc back" }));
    frame.render_widget(Paragraph::new(footer).wrap(Wrap { trim: false }), chunks[1]);
}

fn draw_target(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(5)])
        .split(inset(area));

    let header = Row::new(vec!["", "ssid", "bssid", "ch", "encryption", "pmf"])
        .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .aps
        .iter()
        .map(|ap| {
            let chosen = app.target.as_ref().map(|t| t.bssid == ap.bssid).unwrap_or(false);
            Row::new(vec![
                Cell::from(if chosen { "▌" } else { " " }),
                Cell::from(if ap.ssid.is_empty() { "<hidden>".to_string() } else { ap.ssid.clone() }),
                Cell::from(ap.bssid.clone()),
                Cell::from(ap.channel.to_string()),
                Cell::from(ap.encryption()),
                Cell::from(ap.pmf.label().replace("802.11w ", "")),
            ])
            .style(if chosen { Style::new().fg(Color::Rgb(240, 255, 250)).bg(ACCENT_DIM) } else { Style::new().fg(INK) })
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(1),
            Constraint::Length(20),
            Constraint::Length(18),
            Constraint::Length(3),
            Constraint::Length(22),
            Constraint::Length(18),
        ],
    )
    .header(header)
    .column_spacing(1)
    .block(panel(" target "));
    frame.render_widget(table, chunks[0]);

    let mut lines = Vec::new();
    match &app.target {
        Some(t) => {
            lines.push(Line::from(vec![
                Span::styled("locked: ", Style::new().fg(DIM)),
                Span::styled(format!("{} on channel {}", t.ssid, t.channel), Style::new().fg(ACCENT)),
            ]));
        }
        None => lines.push(Line::from(Span::styled("no target yet", Style::new().fg(DIM)))),
    }
    for note in app.twins.iter().take(1) {
        lines.push(Line::from(Span::styled(format!("  evil twin? {note}"), Style::new().fg(BAD))));
    }
    lines.push(hint("↑↓ move   enter lock the channel   esc back"));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[1]);
}

fn draw_capture(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(11), Constraint::Min(3)])
        .split(inset(area));

    let run = &app.run;
    let mut lines = Vec::new();
    match &app.target {
        Some(t) => {
            lines.push(kv("target", format!("{}  {}", t.ssid, t.bssid), INK));
            lines.push(kv("channel", format!("{} locked ({})", t.channel, t.band().label()), INK));
            lines.push(kv("encryption", t.encryption(), INK));
        }
        None => lines.push(Line::from(Span::styled("no target: pick one first", Style::new().fg(BAD)))),
    }
    lines.push(kv(
        "pmf",
        run.pmf.label().to_string(),
        if run.pmf.deauth_works() { ACCENT } else { WARN },
    ));
    lines.push(kv("client", run.client.clone().unwrap_or_else(|| "none visible".into()), INK));
    lines.push(kv(
        "strategy",
        format!("{} frames per round, {} round(s) of {}", run.frames, run.max_rounds, run.rounds),
        INK,
    ));
    lines.push(kv("phase", run.phase.label().to_string(), if app.capturing { ACCENT } else { DIM }));
    lines.push(kv(
        "frames seen",
        format!("{} packets, {} handshake(s)", app.packets, app.handshakes),
        INK,
    ));
    lines.push(kv(
        "verified",
        match &run.verify {
            Some(v) => v.summary(),
            None => "not checked yet".to_string(),
        },
        match &run.verify {
            Some(v) if v.complete() => ACCENT,
            Some(_) => BAD,
            None => DIM,
        },
    ));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(run.path.to_string(), Style::new().fg(WARN))));
    frame.render_widget(Paragraph::new(lines).block(panel(" handshake ")).wrap(Wrap { trim: false }), chunks[0]);

    let mut footer = Vec::new();
    if let Some(job) = &app.deauth_job {
        for line in job.tail(2) {
            footer.push(Line::from(Span::styled(line, Style::new().fg(DIM))));
        }
    }
    if let Some(note) = &app.deauth_note {
        footer.push(Line::from(Span::styled(note.clone(), Style::new().fg(DIM))));
    }
    footer.push(hint(if app.capturing {
        "enter stop   esc back"
    } else {
        "enter start the strategy   esc back"
    }));
    frame.render_widget(Paragraph::new(footer), chunks[1]);
}

fn draw_deauth(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(9), Constraint::Min(3)])
        .split(inset(area));

    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "this sends frames at one network. pick it from the list; nothing carries over.",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(""));
    match app.aps.get(app.deauth_sel) {
        Some(ap) => {
            lines.push(kv("network", if ap.ssid.is_empty() { "<hidden>".to_string() } else { ap.ssid.clone() }, ACCENT));
            lines.push(kv("bssid", ap.bssid.clone(), INK));
            lines.push(kv("channel", format!("{} ({})", ap.channel, ap.band().label()), INK));
            lines.push(kv("encryption", ap.encryption(), INK));
            lines.push(kv("frames", app.deauth_frames.to_string(), INK));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("↑↓ picks the network   enter confirms and sends   esc backs out ({}/{})", app.deauth_sel + 1, app.aps.len()),
                Style::new().fg(DIM),
            )));
        }
        None => lines.push(Line::from(Span::styled(
            "no networks scanned yet: run the scan first",
            Style::new().fg(BAD),
        ))),
    }
    frame.render_widget(Paragraph::new(lines).block(panel(" deauth ")).wrap(Wrap { trim: false }), chunks[0]);

    let mut footer = Vec::new();
    if let Some(note) = &app.deauth_note {
        footer.push(Line::from(Span::styled(note.clone(), Style::new().fg(INK))));
    }
    if let Some(job) = &app.deauth_job {
        for line in job.tail(2) {
            footer.push(Line::from(Span::styled(line, Style::new().fg(DIM))));
        }
    }
    footer.push(hint("+/- frames   enter send   esc back"));
    frame.render_widget(Paragraph::new(footer), chunks[1]);
}

fn draw_pmkid(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "PMKID needs no client: it is the path when PMF is on and deauth is ignored.",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(""));
    lines.push(kv(
        "state",
        if app.pmkid_job.is_some() { "listening".to_string() } else { app.pmkid_note.clone().unwrap_or_else(|| "idle".into()) },
        if app.pmkid_note.as_deref().map(|n| n.contains("captured")).unwrap_or(false) { ACCENT } else { INK },
    ));
    if let Some(job) = &app.pmkid_job {
        for line in job.tail(6) {
            lines.push(Line::from(Span::styled(line, Style::new().fg(DIM))));
        }
    }
    lines.push(Line::from(""));
    lines.push(hint("enter run   esc back"));
    frame.render_widget(Paragraph::new(lines).block(panel(" pmkid ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_wps(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(10)])
        .split(inset(area));
    let header = Row::new(vec!["", "bssid", "ssid", "locked", "vendor"])
        .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .wps_rows
        .iter()
        .enumerate()
        .map(|(i, row)| {
            Row::new(vec![
                Cell::from(if i == app.wps_sel { "▌" } else { " " }),
                Cell::from(row.bssid.clone()),
                Cell::from(row.ssid.clone()),
                Cell::from(if row.locked { "yes" } else { "no" }),
                Cell::from(row.vendor.clone()),
            ])
            .style(if i == app.wps_sel {
                Style::new().fg(Color::Rgb(240, 255, 250)).bg(ACCENT_DIM)
            } else {
                Style::new().fg(INK)
            })
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(1),
            Constraint::Length(18),
            Constraint::Length(24),
            Constraint::Length(7),
            Constraint::Length(12),
        ],
    )
    .header(header)
    .column_spacing(1)
    .block(panel(" wps "));
    frame.render_widget(table, chunks[0]);

    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "pixiedust first: it is offline and takes seconds on a weak nonce. the pin path is the fallback.",
        Style::new().fg(DIM),
    )));
    for (i, mode) in crate::attacks::wps_plan(false).iter().enumerate() {
        lines.push(Line::from(vec![
            Span::styled(format!("  {} ", if i == 0 { "1" } else { "2" }), Style::new().fg(ACCENT_DIM)),
            Span::styled(format!("{:<10}", mode.label()), Style::new().fg(INK)),
            Span::styled(mode.detail(), Style::new().fg(DIM)),
        ]));
    }
    lines.push(Line::from(""));
    if app.wps_history.is_empty() && app.wps_attack_job.is_none() {
        lines.push(Line::from(Span::styled(
            if app.wps_rows.is_empty() {
                "no check run yet".to_string()
            } else {
                format!("{} access point(s): ↑↓ pick one", app.wps_rows.len())
            },
            Style::new().fg(DIM),
        )));
    }
    for entry in app.wps_history.iter().rev().take(2).rev() {
        let colour = if entry.contains("worked") { ACCENT } else { WARN };
        lines.push(Line::from(Span::styled(format!("  {entry}"), Style::new().fg(colour))));
    }
    if let Some(job) = &app.wps_attack_job {
        lines.push(Line::from(Span::styled(
            format!("  {} running", app.wps_attempt.mode.map(|m| m.label()).unwrap_or("attack")),
            Style::new().fg(ACCENT),
        )));
        for line in job.tail(2) {
            lines.push(Line::from(Span::styled(format!("  {line}"), Style::new().fg(DIM))));
        }
    }
    lines.push(hint(if app.wps_job.is_some() {
        "checking..."
    } else {
        "enter check   p pixiedust   i pin   ↑↓ pick   esc back"
    }));
    frame.render_widget(Paragraph::new(lines).block(panel(" run ")).wrap(Wrap { trim: false }), chunks[1]);
}

fn draw_wpa3(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();
    match &app.target {
        Some(t) => {
            lines.push(kv("target", format!("{}  {}", t.ssid, t.bssid), INK));
            lines.push(kv("channel", format!("{} ({})", t.channel, t.band().label()), INK));
            lines.push(kv("airodump says", t.encryption(), INK));
            let rsn = t.rsn;
            let suites = {
                let mut parts = Vec::new();
                if rsn.sae {
                    parts.push("SAE");
                }
                if rsn.psk {
                    parts.push("PSK");
                }
                if rsn.eap {
                    parts.push("802.1X");
                }
                if rsn.owe {
                    parts.push("OWE");
                }
                if parts.is_empty() {
                    "no RSN element read".to_string()
                } else {
                    parts.join(", ")
                }
            };
            lines.push(kv("rsn akm suites", suites, INK));
            lines.push(kv(
                "pmf",
                format!(
                    "{} · {}",
                    if rsn.mfpc { "required" } else { "not required" },
                    if rsn.mfpr { "protected" } else { "unprotected" }
                ),
                if rsn.mfpc { ACCENT } else { WARN },
            ));
        }
        None => lines.push(Line::from(Span::styled("no target: pick one first", Style::new().fg(BAD)))),
    }
    lines.push(Line::from(""));
    match app.wpa3_mode {
        Some(mode) => {
            lines.push(Line::from(vec![
                Span::styled("  mode              ", Style::new().fg(DIM)),
                Span::styled(
                    mode.label(),
                    Style::new()
                        .fg(match mode {
                            Wpa3Mode::SaeOnly => ACCENT,
                            Wpa3Mode::Transition => WARN,
                            Wpa3Mode::Enterprise => WARN,
                            Wpa3Mode::Wep | Wpa3Mode::Open => BAD,
                            _ => INK,
                        })
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("what it means", Style::new().fg(ACCENT))));
            lines.push(Line::from(Span::styled(format!("  {}", mode.means()), Style::new().fg(INK))));
            if let Some(note) = mode.downgrade_note() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(format!("  finding: {note}"), Style::new().fg(WARN))));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("the change", Style::new().fg(ACCENT))));
            lines.push(Line::from(Span::styled(format!("  {}", mode.fix()), Style::new().fg(INK))));
        }
        None => {
            lines.push(Line::from(Span::styled(
                "enter reads the RSN element for the target out of the scan capture",
                Style::new().fg(DIM),
            )));
            if let Some(note) = &app.wpa3_note {
                lines.push(Line::from(Span::styled(note.clone(), Style::new().fg(INK))));
            }
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("  {}", crate::attacks::sae_flood_note()),
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(""));
    lines.push(hint("enter read the rsn element   esc back"));
    frame.render_widget(Paragraph::new(lines).block(panel(" wpa3 ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_wep(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();
    match &app.target {
        Some(t) => {
            lines.push(kv("target", format!("{}  {}", t.ssid, t.bssid), INK));
            lines.push(kv("channel", format!("{} ({})", t.channel, t.band().label()), INK));
            lines.push(kv(
                "encryption",
                t.encryption(),
                if t.encryption().to_ascii_uppercase().contains("WEP") { BAD } else { INK },
            ));
        }
        None => lines.push(Line::from(Span::styled("no target: pick one first", Style::new().fg(BAD)))),
    }
    lines.push(Line::from(""));
    lines.push(kv(
        "state",
        if app.wep_running {
            app.wep_phase.clone().unwrap_or_else(|| "running".into())
        } else {
            app.wep_note.clone().unwrap_or_else(|| "idle".into())
        },
        if app.wep_key.is_some() { ACCENT } else if app.wep_running { WARN } else { DIM },
    ));
    let ivs = app.wep_ivs;
    let filled = ((ivs.min(20_000) as f32 / 20_000.0) * 20.0).round() as usize;
    lines.push(Line::from(vec![
        Span::styled("  ivs               ", Style::new().fg(DIM)),
        Span::styled("█".repeat(filled), Style::new().fg(ACCENT)),
        Span::styled("░".repeat(20 - filled), Style::new().fg(ACCENT_DIM)),
        Span::styled(format!("  {ivs} / 20000"), Style::new().fg(INK)),
    ]));
    if let Some(key) = &app.wep_key {
        lines.push(Line::from(vec![
            Span::styled("  key               ", Style::new().fg(DIM)),
            Span::styled(key.clone(), Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "wep is broken by design: a few thousand packets are enough for the key whatever it is.",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(Span::styled(
        "the path is here for the old access points that still answer it, not because the key matters.",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(""));
    lines.push(hint(if app.wep_running {
        "enter stop   esc back"
    } else {
        "enter start: fake auth, arp replay, then aircrack   esc back"
    }));
    frame.render_widget(Paragraph::new(lines).block(panel(" wep ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_enterprise(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(13), Constraint::Min(4)])
        .split(inset(area));

    let mut lines: Vec<Line> = Vec::new();
    match &app.target {
        Some(t) => lines.push(kv("target", format!("{}  {}", t.ssid, t.bssid), INK)),
        None => lines.push(Line::from(Span::styled("no target: pick one first", Style::new().fg(BAD)))),
    }
    lines.push(kv(
        "state",
        match (&app.ent.armed_for, app.ent.running) {
            (_, true) => "running".to_string(),
            (Some(ssid), false) => format!("armed for {ssid}"),
            (None, false) => "off".to_string(),
        },
        if app.ent.running {
            WARN
        } else if app.ent.armed_for.is_some() {
            ACCENT
        } else {
            DIM
        },
    ));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "this is the loudest thing in the tool: it puts a second access point on the air with the",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(Span::styled(
        "target's name and a RADIUS of its own, so a client that trusts any certificate hands over",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(Span::styled(
        "an mschapv2 challenge and response, which is then attacked offline. it stays off until the",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(Span::styled(
        "target's name is typed back below, and it is armed for that one name only.",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(""));
    if app.ent.armed_for.is_none() {
        lines.push(Line::from(vec![
            Span::styled("  type the ssid to arm it  ", Style::new().fg(DIM)),
            Span::styled(app.ent.confirm.buf.clone(), Style::new().fg(ACCENT)),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "  enter starts the twin, enter again stops it, c cracks what it caught",
            Style::new().fg(DIM),
        )));
    }
    if let Some(note) = &app.ent.note {
        lines.push(Line::from(Span::styled(format!("  {note}"), Style::new().fg(INK))));
    }
    frame
        .render_widget(Paragraph::new(lines).block(panel(" enterprise ")).wrap(Wrap { trim: false }), chunks[0]);

    let mut lower: Vec<Line> = Vec::new();
    if app.ent.captures.is_empty() {
        lower.push(Line::from(Span::styled(
            "no exchange captured yet",
            Style::new().fg(DIM),
        )));
    } else {
        lower.push(Line::from(Span::styled("captured", Style::new().fg(ACCENT))));
        for capture in app.ent.captures.iter().take(4) {
            lower.push(Line::from(Span::styled(format!("  {}", capture.summary()), Style::new().fg(INK))));
        }
    }
    if let Some(password) = &app.ent.cracked {
        lower.push(Line::from(vec![
            Span::styled("  password  ", Style::new().fg(DIM)),
            Span::styled(password.clone(), Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)),
        ]));
    }
    for line in app.ent.tail.iter().rev().take(2).rev() {
        lower.push(Line::from(Span::styled(format!("  {line}"), Style::new().fg(DIM))));
    }
    lower.push(hint(if app.ent.running {
        "enter stop the twin   c crack what it caught   esc back"
    } else {
        "type the ssid   enter arm / start   esc back"
    }));
    frame.render_widget(Paragraph::new(lower).block(panel(" eap ")).wrap(Wrap { trim: false }), chunks[1]);
}

fn draw_rogue(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(
        "detection only: nothing here joins a network, and no page is filled in.",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(""));
    if app.rogue.is_empty() {
        lines.push(Line::from(Span::styled(
            if app.rogue_note.is_some() {
                "nothing in the scan looks like a twin of your network"
            } else {
                "enter checks the scan for lookalike names and an open twin"
            },
            Style::new().fg(if app.rogue_note.is_some() { ACCENT } else { DIM }),
        )));
    }
    for rogue in app.rogue.iter().take(4) {
        let colour = match rogue.severity {
            Severity::High => BAD,
            Severity::Medium => WARN,
            Severity::Low => DIM,
        };
        lines.push(Line::from(vec![
            Span::styled(format!("  [{}] ", rogue.severity.label()), Style::new().fg(colour)),
            Span::styled(rogue.what.clone(), Style::new().fg(INK)),
        ]));
        lines.push(Line::from(Span::styled(format!("      fix: {}", rogue.fix), Style::new().fg(DIM))));
    }
    if let Some(portal) = &app.rogue_portal {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("  portal check  ", Style::new().fg(DIM)),
            Span::styled(portal.clone(), Style::new().fg(INK)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(hint("enter run the check   esc back"));
    frame.render_widget(Paragraph::new(lines).block(panel(" rogue access points ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_wordlist(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(8), Constraint::Min(4)])
        .split(inset(area));

    let items: Vec<ListItem> = app
        .lists
        .iter()
        .map(|l| {
            ListItem::new(Line::from(vec![
                Span::styled(format!("{:<44}", l.label), Style::new().fg(INK)),
                Span::styled(format!("{:<8}", l.origin), Style::new().fg(DIM)),
                Span::styled(format!("{} entries", l.entries), Style::new().fg(DIM)),
            ]))
        })
        .collect();
    let mut state = ratatui::widgets::ListState::default();
    state.select(Some(app.list_sel));
    let list = List::new(items)
        .block(panel(" wordlists "))
        .highlight_style(Style::new().bg(ACCENT_DIM).fg(Color::Rgb(240, 255, 250)));
    frame.render_stateful_widget(list, chunks[0], &mut state);

    let mut lines = Vec::new();
    if let Some(found) = &app.found {
        lines.push(Line::from(vec![
            Span::styled("passphrase  ", Style::new().fg(DIM)),
            Span::styled(found.clone(), Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)),
        ]));
    }
    if let Some(note) = &app.crack_note {
        lines.push(Line::from(Span::styled(note.clone(), Style::new().fg(INK))));
    }
    if let Some(job) = &app.crack_job {
        for line in job.tail(3) {
            lines.push(Line::from(Span::styled(line, Style::new().fg(DIM))));
        }
    }
    if let Some(note) = &app.export_note {
        lines.push(Line::from(Span::styled(
            format!("hashcat: hashcat -m 22000 handshake.22000 <list>  ({note})"),
            Style::new().fg(DIM),
        )));
    }
    lines.push(Line::from(""));
    if let Some(input) = &app.pass_input {
        lines.push(Line::from(vec![
            Span::styled("  candidate  ", Style::new().fg(DIM)),
            Span::styled(input.buf.clone(), Style::new().fg(ACCENT)),
            Span::styled("  (enter to check against the selected list)", Style::new().fg(DIM)),
        ]));
    }
    lines.push(hint("↑↓ list   enter run   c check a candidate   g generate   e export   esc back"));
    frame.render_widget(Paragraph::new(lines).block(panel(" run ")).wrap(Wrap { trim: false }), chunks[1]);
}

fn draw_builder(frame: &mut Frame, area: Rect, app: &App) {
    let b = &app.builder;
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled(if b.row == 0 { "▌" } else { " " }, Style::new().fg(ACCENT)),
        Span::styled(" profile     ", Style::new().fg(DIM)),
        Span::styled(format!("{}", b.profile.label()), Style::new().fg(ACCENT)),
        Span::styled(format!("   {}", b.profile.detail()), Style::new().fg(DIM)),
    ]));
    lines.push(Line::from(Span::styled(" sources", Style::new().fg(ACCENT))));
    for (i, src) in wordlist::SOURCES.iter().enumerate() {
        let on = b.has_source(src.id);
        let size = b
            .sizes
            .iter()
            .find(|(id, _, _)| *id == src.id)
            .map(|(_, size, checked)| match (size, checked) {
                (Some(n), _) => wordlist::human_bytes(*n),
                (None, true) => "size unknown".to_string(),
                (None, false) => "size not checked".to_string(),
            })
            .unwrap_or_else(|| "size not checked".to_string());
        lines.push(Line::from(vec![
            Span::styled(if b.row == i + 1 { "▌" } else { " " }, Style::new().fg(ACCENT)),
            Span::styled(format!("  [{}] {:<26}", if on { "x" } else { " " }, src.label), Style::new().fg(INK)),
            Span::styled(format!("{:<18}", size), Style::new().fg(DIM)),
            Span::styled(src.note, Style::new().fg(DIM)),
        ]));
    }
    lines.push(Line::from(Span::styled(" mutations", Style::new().fg(ACCENT))));
    for (i, m) in wordlist::MUTATIONS.iter().enumerate() {
        let on = b.mutations.contains(m);
        lines.push(Line::from(vec![
            Span::styled(if b.row == i + 1 + wordlist::SOURCES.len() { "▌" } else { " " }, Style::new().fg(ACCENT)),
            Span::styled(format!("  [{}] {}", if on { "x" } else { " " }, m.label()), Style::new().fg(INK)),
        ]));
    }
    lines.push(Line::from(""));
    match &b.plan {
        Some(plan) => {
            lines.push(Line::from(Span::styled(
                format!("plan   {}", plan.summary()),
                Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
            )));
            if plan.capped {
                lines.push(Line::from(Span::styled(
                    "capped at the entry limit; the tail of the sources is not in this build",
                    Style::new().fg(WARN),
                )));
            }
        }
        None => lines.push(Line::from(Span::styled(
            "plan   not computed yet: count, size and time come before the build",
            Style::new().fg(WARN),
        ))),
    }
    if let Some(note) = &b.note {
        lines.push(Line::from(Span::styled(note.clone(), Style::new().fg(DIM))));
    }
    if let Some(built) = &b.built {
        lines.push(Line::from(Span::styled(format!("built  {}", built.display()), Style::new().fg(DIM))));
    }
    lines.push(Line::from(""));
    if let Some(row) = app.builder.row.checked_sub(1).and_then(|i| crate::wordlist::SOURCES.get(i)) {
        lines.push(Line::from(Span::styled(
            format!("  what can be checked: {}", row.integrity.says()),
            Style::new().fg(DIM),
        )));
    }
    if app.clone_pending {
        lines.push(Line::from(Span::styled(
            "  enter starts the clone, esc cancels it".to_string(),
            Style::new().fg(WARN),
        )));
    }
    if app.builder.pending_set.is_some() {
        lines.push(Line::from(Span::styled(
            "  enter starts the download, esc cancels it".to_string(),
            Style::new().fg(WARN),
        )));
    }
    for line in &app.builder.fetched {
        lines.push(Line::from(Span::styled(format!("  {line}"), Style::new().fg(INK))));
    }
    lines.push(Line::from(Span::styled(
        format!("wordlists folder  {}  (0700, drop your own .txt lists here)", crate::wordlist::shared_dir().display()),
        Style::new().fg(DIM),
    )));
    lines.push(hint(
        "↑↓ move   space toggle   s sizes   d download   D everything   C clone seclists   p plan   b build   esc back",
    ));
    frame.render_widget(Paragraph::new(lines).block(panel(" builder ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_tools(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(7)])
        .split(inset(area));

    let header = Row::new(vec!["tool", "state", "what it is for"]).style(Style::new().fg(ACCENT));
    let rows: Vec<Row> = app
        .tools
        .iter()
        .enumerate()
        .map(|(i, t)| {
            Row::new(vec![
                Cell::from(format!("{}{}", if i == app.tools_sel { "▌ " } else { "  " }, t.spec.bin)),
                Cell::from(if t.present() { "found" } else { "missing" }),
                Cell::from(t.spec.what),
            ])
            .style(if i == app.tools_sel {
                Style::new().fg(Color::Rgb(240, 255, 250)).bg(ACCENT_DIM)
            } else if t.present() {
                Style::new().fg(INK)
            } else {
                Style::new().fg(BAD)
            })
        })
        .collect();
    let table = Table::new(rows, [Constraint::Length(18), Constraint::Length(9), Constraint::Length(40)])
        .header(header)
        .column_spacing(1)
        .block(panel(" tools "));
    frame.render_widget(table, chunks[0]);

    let mut lines = Vec::new();
    match app.tools_pending {
        Some(index) => {
            if let Some(tool) = app.tools.get(index) {
                lines.push(Line::from(Span::styled(
                    format!("about to run: {}", crate::tools::apt_command(tool.spec)),
                    Style::new().fg(WARN),
                )));
                lines.push(Line::from(vec![
                    Span::styled("type yes to confirm: ", Style::new().fg(DIM)),
                    Span::styled(app.tools_input.buf.clone(), Style::new().fg(INK)),
                ]));
                lines.push(Line::from(Span::styled(
                    "nothing is installed without this line.",
                    Style::new().fg(DIM),
                )));
            }
        }
        None => lines.push(hint(
            "↑↓ move   enter show the apt line   i install everything missing   esc back",
        )),
    }
    if let Some(note) = &app.tools_note {
        lines.push(Line::from(Span::styled(note.clone(), Style::new().fg(INK))));
    }
    lines.push(Line::from(vec![
        Span::styled("update ", Style::new().fg(ACCENT)),
        Span::styled(
            format!("press u to check for a newer release than v{}", env!("CARGO_PKG_VERSION")),
            Style::new().fg(DIM),
        ),
    ]));
    if let Some(note) = &app.update_note {
        lines.push(Line::from(Span::styled(note.clone(), Style::new().fg(INK))));
    }
    frame.render_widget(
        Paragraph::new(lines).block(panel(" install ")).wrap(Wrap { trim: false }),
        chunks[1],
    );
}

fn draw_devices(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(9)])
        .split(inset(area));

    let header = Row::new(vec!["", "ip", "mac", "hostname", "open ports", "allowlist"])
        .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .devices
        .iter()
        .enumerate()
        .map(|(i, d)| {
            Row::new(vec![
                Cell::from(if i == app.devices_sel { "▌" } else { " " }),
                Cell::from(d.ip.clone()),
                Cell::from(d.mac.clone()),
                Cell::from(if d.hostname.is_empty() { "-".to_string() } else { d.hostname.clone() }),
                Cell::from(d.port_list()),
                Cell::from(if d.known { "known" } else { "STRANGER" }),
            ])
            .style(if i == app.devices_sel {
                Style::new().fg(Color::Rgb(240, 255, 250)).bg(ACCENT_DIM)
            } else if d.known {
                Style::new().fg(INK)
            } else {
                Style::new().fg(BAD)
            })
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(1),
            Constraint::Length(15),
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Length(30),
            Constraint::Length(10),
        ],
    )
    .header(header)
    .column_spacing(1)
    .block(panel(" devices "));
    frame.render_widget(table, chunks[0]);

    let mut lines = Vec::new();
    if let Some(device) = app.devices.get(app.devices_sel) {
        lines.push(Line::from(vec![
            Span::styled(device.label(), Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled(format!("   vendor {}", device.vendor), Style::new().fg(DIM)),
        ]));
        for flag in crate::devices::flags(device) {
            lines.push(Line::from(vec![
                Span::styled("  ! ", Style::new().fg(WARN)),
                Span::styled(flag.what, Style::new().fg(INK)),
            ]));
            lines.push(Line::from(Span::styled(format!("    fix: {}", flag.fix), Style::new().fg(DIM))));
        }
        if crate::devices::flags(device).is_empty() {
            lines.push(Line::from(Span::styled("  nothing exposed on the checked ports", Style::new().fg(DIM))));
        }
    } else if let Some(note) = &app.devices_note {
        lines.push(Line::from(Span::styled(note.clone(), Style::new().fg(DIM))));
    } else {
        lines.push(Line::from(Span::styled(
            "discovery and port checks only: nothing here logs in to a device.",
            Style::new().fg(DIM),
        )));
    }
    for change in app.drift.iter().take(3) {
        lines.push(Line::from(Span::styled(format!("  drift: {change}"), Style::new().fg(WARN))));
    }
    lines.push(hint("↑↓ move   enter scan   k remember   x forget   esc back"));
    frame.render_widget(Paragraph::new(lines).block(panel(" what it exposes ")).wrap(Wrap { trim: false }), chunks[1]);
}

fn draw_coverage(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(
        "signal per network, one column per scan sample, newest on the right",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(""));
    if app.coverage.is_empty() {
        lines.push(Line::from(Span::styled("no samples yet: run a scan", Style::new().fg(DIM))));
    }
    for (bssid, ssid, samples) in app.coverage.iter().take(12) {
        let recent: Vec<i32> = samples.iter().rev().take(60).rev().copied().collect();
        let mut spans = vec![Span::styled(format!("  {:<18}", if ssid.is_empty() { "<hidden>" } else { ssid }), Style::new().fg(INK))];
        for value in &recent {
            let colour = if *value >= -55 {
                ACCENT
            } else if *value >= -70 {
                WARN
            } else {
                BAD
            };
            spans.push(Span::styled("█", Style::new().fg(colour)));
        }
        spans.push(Span::styled(
            format!("  {} dBm  {}", recent.last().copied().unwrap_or(0), bssid),
            Style::new().fg(DIM),
        ));
        lines.push(Line::from(spans));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "green is strong, yellow is usable, red is a weak spot",
        Style::new().fg(DIM),
    )));
    lines.push(hint("r clear the history   esc back"));
    frame.render_widget(Paragraph::new(lines).block(panel(" coverage ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_report(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();
    if app.report_text.is_empty() {
        lines.push(Line::from(Span::styled(
            "the report is written from what was actually logged in this session.",
            Style::new().fg(DIM),
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("session folder  {}", app.session.dir.display()),
            Style::new().fg(INK),
        )));
        lines.push(Line::from(Span::styled(
            format!("log             {}", app.session.log_path().display()),
            Style::new().fg(DIM),
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("recent steps", Style::new().fg(ACCENT))));
        for entry in app.session.recent(8) {
            lines.push(Line::from(Span::styled(entry, Style::new().fg(DIM))));
        }
        lines.push(Line::from(""));
        lines.push(hint("enter write the report   esc back"));
    } else {
        for line in app.report_text.lines().skip(app.report_scroll) {
            lines.push(Line::from(Span::styled(line.to_string(), Style::new().fg(INK))));
        }
        lines.push(Line::from(""));
        if let Some(path) = &app.report_path {
            lines.push(Line::from(Span::styled(format!("written to {}", path.display()), Style::new().fg(ACCENT))));
        }
        if let Some(input) = &app.export_input {
            lines.push(Line::from(vec![
                Span::styled("  full evidence to  ", Style::new().fg(WARN)),
                Span::styled(input.buf.clone(), Style::new().fg(ACCENT)),
                Span::styled("   enter writes it, esc cancels", Style::new().fg(DIM)),
            ]));
            lines.push(Line::from(Span::styled(
                "  this file carries the plaintext, so it is written only where you name it",
                Style::new().fg(DIM),
            )));
        } else {
            lines.push(hint("x export the full-evidence report   ↑↓ scroll   esc back"));
        }
        if let Some(note) = &app.full_note {
            lines.push(Line::from(Span::styled(format!("  {note}"), Style::new().fg(INK))));
        }
    }
    frame.render_widget(Paragraph::new(lines).block(panel(" report ")).wrap(Wrap { trim: false }), inset(area));
}

fn draw_cards(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(13)])
        .split(area);

    let header = Row::new(vec![
        Cell::from("chipset"),
        Cell::from("driver"),
        Cell::from("in the kernel"),
        Cell::from("bands"),
        Cell::from("monitor"),
        Cell::from("injection"),
    ])
    .style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));

    let rows: Vec<Row> = crate::cards::CARDS
        .iter()
        .enumerate()
        .map(|(i, card)| {
            let colour = |status: crate::cards::Status| match status {
                crate::cards::Status::Reported => ACCENT,
                crate::cards::Status::Uncertain => WARN,
                crate::cards::Status::No => BAD,
            };
            let style = if i == app.cards_sel {
                Style::new().bg(Color::Rgb(18, 34, 36))
            } else {
                Style::new()
            };
            Row::new(vec![
                Cell::from(card.chipset),
                Cell::from(card.driver),
                Cell::from(card.kernel),
                Cell::from(card.bands),
                Cell::from(Span::styled(card.monitor.short(), Style::new().fg(colour(card.monitor)))),
                Cell::from(Span::styled(card.injection.short(), Style::new().fg(colour(card.injection)))),
            ])
            .style(style)
        })
        .collect();

    let widths = [
        Constraint::Length(20),
        Constraint::Length(10),
        Constraint::Length(24),
        Constraint::Length(24),
        Constraint::Length(11),
        Constraint::Min(10),
    ];
    frame.render_widget(
        Table::new(rows, widths).header(header).block(panel(" cards ")),
        chunks[0],
    );

    let mut lines: Vec<Line> = Vec::new();
    match crate::cards::CARDS.get(app.cards_sel) {
        Some(card) => {
            lines.push(Line::from(vec![
                Span::styled("  monitor    ", Style::new().fg(DIM)),
                Span::styled(card.monitor.label(), Style::new().fg(INK)),
                Span::styled("     injection  ", Style::new().fg(DIM)),
                Span::styled(card.injection.label(), Style::new().fg(INK)),
            ]));
            lines.push(Line::from(Span::styled(format!("  {}", card.note), Style::new().fg(INK))));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("  source", Style::new().fg(ACCENT))));
            lines.push(Line::from(Span::styled(format!("    {}", card.source), Style::new().fg(DIM))));
            if let Some(also) = card.also {
                lines.push(Line::from(Span::styled(format!("    {also}"), Style::new().fg(DIM))));
            }
        }
        None => lines.push(Line::from(Span::styled("  no cards in the table", Style::new().fg(DIM)))),
    }
    lines.push(Line::from(""));
    let mine = app
        .probe
        .adapters
        .first()
        .and_then(|a| a.driver.as_deref())
        .and_then(crate::cards::lookup);
    match mine {
        Some(card) => lines.push(Line::from(Span::styled(
            format!("  this machine's adapter matches {} - see that row", card.chipset),
            Style::new().fg(ACCENT),
        ))),
        None => lines.push(Line::from(Span::styled(
            "  this machine's adapter is not in the table yet: the row would come from a source, not from a guess",
            Style::new().fg(DIM),
        ))),
    }
    lines.push(Line::from(Span::styled(
        format!(
            "  the words: {} / {} / {}",
            crate::cards::Status::Reported.label(),
            crate::cards::Status::Uncertain.label(),
            crate::cards::Status::No.label()
        ),
        Style::new().fg(DIM),
    )));
    lines.push(hint("↑↓ pick a card   esc back"));
    frame.render_widget(
        Paragraph::new(lines).block(panel(" the row he picked ")).wrap(Wrap { trim: false }),
        chunks[1],
    );
}

fn draw_paths(frame: &mut Frame, area: Rect, app: &App) {
    let installed = |tool: &str| app.tools.iter().any(|t| t.spec.bin == tool && t.present());
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(
        "  each path runs the same steps underneath; the engine is a property of the step.",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(""));
    for (i, spec) in crate::paths::PATHS.iter().enumerate() {
        let picked = i == app.path_sel;
        let mark = if picked { "▸ " } else { "  " };
        let colour = if picked { ACCENT } else { INK };
        lines.push(Line::from(vec![
            Span::styled(format!("  {mark}{:<13}", spec.label), Style::new().fg(colour).add_modifier(Modifier::BOLD)),
            Span::styled(spec.blurb.to_string(), Style::new().fg(DIM)),
        ]));
        let status = match crate::paths::availability(spec, &installed) {
            crate::paths::Availability::Ready => Span::styled(
                format!("     {}   {}", crate::paths::engine_line(spec), crate::paths::duration_line(spec)),
                Style::new().fg(ACCENT_DIM),
            ),
            crate::paths::Availability::Missing { tools, instead } => {
                let fallback = crate::paths::path(instead).map(|p| p.label).unwrap_or("Manual");
                Span::styled(
                    format!(
                        "     needs {} - {} is ready instead",
                        tools.join(", "),
                        fallback
                    ),
                    Style::new().fg(WARN),
                )
            }
        };
        lines.push(Line::from(status));
        if picked {
            for step in spec.steps {
                lines.push(Line::from(vec![
                    Span::styled(format!("       {:<20}", step.name), Style::new().fg(INK)),
                    Span::styled(step.engine.label().to_string(), Style::new().fg(DIM)),
                    Span::styled(
                        if step.transmits { "   sends frames" } else { "" }.to_string(),
                        Style::new().fg(if step.transmits { WARN } else { DIM }),
                    ),
                ]));
            }
        }
        lines.push(Line::from(""));
    }
    lines.push(hint("↑↓ pick   enter choose   esc back"));
    frame.render_widget(
        Paragraph::new(lines).block(panel(" paths ")).wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_settings(frame: &mut Frame, area: Rect, app: &App) {
    let rows = [
        (
            "passive mode",
            if app.passive { "on - nothing is transmitted" } else { "off - the steps that send frames may run" },
        ),
        (
            "ask before deauth",
            if app.ask_before_deauth {
                "on - the auto run stops once to ask before sending frames"
            } else {
                "off - the auto run sends what its strategy decides, with the reason in the log"
            },
        ),
    ];
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(
        "  two toggles. the manual screens keep their own confirmations either way.",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(""));
    for (i, (name, state)) in rows.iter().enumerate() {
        let mark = if i == app.settings_sel { "▸ " } else { "  " };
        let colour = if i == app.settings_sel { ACCENT } else { INK };
        lines.push(Line::from(vec![
            Span::styled(format!("  {mark}{:<18}", name), Style::new().fg(colour)),
            Span::styled(*state, Style::new().fg(DIM)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(hint("↑↓ pick   enter toggle   esc back"));
    frame.render_widget(
        Paragraph::new(lines).block(panel(" settings ")).wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_status(frame: &mut Frame, area: Rect, app: &App) {
    let left = match &app.message {
        Some(message) => message.as_str(),
        None if app.passive => "passive mode: nothing is transmitted   P allows frames again",
        None => match app.screen {
            Screen::Menu => "↑↓ move   enter select   the letter beside a step jumps to it   q quit",
            _ => "esc back   q quit",
        },
    };
    let left_colour = if app.message.is_some() { WARN } else { Color::Rgb(150, 160, 160) };
    let right = format!(
        "{}{} · {}",
        if app.passive { "passive · " } else { "" },
        if app.simulated() { "demo" } else { "real" },
        app.probe.summary()
    );
    let width = area.width as usize;
    let need = left.chars().count() + right.chars().count() + 2;
    let mut spans = vec![Span::styled(format!(" {left}"), Style::new().fg(left_colour))];
    if need <= width {
        spans.push(Span::raw(" ".repeat(width - need)));
        spans.push(Span::styled(format!("{right} "), Style::new().fg(Color::Rgb(150, 160, 160))));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::new().bg(Color::Rgb(16, 26, 28))),
        area,
    );
}

fn check(ok: bool, label: String, detail: String) -> Line<'static> {
    let (tag, color) = if ok { ("[ ok ]", ACCENT) } else { ("[FAIL]", BAD) };
    Line::from(vec![
        Span::styled(format!(" {tag} "), Style::new().fg(color)),
        Span::styled(label, Style::new().fg(INK)),
        Span::styled(
            if detail.is_empty() { String::new() } else { format!("   {detail}") },
            Style::new().fg(DIM),
        ),
    ])
}

fn kv(label: &str, value: String, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {:<18}", label), Style::new().fg(DIM)),
        Span::styled(value, Style::new().fg(color)),
    ])
}

fn hint(text: &str) -> Line<'static> {
    Line::from(Span::styled(format!("  {text}"), Style::new().fg(DIM)))
}

fn sparkline(values: &[i32]) -> String {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let lo = *values.iter().min().unwrap_or(&-90);
    let hi = *values.iter().max().unwrap_or(&-30);
    let span = (hi - lo).max(1) as f32;
    values
        .iter()
        .map(|v| {
            let level = ((*v - lo) as f32 / span * 7.0).round() as usize;
            BLOCKS[level.min(7)]
        })
        .collect()
}

fn status_color(ok: Option<bool>) -> Color {
    match ok {
        Some(true) => ACCENT,
        Some(false) => BAD,
        None => WARN,
    }
}

fn panel(title: &str) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(ACCENT_DIM))
        .title(Span::styled(title.to_string(), Style::new().fg(ACCENT)))
}

fn inset(area: Rect) -> Rect {
    Rect {
        x: area.x + 1,
        y: area.y,
        width: area.width.saturating_sub(2),
        height: area.height.saturating_sub(1),
    }
}

fn draw_portal(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(12), Constraint::Min(4)])
        .split(inset(area));

    let mut lines: Vec<Line> = Vec::new();
    match &app.target {
        Some(t) => lines.push(kv("target", format!("{}  {}", t.ssid, t.bssid), INK)),
        None => lines.push(Line::from(Span::styled("no target: pick one first", Style::new().fg(BAD)))),
    }
    lines.push(kv(
        "state",
        match (&app.portal_armed, app.portal_running) {
            (_, true) => "running".to_string(),
            (Some(ssid), false) => format!("armed for {ssid}"),
            (None, false) => "off".to_string(),
        },
        if app.portal_running {
            WARN
        } else if app.portal_armed.is_some() {
            ACCENT
        } else {
            DIM
        },
    ));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "portal awareness test: a lookalike network with the target's name, and a page that asks",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(Span::styled(
        "for a password. it records that a device reached the page and that something was sent,",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(Span::styled(
        "with the time and the device. it never reads or keeps the submitted value: the body is",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(Span::styled(
        "drained as it arrives, so no password is in memory, in a log, or in the session folder.",
        Style::new().fg(WARN),
    )));
    lines.push(Line::from(Span::styled(
        "for a network you own or have written permission to test. off until the name is typed back.",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(""));
    if app.portal_armed.is_none() {
        lines.push(Line::from(vec![
            Span::styled("  type the ssid to arm it  ", Style::new().fg(DIM)),
            Span::styled(app.portal_confirm.buf.clone(), Style::new().fg(ACCENT)),
        ]));
    } else {
        let url = app.portal_url.clone().unwrap_or_else(|| "http://<this machine>/".to_string());
        lines.push(Line::from(vec![
            Span::styled("  page  ", Style::new().fg(DIM)),
            Span::styled(url, Style::new().fg(INK)),
        ]));
    }
    if let Some(note) = &app.portal_note {
        lines.push(Line::from(Span::styled(format!("  {note}"), Style::new().fg(INK))));
    }
    frame
        .render_widget(Paragraph::new(lines).block(panel(" portal awareness test ")).wrap(Wrap { trim: false }), chunks[0]);

    let mut lower: Vec<Line> = Vec::new();
    let (devices, submissions) = crate::portal::tally(&app.portal_hits);
    if app.portal_hits.is_empty() {
        lower.push(Line::from(Span::styled(
            if app.portal_running { "nobody has reached the page yet" } else { "nothing recorded yet" },
            Style::new().fg(DIM),
        )));
    } else {
        lower.push(Line::from(vec![
            Span::styled("  reached  ", Style::new().fg(DIM)),
            Span::styled(format!("{devices} device(s)"), Style::new().fg(ACCENT)),
            Span::styled("    typed something  ", Style::new().fg(DIM)),
            Span::styled(
                format!("{submissions}"),
                Style::new().fg(if submissions > 0 { WARN } else { ACCENT }),
            ),
        ]));
        for hit in app.portal_hits.iter().rev().take(4).rev() {
            let colour = if hit.kind == crate::portal::Kind::Submission { WARN } else { INK };
            lower.push(Line::from(Span::styled(format!("  {}", hit.line()), Style::new().fg(colour))));
        }
    }
    lower.push(hint(if app.portal_running {
        "enter stop the lookalike   esc back"
    } else {
        "type the ssid   enter arm / start   esc back"
    }));
    frame.render_widget(Paragraph::new(lower).block(panel(" who reached it ")).wrap(Wrap { trim: false }), chunks[1]);
}

fn draw_auto(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(12), Constraint::Min(4)])
        .split(inset(area));

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(
        "pick one network. everything after that runs on its own: monitor mode, scan, the lock,",
        Style::new().fg(INK),
    )));
    lines.push(Line::from(Span::styled(
        "capture, the handshake, the wordlist, the report, and the adapter handed back at the end.",
        Style::new().fg(INK),
    )));
    lines.push(Line::from(Span::styled(
        "it decides about deauth frames from evidence; turn on 'ask before deauth' in Settings and it asks you first.",
        Style::new().fg(DIM),
    )));
    lines.push(Line::from(""));
    match app.aps.get(app.auto_sel) {
        Some(ap) => {
            lines.push(kv(
                "network",
                if ap.ssid.is_empty() { "<hidden>".to_string() } else { ap.ssid.clone() },
                ACCENT,
            ));
            lines.push(kv("bssid", ap.bssid.clone(), INK));
            lines.push(kv("channel", format!("{} ({})", ap.channel, ap.band().label()), INK));
            lines.push(kv("encryption", ap.encryption(), INK));
        }
        None => lines.push(Line::from(Span::styled(
            "no networks yet: press enter and the run starts monitor mode and the scan for you",
            Style::new().fg(BAD),
        ))),
    }
    lines.push(Line::from(""));
    if let Some(stop) = &app.auto.stop {
        lines.push(Line::from(Span::styled(format!("  stopped: {stop}"), Style::new().fg(WARN))));
    }
    lines.push(hint(if app.auto.running {
        "s stops the run and hands the adapter back   esc back"
    } else {
        "↑↓ pick   enter start the whole run   esc back"
    }));
    frame
        .render_widget(Paragraph::new(lines).block(panel(" auto test ")).wrap(Wrap { trim: false }), chunks[0]);

    let mut lower: Vec<Line> = Vec::new();
    if app.auto_prompt {
        lower.push(Line::from(Span::styled(
            format!(
                "  send {} deauth frames at \"{}\" ({}) to catch a handshake?",
                app.auto.frames, app.auto.ssid, app.auto.bssid
            ),
            Style::new().fg(WARN).add_modifier(Modifier::BOLD),
        )));
        lower.push(Line::from(Span::styled(
            "  this knocks its clients off for a moment. enter sends, esc skips and waits for a natural reconnect",
            Style::new().fg(DIM),
        )));
    }
    lower.push(Line::from(Span::styled("the run", Style::new().fg(ACCENT))));
    if app.auto.steps.is_empty() {
        lower.push(Line::from(Span::styled("  nothing started yet", Style::new().fg(DIM))));
    }
    for step in visible_steps(&app.auto.steps, 8) {
        lower.push(Line::from(Span::styled(format!("  · {step}"), Style::new().fg(INK))));
    }
    if app.auto.running && !app.auto_prompt {
        let next = app.auto.next(&app.auto_facts_public());
        lower.push(Line::from(Span::styled(format!("  → {}", next.label()), Style::new().fg(ACCENT))));
    }
    frame
        .render_widget(Paragraph::new(lower).block(panel(" progress ")).wrap(Wrap { trim: false }), chunks[1]);
}

#[cfg(test)]
mod paint_tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn render(terminal: &mut Terminal<TestBackend>, text: &str) {
        terminal
            .draw(|f| {
                paint(f);
                let area = f.area();
                f.render_widget(Paragraph::new(text), area);
            })
            .unwrap();
    }

    fn screen(terminal: &Terminal<TestBackend>) -> String {
        let buffer = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn a_second_frame_does_not_leave_the_first_frames_text_behind() {
        // the first frame fills the screen, the second draws one small panel:
        // the cells the second frame does not touch are where stale text used
        // to survive, which is what the garbled screen was
        let mut terminal = Terminal::new(TestBackend::new(40, 6)).unwrap();
        render(&mut terminal, "a long line that fills the whole width of the screen");
        terminal
            .draw(|f| {
                paint(f);
                let small = Rect { x: 0, y: 0, width: 5, height: 1 };
                f.render_widget(Paragraph::new("short"), small);
            })
            .unwrap();
        let text = screen(&terminal);
        assert!(
            !text.contains("long line"),
            "the previous frame's text survived into the next frame: {text:?}"
        );
        assert!(text.contains("short"), "{text:?}");
    }

    #[test]
    fn nothing_is_drawn_outside_the_rect_a_widget_was_given() {
        let mut terminal = Terminal::new(TestBackend::new(20, 5)).unwrap();
        terminal
            .draw(|f| {
                paint(f);
                let inner = Rect { x: 2, y: 1, width: 6, height: 1 };
                f.render_widget(Paragraph::new("inside"), inner);
            })
            .unwrap();
        let text = screen(&terminal);
        let rows: Vec<&str> = text.lines().collect();
        assert_eq!(rows[0].trim(), "", "row 0 is above the widget: {:?}", rows[0]);
        assert_eq!(rows[2].trim(), "", "row 2 is below the widget: {:?}", rows[2]);
        assert_eq!(rows[3].trim(), "", "row 3 is below the widget: {:?}", rows[3]);
        assert!(rows[1].contains("inside"), "{:?}", rows[1]);
    }

    #[test]
    fn the_whole_screen_is_painted_even_when_nothing_is_drawn_on_it() {
        let mut terminal = Terminal::new(TestBackend::new(10, 3)).unwrap();
        terminal.draw(|f| paint(f)).unwrap();
        let buffer = terminal.backend().buffer();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                assert_eq!(buffer[(x, y)].symbol(), " ", "cell {x},{y} was not cleared");
            }
        }
    }
}

#[cfg(test)]
mod frame_rows_tests {
    use super::*;

    fn overlaps(a: Rect, b: Rect) -> bool {
        a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height
    }

    #[test]
    fn the_bands_never_overlap_and_never_leave_the_terminal() {
        for height in 4..40u16 {
            let area = Rect { x: 0, y: 0, width: 100, height };
            let rows = frame_rows(area);
            assert_eq!(rows.len(), 4);
            for (i, row) in rows.iter().enumerate() {
                assert!(
                    row.y as u32 + row.height as u32 <= area.height as u32,
                    "band {i} runs past the bottom at height {height}: {row:?}"
                );
                for (j, other) in rows.iter().enumerate() {
                    if i != j {
                        assert!(
                            !overlaps(*row, *other),
                            "bands {i} and {j} overlap at height {height}: {row:?} {other:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_tall_terminal_keeps_the_full_banner() {
        let rows = frame_rows(Rect { x: 0, y: 0, width: 100, height: 40 });
        assert_eq!(rows[0].height, 7);
        assert_eq!(rows[1].height, 3);
        assert_eq!(rows[3].height, 1);
        assert_eq!(rows[2].height, 29);
    }
}

#[cfg(test)]
mod visible_steps_tests {
    use super::*;

    fn s(text: &str) -> String {
        text.to_string()
    }

    #[test]
    fn a_line_the_chain_said_twice_is_shown_once() {
        let steps = vec![s("start the capture"), s("waiting for a handshake"), s("start the capture")];
        let shown = visible_steps(&steps, 8);
        assert_eq!(shown, vec![s("waiting for a handshake"), s("start the capture")]);
    }

    #[test]
    fn the_newest_lines_are_kept_and_they_stay_in_order() {
        let steps: Vec<String> = (1..=12).map(|i| format!("step {i}")).collect();
        let shown = visible_steps(&steps, 8);
        assert_eq!(shown.first().map(String::as_str), Some("step 5"));
        assert_eq!(shown.last().map(String::as_str), Some("step 12"));
        assert_eq!(shown.len(), 8);
    }
}

#[cfg(test)]
mod screen_tests {
    //! The whole screen, drawn into a fixed buffer, inspected as a person
    //! would see it: the bands keep to themselves, nothing is drawn twice, and
    //! a second draw leaves nothing of the first behind.

    use super::*;
    use crate::engine::Engine;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn app_running() -> crate::app::App {
        let probe = crate::probe::Probe::run();
        let session = crate::session::Session::new("simulated").unwrap();
        let engine = Engine::new(true);
        let mut app = crate::app::App::new(probe, session, engine);
        app.iface = Some("wlan0".to_string());
        app.screen = Screen::Auto;
        app.start_scan();
        for _ in 0..40 {
            app.tick();
            std::thread::sleep(std::time::Duration::from_millis(60));
            if !app.aps.is_empty() {
                break;
            }
        }
        app.auto_sel = 0;
        app.auto_start();
        for _ in 0..80 {
            app.tick();
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
        app
    }

    fn rows(terminal: &Terminal<TestBackend>) -> Vec<String> {
        let buffer = terminal.backend().buffer();
        let mut out = Vec::new();
        for y in 0..buffer.area.height {
            let mut line = String::new();
            for x in 0..buffer.area.width {
                line.push_str(buffer[(x, y)].symbol());
            }
            out.push(line);
        }
        out
    }

    #[test]
    fn the_auto_screen_draws_each_band_in_its_own_rows_and_never_twice() {
        let mut app = app_running();
        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rows = rows(&terminal);

        assert!(rows[23].contains("capture running") || rows[23].contains("frame(s) recorded"),
            "the status line is not on the last row: {:?}", rows[23]);
        assert!(!rows[..23].iter().any(|r| r.contains("frame(s) recorded")),
            "status text was drawn over a panel: {rows:?}");
        let step_lines = rows.iter().filter(|r| r.contains("· (simulated) preparation")).count();
        assert!(step_lines <= 1, "a progress line was drawn {step_lines} times: {rows:?}");
        // Read the version from the build, never from a literal: a hardcoded
        // string turns this test red on the next version bump while the screen
        // is fine.
        let version = format!("v{}", env!("CARGO_PKG_VERSION"));
        let version_lines = rows.iter().filter(|r| r.contains(&version)).count();
        assert_eq!(
            version_lines, 1,
            "the version line {version} appears {version_lines} times: {rows:?}"
        );
    }

    #[test]
    fn a_short_terminal_still_has_its_bands_in_order() {
        let mut app = app_running();
        for height in [10u16, 14, 18] {
            let mut terminal = Terminal::new(TestBackend::new(80, height)).unwrap();
            terminal.draw(|f| draw(f, &mut app)).unwrap();
            let rows = rows(&terminal);
            assert_eq!(rows.len(), height as usize);
            assert!(
                !rows[..rows.len() - 1].iter().any(|r| r.contains("frame(s) recorded")),
                "status text escaped its row at height {height}: {rows:?}"
            );
        }
    }

    #[test]
    fn a_second_draw_leaves_nothing_of_the_first_behind() {
        let mut app = app_running();
        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let first = rows(&terminal).join("\n");
        // the message is app state, not a leftover: clear it with the screen
        app.message = None;
        app.screen = Screen::Menu;
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let second = rows(&terminal).join("\n");
        assert_ne!(first, second, "the screen did not change");
        assert!(!second.contains("auto test"), "the previous screen's panel survived: {second}");
        assert!(!second.contains("frame(s) recorded"), "the previous frame's status line survived: {second}");
        assert!(!second.contains("(simulated) preparation"), "a progress line survived: {second}");
    }
}
