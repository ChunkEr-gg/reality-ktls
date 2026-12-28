//! Draws the client.

use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Clear, List, ListItem, ListState, Paragraph, RenderDirection, Row as TableRow, Sparkline, Table,
    TableState, Wrap,
};

use super::super::route::Routing;
use super::app::{App, Form, Modal, Running, Test, Value};
use super::connections::{Connections, Row, State};
use super::input::Filter;
use super::log::Log;

/// Below this the panels would hide more than they show.
const SMALLEST: (u16, u16) = (60, 16);

const KEY: Style = Style::new().fg(Color::Cyan).bold();
const DIM: Style = Style::new().fg(Color::DarkGray);
const GOOD: Style = Style::new().fg(Color::Green);
const BAD: Style = Style::new().fg(Color::Red);

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if area.width < SMALLEST.0 || area.height < SMALLEST.1 {
        let text = format!("This needs a window of {} x {}.", SMALLEST.0, SMALLEST.1);
        return frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), area);
    }
    let notice = app.notice.as_ref().map(|notice| {
        let style = if notice.error { BAD } else { GOOD };
        Paragraph::new(notice.text.as_str())
            .style(style)
            .wrap(Wrap { trim: true })
    });
    // Words that wrap leave some of a row empty.
    let rows = app.notice.as_ref().map_or(1, |notice| {
        Span::raw(&notice.text).width() * 5 / 4 / usize::from(area.width) + 1
    });
    let [title, main, message, keys] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(8),
        Constraint::Length(rows.min(4) as u16),
        Constraint::Length(1),
    ])
    .areas(area);
    draw_title(frame, app, title);
    let list_width = (area.width * 2 / 5).clamp(28, 44);
    let [list, panel] = Layout::horizontal([Constraint::Length(list_width), Constraint::Fill(1)]).areas(main);
    draw_list(frame, app, list);
    draw_panel(frame, app, panel);
    frame.render_widget(notice.unwrap_or_default(), message);

    let running = app.running.as_ref().map(|running| running.index);
    let enter = if running.is_some() && running == app.selection() {
        "disconnect"
    } else {
        "connect"
    };
    let mut all = vec![
        ("Enter", enter),
        ("/", "filter"),
        ("s", "settings"),
        ("r", "routing"),
        ("c", "connections"),
        ("l", "log"),
        ("q", "quit"),
    ];
    all.retain(|&(key, _)| key != "c" || running.is_some());
    // Few need these. They still work where they do not fit. The blank at the
    // end of the line needs no room.
    for rare in ["/", "l", "s"] {
        if key_line(&all).width() > usize::from(area.width) + 1 {
            all.retain(|&(key, _)| key != rare);
        }
    }
    frame.render_widget(key_line(&all), keys);
    if let Some(modal) = &app.modal {
        draw_modal(frame, app, modal);
    }
}

fn key_line<'a>(keys: &[(&'a str, &'a str)]) -> Line<'a> {
    let mut line = Line::raw(" ");
    for (i, (key, what)) in keys.iter().enumerate() {
        line.push_span(Span::styled(*key, KEY));
        let gap = if i + 1 < keys.len() { "  " } else { " " };
        line.push_span(Span::raw(format!(" {what}{gap}")));
    }
    line
}

fn draw_title(frame: &mut Frame, app: &App, area: Rect) {
    let status = match &app.running {
        Some(running) => Span::styled(format!("● Running {} ", duration(running.since.elapsed())), GOOD),
        None => Span::styled("○ Not connected ", DIM),
    };
    let mut title = Line::from(concat!(" reality-ktls ", env!("CARGO_PKG_VERSION")).bold());
    if let Some(release) = &app.updater.newer {
        let out = Span::raw(format!("  {} is out", release.version));
        let key = [Span::raw("  "), Span::styled("u", KEY), Span::raw(" update")];
        let rest = Line::from(key.to_vec()).width() + 1 + status.width();
        if title.width() + out.width() + rest <= usize::from(area.width) {
            title.push_span(out);
        }
        title.extend(key);
    }
    frame.render_widget(title, area);
    frame.render_widget(Line::from(status).right_aligned(), area);
}

fn draw_list(frame: &mut Frame, app: &App, area: Rect) {
    let shown = app.shown();
    let block =
        Block::bordered()
            .title(" Profiles ")
            .title_bottom(key_line(&[("a", "add"), ("e", "edit"), ("d", "delete")]));
    let mut inner = block.inner(area);
    frame.render_widget(block, area);
    if app.filter.typing || app.filter.is_set() {
        let [line, rest] = Layout::vertical([Constraint::Length(1), Constraint::Fill(1)]).areas(inner);
        draw_filter(frame, &app.filter, line);
        inner = rest;
    }
    if shown.is_empty() {
        let text = if app.book.profiles.is_empty() {
            "No profiles yet. Press a to add one."
        } else {
            "Nothing matches. Esc clears the filter."
        };
        return frame.render_widget(Paragraph::new(text).style(DIM).wrap(Wrap { trim: true }), inner);
    }
    let running = app.running.as_ref().map(|running| running.index);
    let items = shown.iter().map(|&i| {
        let profile = &app.book.profiles[i];
        let mark = if running == Some(i) { "● " } else { "  " };
        ListItem::new(vec![
            Line::from(vec![Span::styled(mark, GOOD), Span::raw(&profile.label).bold()]),
            Line::styled(format!("  {}", profile.details.endpoint), DIM),
        ])
    });
    let selected = app.selection().and_then(|i| shown.iter().position(|&s| s == i));
    let list = List::new(items).highlight_style(Style::new().reversed());
    frame.render_stateful_widget(list, inner, &mut ListState::default().with_selected(selected));
}

fn draw_filter(frame: &mut Frame, filter: &Filter, area: Rect) {
    let (text, cursor) = filter.input.view(usize::from(area.width.saturating_sub(1)));
    frame.render_widget(Line::from(vec![Span::styled("/", KEY), Span::raw(text)]), area);
    if filter.typing {
        frame.set_cursor_position((area.x + 1 + cursor as u16, area.y));
    }
}

fn row<'a>(label: &'a str, value: impl Into<Span<'a>>) -> Line<'a> {
    Line::from(vec![Span::styled(format!("{label:<11}"), DIM), value.into()])
}

/// The connection, or what the selected profile would connect to.
fn draw_panel(frame: &mut Frame, app: &App, area: Rect) {
    let mut block = Block::bordered();
    let running = app.running.as_ref();
    let selected = app.selection().map(|i| &app.book.profiles[i]);
    let Some(profile) = running.map(|running| &running.profile).or(selected) else {
        return frame.render_widget(block, area);
    };
    if running.is_some() {
        let mut keys = vec![("n", "TUN"), ("p", "system proxy"), ("t", "self-test")];
        keys.retain(|&(key, _)| key != "p" || app.proxy.is_some());
        if key_line(&keys).width() > usize::from(area.width) - 2 {
            // Its row names the key as well.
            keys.pop();
        }
        block = block.title_bottom(key_line(&keys));
    }
    let block = block.title(format!(" {} ", profile.label));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let settings = &app.book.settings;
    let (socks, http) = match running {
        Some(running) => (running.engine.socks, running.engine.http),
        None => (app.book.listen, settings.http.then_some(settings.http_listen)),
    };
    let mut rows = vec![
        row("Server", profile.details.endpoint.as_str()),
        row("Transport", profile.details.security.as_str()),
        row("SOCKS5", socks.to_string()),
        row("HTTP", http.map_or("off".into(), |http| http.to_string())),
    ];
    let Some(running) = running else {
        rows.push(row("Routing", routing(&settings.routing)));
        return frame.render_widget(Paragraph::new(rows), inner);
    };
    rows.push(row(
        "System",
        match &app.proxy {
            _ if running.tun => Span::styled("all traffic (TUN)", GOOD),
            Some(proxy) if proxy.is_on() => Span::styled("on", GOOD),
            _ => Span::raw("off"),
        },
    ));
    let count = |count: &std::sync::atomic::AtomicUsize, what: &str| {
        let count = count.load(std::sync::atomic::Ordering::Relaxed);
        format!("{count} {what}{}", if count == 1 { "" } else { "s" })
    };
    let stats = &running.engine.stats;
    rows.push(row(
        "Active",
        format!(
            "{}, {}",
            count(&stats.active_connections, "connection"),
            count(&stats.spare_tunnels, "spare tunnel")
        ),
    ));
    let [direct, blocked] =
        [&stats.direct, &stats.blocked].map(|count| count.load(std::sync::atomic::Ordering::Relaxed));
    rows.push(row("Routing", format!("{direct} direct, {blocked} blocked")));
    rows.push(row(
        "Self-test",
        match &app.test {
            Test::None => Span::styled("press t", DIM),
            Test::Asking(_) => Span::raw("asking…"),
            Test::Done(None) => Span::styled("failed", BAD),
            Test::Done(Some(report)) => {
                let first = report.first.as_millis();
                let text = match report.rtt {
                    Some(rtt) => format!("{} ms (first answer {first} ms)", rtt.as_millis()),
                    None => format!("first answer {first} ms"),
                };
                Span::styled(text, GOOD)
            }
        },
    ));
    if let Some(error) = &running.last_error {
        rows.push(row("Last error", Span::styled(error.as_str(), BAD)));
    }
    let [info, traffic] = Layout::vertical([Constraint::Length(rows.len() as u16), Constraint::Fill(1)]).areas(inner);
    frame.render_widget(Paragraph::new(rows), info);
    draw_traffic(frame, running, traffic);
}

/// What becomes of connections, in a few words.
fn routing(routing: &Routing) -> String {
    let rest = match (routing.proxy_by_default, routing.private_direct) {
        (true, true) => "local network direct",
        (true, false) => "the rest through the server",
        (false, _) => "the rest direct",
    };
    match routing.block.len() + routing.direct.len() + routing.proxy.len() {
        0 => rest.replace("the rest", "all"),
        1 => format!("1 rule, {rest}"),
        rules => format!("{rules} rules, {rest}"),
    }
}

fn draw_traffic(frame: &mut Frame, running: &Running, area: Rect) {
    let stats = &running.engine.stats;
    let rows = [
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(1),
        Constraint::Fill(1),
    ];
    let [up, up_line, down, down_line] = Layout::vertical(rows).areas(area);
    let directions = [
        ("↑", &stats.tx_bytes, Color::Magenta, up, up_line),
        ("↓", &stats.rx_bytes, Color::Cyan, down, down_line),
    ];
    for (i, (arrow, total, color, text, line)) in directions.into_iter().enumerate() {
        let rates = &running.traffic.rates;
        let now = rates.front().map_or(0, |rate| rate[i]);
        let total = bytes(total.load(std::sync::atomic::Ordering::Relaxed));
        let left = Line::from(format!("{arrow} {}/s", bytes(now))).style(color);
        frame.render_widget(left, text);
        frame.render_widget(Line::styled(format!("{total} in all"), DIM).right_aligned(), text);
        let sparkline = Sparkline::default()
            .data(rates.iter().map(|rate| rate[i]))
            .direction(RenderDirection::RightToLeft)
            .style(color);
        frame.render_widget(sparkline, line);
    }
}

fn draw_log(frame: &mut Frame, log: &Log) {
    let height = frame.area().height.saturating_sub(2).max(SMALLEST.1);
    let inner = popup(frame, "Log", 120, height);
    let [text, keys] = Layout::vertical([Constraint::Fill(1), Constraint::Length(1)]).areas(inner);
    let mut rows = log.rows(text.width.into(), text.height.into());
    let newer = match log.newer() {
        0 => "newest".to_owned(),
        newer => format!("{newer} newer below"),
    };
    let mut all = vec![("↑↓", "scroll"), ("Home", "oldest"), ("End", &newer), ("Esc", "close")];
    if rows.is_empty() {
        all.drain(..3);
        rows = vec![Line::raw("Nothing has happened yet.").style(DIM)];
    }
    frame.render_widget(Paragraph::new(rows), text);
    frame.render_widget(key_line(&all), keys);
}

fn popup(frame: &mut Frame, title: &str, width: u16, height: u16) -> Rect {
    let area = frame.area();
    let area = area.centered(
        Constraint::Length(width.min(area.width - 2)),
        Constraint::Length(height.min(area.height)),
    );
    let block = Block::bordered().title(format!(" {title} ")).border_style(KEY);
    let inner = block.inner(area);
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    inner
}

fn draw_modal(frame: &mut Frame, app: &App, modal: &Modal) {
    match modal {
        Modal::Import(form) => {
            let found = super::store::find_links(form.text(0)).len();
            let help = (form.focus == 0 && found > 0)
                .then(|| format!("{found} link{} found.", if found == 1 { "" } else { "s" }));
            draw_form(frame, "Add profiles", form, help.as_deref());
        }
        Modal::Edit(form, _) => draw_form(frame, "Edit profile", form, None),
        Modal::Settings(form) => draw_form(frame, "Settings", form, None),
        Modal::Routing(form) => draw_form(frame, "Routing", form, None),
        Modal::Connections(connections) => draw_connections(frame, connections),
        Modal::Log => draw_log(frame, &app.log),
        Modal::Delete(i) => {
            let inner = popup(frame, "Delete", 56, 5);
            let lines = vec![
                Line::raw(format!(" Delete {}?", app.book.profiles[*i].label)),
                Line::default(),
                key_line(&[("Enter", "delete"), ("Esc", "cancel")]),
            ];
            frame.render_widget(Paragraph::new(lines), inner);
        }
        Modal::Update => {
            let Some(release) = &app.updater.newer else { return };
            let inner = popup(frame, "Update", 58, 7);
            let lines = vec![
                Line::raw(concat!(" This is version ", env!("CARGO_PKG_VERSION"), ".")),
                Line::raw(format!(" Install version {}?", release.version)),
                Line::raw(" It disconnects and closes the client."),
                Line::default(),
                key_line(&[("Enter", "update"), ("Esc", "cancel")]),
            ];
            frame.render_widget(Paragraph::new(lines), inner);
        }
    }
}

fn draw_connections(frame: &mut Frame, list: &Connections) {
    let active = list.rows.iter().filter(|row| row.state == State::Active).count();
    let mut title = format!("Connections: {active} active, {} recent", list.rows.len() - active);
    if list.paused {
        title += ", paused";
    }
    let inner = popup(
        frame,
        &title,
        120,
        frame.area().height.saturating_sub(2).max(SMALLEST.1),
    );
    let filtered = list.filter.is_set();
    let rows = [
        Constraint::Length(u16::from(list.filter.typing || filtered)),
        Constraint::Fill(1),
        Constraint::Length(7),
        Constraint::Length(1),
    ];
    let [filter, table, details, keys] = Layout::vertical(rows).areas(inner);
    if !filter.is_empty() {
        draw_filter(frame, &list.filter, filter);
    }
    let all = if list.filter.typing {
        vec![("Enter", "done"), ("Esc", "clear")]
    } else {
        vec![
            ("/", "filter"),
            ("p", if list.paused { "resume" } else { "pause" }),
            ("a", if list.active_only { "all" } else { "active only" }),
            ("Esc", if filtered { "clear" } else { "close" }),
        ]
    };
    frame.render_widget(key_line(&all), keys);

    let shown = list.shown();
    let selected = list.selection(&shown);
    let Some(&row) = shown.get(selected) else {
        let text = match (list.rows.is_empty(), filtered) {
            (true, _) => "None yet. They show up here when apps connect.",
            (_, true) => "Nothing matches. Esc clears the filter.",
            _ => "None is active. Press a to see the others.",
        };
        return frame.render_widget(Paragraph::new(text).style(DIM).wrap(Wrap { trim: true }), table);
    };
    draw_table(frame, &shown, selected, table);

    let when = match (row.state, row.ended) {
        (State::Active, _) => format!("active since {}, {}", list.time(row.age), duration(row.age)),
        (State::Blocked, ended) => format!("blocked at {}", list.time(ended.unwrap_or(row.age))),
        (state, ended) => {
            let ended = ended.unwrap_or_default();
            let how = if state == State::Failed { "failed" } else { "closed" };
            format!(
                "{how} at {}, after {}",
                list.time(ended),
                duration(row.age.saturating_sub(ended))
            )
        }
    };
    let detail = |label, text| Line::from(vec![Span::styled(format!("{label:<7}"), DIM), Span::raw(text)]);
    let mut lines = vec![Line::raw(row.destination()).bold()];
    lines.extend(row.flow.error.get().map(|error| Line::styled(error.as_str(), BAD)));
    lines.extend([
        detail("App", format!("{}, {}", row.flow.app, row.flow.protocol)),
        detail("Route", format!("{}, {}", row.route(), list.why(row))),
        detail("State", when),
    ]);
    let block = Block::new().borders(Borders::TOP).border_style(DIM);
    let text = Paragraph::new(lines).wrap(Wrap { trim: true }).block(block);
    frame.render_widget(text, details);
}

/// The part of the connections around the selected one.
fn draw_table(frame: &mut Frame, shown: &[&Row], selected: usize, area: Rect) {
    // The details of the selected one have the rest.
    let wide = area.width >= 72;
    let cells = |all: [Line<'static>; 6]| {
        let [destination, protocol, route, up, down, age] = all;
        let (up, down, age) = (up.right_aligned(), down.right_aligned(), age.right_aligned());
        TableRow::new(if wide {
            vec![destination, protocol, route, up, down, age]
        } else {
            vec![destination, route, up, down]
        })
    };
    let mut widths = vec![Constraint::Fill(1), 6.into(), 8.into(), 8.into()];
    if wide {
        widths.insert(1, 6.into());
        widths.push(3.into());
    }
    let room = usize::from(area.width) - if wide { 36 } else { 25 } - 2;
    let height = usize::from(area.height.saturating_sub(1));
    let first = selected
        .saturating_sub(height / 2)
        .min(shown.len().saturating_sub(height));
    let rows = shown.iter().skip(first).take(height).map(|row| {
        let (mark, mark_style, style) = match row.state {
            State::Active => ("● ", GOOD, Style::new()),
            State::Closed => ("○ ", DIM, DIM),
            State::Failed => ("× ", BAD, Style::new()),
            State::Blocked => ("○ ", BAD, DIM),
        };
        let destination = Span::raw(end_of(&row.destination(), room));
        cells([
            Line::from(vec![Span::styled(mark, mark_style), destination]),
            row.flow.protocol.into(),
            row.route().into(),
            bytes(row.up).into(),
            bytes(row.down).into(),
            short(row.age).into(),
        ])
        .style(style)
    });
    let table = Table::new(rows, widths)
        .header(cells(["  Destination", "Type", "Route", "Up", "Down", "Age"].map(Line::raw)).style(DIM))
        .row_highlight_style(Style::new().reversed());
    let mut state = TableState::new().with_selected(selected - first);
    frame.render_stateful_widget(table, area, &mut state);
}

/// As much of the end of `text` as fits.
fn end_of(text: &str, width: usize) -> String {
    if Span::raw(text).width() <= width {
        return text.to_owned();
    }
    let fits = |&(i, _): &(usize, char)| Span::raw(&text[i..]).width() < width;
    let start = text.char_indices().rev().take_while(fits).last();
    format!("…{}", start.map_or("", |(i, _)| &text[i..]))
}

fn draw_form(frame: &mut Frame, title: &str, form: &Form, help: Option<&str>) {
    let count = form.fields.len() as u16;
    let inner = popup(frame, title, 76, count + 8);
    let rows = [
        Constraint::Length(1),
        Constraint::Length(count),
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(1),
    ];
    let [_, fields, _, message, keys] = Layout::vertical(rows).areas(inner);
    let label_width = form.fields.iter().map(|field| field.label.len()).max().unwrap_or(0) as u16 + 3;
    for (i, (field, y)) in form.fields.iter().zip(fields.top()..fields.bottom()).enumerate() {
        let focused = i == form.focus;
        let label = Rect::new(fields.x + 1, y, label_width, 1);
        let width = fields.width.saturating_sub(label_width + 2);
        let value = Rect::new(label.right(), y, width, 1);
        frame.render_widget(Line::styled(field.label, if focused { KEY } else { DIM }), label);
        match &field.value {
            Value::Text(input) => {
                let (text, cursor) = input.view(usize::from(width));
                let style = if focused {
                    Style::new().underlined()
                } else {
                    Style::new()
                };
                frame.render_widget(Paragraph::new(text).style(style), value);
                if focused {
                    frame.set_cursor_position((value.x + cursor as u16, y));
                }
            }
            Value::Switch(on) => {
                let style = if focused { KEY } else { Style::new() };
                frame.render_widget(Line::styled(if *on { "[x]" } else { "[ ]" }, style), value);
            }
        }
    }
    let (text, style) = match &form.error {
        Some(error) => (error.as_str(), BAD),
        None => (help.unwrap_or(form.fields[form.focus].help), DIM),
    };
    let message = message.inner(ratatui::layout::Margin::new(1, 0));
    frame.render_widget(Paragraph::new(text).style(style).wrap(Wrap { trim: true }), message);
    let all = [("Enter", "save"), ("Tab", "next field"), ("Esc", "cancel")];
    frame.render_widget(key_line(&all), keys);
}

fn bytes(amount: u64) -> String {
    if amount < 1000 {
        return format!("{amount} B");
    }
    let mut amount = amount as f64 / 1000.0;
    let mut unit = "kB";
    for next in ["MB", "GB", "TB"] {
        // This would round to a thousand.
        if amount < 999.95 {
            break;
        }
        amount /= 1000.0;
        unit = next;
    }
    format!("{amount:.1} {unit}")
}

fn duration(time: Duration) -> String {
    let seconds = time.as_secs();
    format!("{}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)
}

/// In at most three characters, for a century or two.
fn short(time: Duration) -> String {
    let seconds = time.as_secs();
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m", seconds / 60),
        3600..86_400 => format!("{}h", seconds / 3600),
        _ => format!("{}d", seconds / 86_400),
    }
}

#[cfg(test)]
mod tests;
