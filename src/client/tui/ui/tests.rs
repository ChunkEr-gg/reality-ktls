use super::super::super::route::Route;
use super::super::app::tests::{Fixture, REALITY, TLS, fixture};
use super::super::connections::tests as connections;
use super::super::probe::Report;
use super::*;
use crate::update::Version;
use crossterm::event::KeyCode;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

/// The screen as lines of text.
fn screen(app: &App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| draw(frame, app)).unwrap();
    let buffer = terminal.backend().buffer();
    let rows = buffer.content.chunks(usize::from(width).max(1));
    rows.map(|row| {
        row.iter()
            .map(|cell| cell.symbol())
            .collect::<String>()
            .trim_end()
            .to_owned()
            + "\n"
    })
    .collect()
}

#[track_caller]
fn shows(f: &Fixture, texts: &[&str]) {
    let screen = screen(&f.app, 80, 24);
    for text in texts {
        assert!(screen.contains(text), "no {text:?} in:\n{screen}");
    }
}

#[test]
fn profiles_and_their_details_fit_a_small_terminal() {
    let mut f = fixture(&[REALITY, TLS]);
    shows(
        &f,
        &[
            concat!("reality-ktls ", env!("CARGO_PKG_VERSION")),
            "Not connected",
            "Profiles",
            "Home",
            "The office",
            "127.0.0.1:2",
            "Server     127.0.0.1:1",
            "Transport  REALITY + Vision, as Chrome",
            "a add",
            "e edit",
            "d delete",
            "Enter connect",
            "/ filter",
            "s settings",
            "r routing",
            "l log",
            "q quit",
        ],
    );
    f.press(KeyCode::Down);
    shows(&f, &["Transport  TLS 1.3"]);
    f.press(KeyCode::Char('/'));
    f.write("off");
    let text = screen(&f.app, 80, 24);
    assert!(text.contains("/off") && !text.contains("Home"), "{text}");
}

#[test]
fn a_connection_shows_what_it_does() {
    let mut f = fixture(&[REALITY, TLS]);
    f.press(KeyCode::Enter);
    let running = f.app.running.as_mut().unwrap();
    let (socks, http) = (running.engine.socks, running.engine.http.unwrap());
    running.engine.stats.tx_bytes.store(1_500, Ordering::Relaxed);
    running.engine.stats.rx_bytes.store(34_100_000, Ordering::Relaxed);
    running.engine.stats.active_connections.store(3, Ordering::Relaxed);
    running.engine.stats.spare_tunnels.store(4, Ordering::Relaxed);
    running.engine.stats.direct.store(12, Ordering::Relaxed);
    running.engine.stats.blocked.store(1, Ordering::Relaxed);
    running.traffic.rates.extend([[1_000, 2_000_000], [0, 1_000_000]]);
    running.last_error = Some("SOCKS5 session: early eof".into());
    running.since -= Duration::from_secs(3_725);
    f.app.test = Test::Done(Some(Report {
        first: Duration::from_millis(210),
        rtt: Some(Duration::from_micros(38_400)),
    }));
    // Whatever is selected, the panel is about the connection.
    f.press(KeyCode::Down);
    shows(
        &f,
        &[
            "Running 1:02:05",
            "● Home",
            "Transport  REALITY + Vision, as Chrome",
            &format!("SOCKS5     {socks}"),
            &format!("HTTP       {http}"),
            "System     off",
            "Active     3 connections, 4 spare tunnels",
            "Routing    12 direct, 1 blocked",
            "Self-test  38 ms (first answer 210 ms)",
            "Last error SOCKS5 session: early eof",
            "↑ 1.0 kB/s",
            "1.5 kB",
            "↓ 2.0 MB/s",
            "34.1 MB",
            "█",
            "p system proxy",
            "t self-test",
            "Enter connect",
        ],
    );
    f.press(KeyCode::Up);
    f.press(KeyCode::Char('p'));
    shows(
        &f,
        &["System     on", "Enter disconnect", "The system uses the client now."],
    );
    f.press(KeyCode::Char('l'));
    shows(&f, &["Log", "Home is ready on"]);
    f.press(KeyCode::Char('l'));
    f.app.test = Test::Done(None);
    f.app.proxy = None;
    shows(&f, &["Self-test  failed", "System     off", "n TUN"]);
    assert!(!screen(&f.app, 80, 24).contains("p system proxy"));
    f.app.running.as_mut().unwrap().tun = true;
    shows(&f, &["System     all traffic (TUN)"]);
}

#[test]
fn forms_show_their_fields_the_help_and_the_error() {
    let mut f = fixture(&[]);
    shows(&f, &["Add profiles", "Links", "TLS pin", "Enter save", "Esc cancel"]);
    f.app.paste(&format!("{REALITY}\n{TLS}\n"));
    shows(&f, &["2 links found", "server.test"]);
    f.press(KeyCode::Esc);
    f.app.paste(TLS);
    shows(&f, &["1 link found"]);
    f.press(KeyCode::Tab);
    f.write("zz");
    f.press(KeyCode::Enter);
    let Some(Modal::Import(form)) = &f.app.modal else {
        panic!()
    };
    let error = form.error.clone().unwrap();
    shows(&f, &["zz", &error[..20]]);
    f.press(KeyCode::Esc);
    shows(&f, &["No profiles yet. Press a to"]);

    let mut f = fixture(&[REALITY]);
    f.press(KeyCode::Char('s'));
    shows(
        &f,
        &[
            "Settings",
            "SOCKS5 address",
            "127.0.0.1:0",
            "HTTP proxy",
            "[x]",
            "Spare tunnels",
            "Connections",
            "1024",
            "Look for updates",
            "TUN on connect",
            "System proxy on connect",
            "[ ]",
        ],
    );
    f.press(KeyCode::Esc);
    f.press(KeyCode::Char('e'));
    shows(&f, &["Edit profile", "Name", "Home", "Link", "TLS pin"]);
    f.press(KeyCode::Esc);
    f.press(KeyCode::Char('d'));
    shows(&f, &["Delete Home?", "Enter delete", "Esc cancel"]);
}

#[test]
fn the_routing_is_shown_in_short() {
    let mut f = fixture(&[REALITY]);
    let two = || vec!["ads.test".to_string(), "port:25".into()];
    for (proxy_by_default, private_direct, block, text) in [
        (true, true, vec![], "local network direct"),
        (true, false, vec![], "all through the server"),
        (true, true, two(), "2 rules, local network direct"),
        (true, false, two()[1..].to_vec(), "1 rule, the rest through the server"),
        (false, true, vec![], "all direct"),
        (false, false, two(), "2 rules, the rest direct"),
    ] {
        f.app.book.settings.routing = Routing {
            proxy_by_default,
            private_direct,
            block,
            ..Routing::default()
        };
        shows(&f, &[&format!("Routing    {text}")]);
    }
    f.press(KeyCode::Char('r'));
    shows(
        &f,
        &[
            "Routing",
            "Server by default",
            "Local network direct",
            "Announced domains",
            "Block",
            "ads.test, port:25",
            "Direct",
            "Proxy",
        ],
    );
    // The help of no field is cut.
    for _ in 0..6 {
        f.press(KeyCode::Tab);
        for width in [60, 80] {
            let Some(Modal::Routing(form)) = &f.app.modal else {
                panic!()
            };
            let help = form.fields[form.focus].help;
            let last = help.split(' ').next_back().unwrap();
            let text = screen(&f.app, width, 16);
            assert!(text.contains(last), "no {last:?} in:\n{text}");
        }
    }
}

#[test]
fn a_narrow_window_has_the_keys_that_matter() {
    let mut f = fixture(&[REALITY]);
    f.press(KeyCode::Enter);
    let rest = ["s settings", "l log", "/ filter"];
    for (width, more) in [(60, 0), (63, 1), (70, 2), (80, 3)] {
        let text = screen(&f.app, width, 24);
        let keys = text.lines().last().unwrap();
        for key in ["Enter disconnect", "r routing", "c connections", "q quit"] {
            assert!(keys.contains(key), "{keys}");
        }
        for (i, key) in rest.into_iter().enumerate() {
            assert_eq!(keys.contains(key), i < more, "{width}: {keys}");
        }
    }
    f.press(KeyCode::Enter);
    for (width, filter) in [(60, false), (80, true)] {
        let text = screen(&f.app, width, 24);
        let keys = text.lines().last().unwrap();
        for key in ["Enter connect", "s settings", "r routing", "l log", "q quit"] {
            assert!(keys.contains(key), "{keys}");
        }
        assert_eq!(keys.contains("/ filter"), filter, "{width}: {keys}");
        assert!(!keys.contains("connections"));
    }
}

#[test]
fn the_log_scrolls_in_a_window_of_its_own() {
    let mut f = fixture(&[REALITY]);
    f.press(KeyCode::Char('l'));
    shows(&f, &["Log", "Nothing has happened yet.", "Esc close"]);
    for i in 100..200 {
        f.app.say(format!("line {i}."));
    }
    for (width, height) in [(60, 16), (80, 24), (130, 40)] {
        let text = screen(&f.app, width, height);
        assert!(text.contains("line 199.") && !text.contains("line 100."), "{text}");
        f.press(KeyCode::Up);
        let text = screen(&f.app, width, height);
        assert!(
            text.contains("End 1 newer below") && text.contains("Esc close"),
            "{text}"
        );
        assert!(text.contains("line 198.") && !text.contains("line 199."), "{text}");
        f.press(KeyCode::Home);
        let text = screen(&f.app, width, height);
        assert!(text.contains("line 100.") && !text.contains("line 198."), "{text}");
        // A window that grows has room for all of them.
        let text = screen(&f.app, 200, 200);
        assert!(text.contains("line 100.") && text.contains("End newest"), "{text}");
        f.press(KeyCode::End);
    }
    // It opens at the end.
    f.press(KeyCode::Up);
    f.press(KeyCode::Esc);
    f.press(KeyCode::Char('l'));
    shows(&f, &["line 199."]);
}

#[test]
fn connections_are_listed_with_the_details_of_one() {
    let mut f = fixture(&[REALITY]);
    f.press(KeyCode::Enter);
    f.press(KeyCode::Char('c'));
    shows(&f, &["Connections: 0 active", "None yet.", "Esc close"]);
    let stats = Arc::clone(&f.app.running.as_ref().unwrap().engine.stats);
    let web = connections::open(
        &stats,
        50_001,
        "SOCKS5",
        connections::to("www.example.com"),
        Route::Proxy,
    );
    web.sent(1_500);
    web.received(34_100_000);
    let long = format!("{}.cdn.example.net", "a".repeat(60));
    let refused = connections::open(&stats, 50_002, "HTTP", connections::to(&long), Route::Proxy);
    refused.fail(&std::io::Error::other("Connection refused"));
    drop(refused);
    f.app.tick(Instant::now() + Duration::from_secs(75));

    for (width, height) in [(60, 16), (80, 24), (130, 40)] {
        let text = screen(&f.app, width, height);
        for part in [
            "Connections: 1 active, 1 recent",
            "Destination",
            "Route",
            "● www.example.com:443",
            "1.5 kB",
            "34.1 MB",
            "× ",
            // The end of a name says more than its start.
            "cdn.example.net:443",
            "127.0.0.1:50002, HTTP",
            "proxy, by default",
            "failed at ",
            "Connection refused",
            "/ filter",
            "p pause",
            "a active only",
            "Esc close",
        ] {
            assert!(text.contains(part), "no {part:?} in:\n{text}");
        }
        for part in ["SOCKS5", "1m"] {
            assert_eq!(text.contains(part), width > 60, "{part:?} in:\n{text}");
        }
    }
    f.press(KeyCode::Down);
    shows(
        &f,
        &[
            "127.0.0.1:50001, SOCKS5",
            "proxy, by default",
            "active since ",
            "0:01:15",
        ],
    );
    f.press(KeyCode::Char('p'));
    shows(&f, &["1 recent, paused", "p resume"]);
    f.press(KeyCode::Char('a'));
    shows(&f, &["a all"]);
    assert!(!screen(&f.app, 80, 24).contains("example.net"));
    f.press(KeyCode::Char('/'));
    f.write("nowhere");
    shows(&f, &["/nowhere", "Nothing matches.", "Enter done", "Esc clear"]);
}

#[test]
fn the_selected_connection_is_always_in_sight() {
    let mut f = fixture(&[REALITY]);
    f.press(KeyCode::Enter);
    let stats = Arc::clone(&f.app.running.as_ref().unwrap().engine.stats);
    let _open: Vec<_> = (100..150)
        .map(|i| connections::open(&stats, i, "HTTP", connections::to(&format!("no{i}.test")), Route::Proxy))
        .collect();
    f.press(KeyCode::Char('c'));
    for i in (100..150).rev() {
        for height in [16, 24] {
            let text = screen(&f.app, 60, height);
            assert!(text.contains(&format!("● no{i}.test")), "{i}:\n{text}");
            assert!(text.contains(&format!("127.0.0.1:{i}")), "{i}:\n{text}");
            // No row is wasted at the ends.
            let rows = text.matches("● no").count();
            assert_eq!(rows, usize::from(height) - if height > 16 { 13 } else { 11 }, "{text}");
        }
        f.press(KeyCode::Down);
    }
}

#[test]
fn a_newer_version_is_in_the_title() {
    let mut f = fixture(&[REALITY]);
    assert!(!screen(&f.app, 80, 24).contains("update"));
    f.app.updater.newer = Some(crate::update::tests::newer().newest().unwrap().unwrap());
    shows(&f, &["999.0.0 is out", "u update", "Not connected"]);
    // Prereleases have longer names, which fit a window of the usual size.
    f.app.updater.newer.as_mut().unwrap().version = Version::parse("2.0.0-alpha.17").unwrap();
    shows(&f, &["2.0.0-alpha.17 is out", "u update", "Not connected"]);
    f.app.updater.newer = Some(crate::update::tests::newer().newest().unwrap().unwrap());
    f.press(KeyCode::Enter);
    let running = f.app.running.as_mut().unwrap();
    running.since -= Duration::from_secs(360_000);
    for width in [60, 70, 80, 130] {
        let text = screen(&f.app, width, 24);
        let title = text.lines().next().unwrap();
        for part in [env!("CARGO_PKG_VERSION"), "u update", "Running 100:00:0"] {
            assert!(title.contains(part), "{title}");
        }
    }
    f.press(KeyCode::Char('u'));
    shows(
        &f,
        &[
            "Update",
            env!("CARGO_PKG_VERSION"),
            "999.0.0",
            "closes",
            "Enter update",
            "Esc cancel",
        ],
    );
}

#[test]
fn a_long_notice_is_not_cut() {
    let mut f = fixture(&[REALITY]);
    f.app
        .complain(format!("{} the end.", "The system proxy failed.".repeat(6)));
    shows(&f, &["the end.", "q quit"]);
}

#[test]
fn every_size_can_be_drawn() {
    let mut f = fixture(&[REALITY, TLS]);
    f.press(KeyCode::Enter);
    f.app.running.as_mut().unwrap().traffic.rates.extend([[u64::MAX; 2]; 3]);
    assert!(screen(&f.app, 59, 24).contains("60 x 16"));
    f.app.updater.newer = Some(crate::update::tests::newer().newest().unwrap().unwrap());
    let stats = Arc::clone(&f.app.running.as_ref().unwrap().engine.stats);
    let name = "wide-世界.".repeat(30);
    let _open = [(); 60].map(|()| {
        let flow = connections::open(&stats, 1, "SOCKS5", connections::to(&name), Route::Proxy);
        flow.sent(usize::MAX);
        flow
    });
    for key in ['l', 'a', 's', 'r', 'd', 'u', 'c', '/'] {
        if key != 'l' {
            f.press(KeyCode::Esc);
        }
        f.press(KeyCode::Char(key));
        f.app.paste(&"wide 世界 ".repeat(40));
        for width in [0, 1, 59, 60, 61, 80, 130] {
            for height in [0, 1, 15, 16, 17, 24, 50] {
                screen(&f.app, width, height);
            }
        }
    }
}

#[test]
fn amounts_are_short() {
    for (amount, text) in [
        (0, "0 B"),
        (999, "999 B"),
        (1_000, "1.0 kB"),
        (999_949, "999.9 kB"),
        (999_950, "1.0 MB"),
        (12_345_678_901, "12.3 GB"),
        (u64::MAX, "18446744.1 TB"),
    ] {
        assert_eq!(bytes(amount), text);
    }
}
