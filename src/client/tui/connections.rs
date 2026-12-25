//! The list of connections. Nothing is noted for it unless it is open.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::super::ClientStats;
use super::super::flows::{Flow, List};
use super::super::route::{Route, Routes};
use super::app::clock;
use super::input::Input;
use crate::session::vless::Address;

/// A page is about what the smallest window shows.
const PAGE: isize = 7;

pub struct Connections {
    list: List,
    routes: Arc<Routes>,
    /// All of them, the newest first, as they were at the last look.
    pub rows: Vec<Row>,
    looked: Instant,
    /// The number of the selected one. Without it the newest is.
    selected: Option<u64>,
    pub filter: Input,
    /// Whether keys go to the filter.
    pub filtering: bool,
    pub paused: bool,
    pub active_only: bool,
}

pub struct Row {
    pub flow: Arc<Flow>,
    pub state: State,
    pub up: u64,
    pub down: u64,
    /// How long ago it began.
    pub age: Duration,
    /// How long ago it ended, if it did.
    pub ended: Option<Duration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Active,
    Closed,
    Failed,
    Blocked,
}

impl Row {
    fn new(flow: Arc<Flow>, now: Instant) -> Self {
        let ended = flow.ended.get().map(|&ended| now.saturating_duration_since(ended));
        let state = match (flow.route, ended) {
            // An app may go on sending datagrams that go nowhere.
            (Route::Block, _) => State::Blocked,
            _ if flow.error.get().is_some() => State::Failed,
            (_, Some(_)) => State::Closed,
            _ => State::Active,
        };
        Row {
            state,
            up: flow.up.load(Ordering::Relaxed),
            down: flow.down.load(Ordering::Relaxed),
            age: now.saturating_duration_since(flow.since),
            ended,
            flow,
        }
    }

    pub fn destination(&self) -> String {
        let (address, port) = &self.flow.dest;
        match address {
            Address::V4(ip) => SocketAddr::new((*ip).into(), *port).to_string(),
            Address::V6(ip) => SocketAddr::new((*ip).into(), *port).to_string(),
            Address::Domain(name) => format!("{name}:{port}"),
        }
    }

    pub fn route(&self) -> &'static str {
        match self.flow.route {
            Route::Proxy => "proxy",
            Route::Direct => "direct",
            Route::Block => "block",
        }
    }
}

impl Connections {
    pub fn open(stats: &Arc<ClientStats>, routes: &Arc<Routes>) -> Self {
        Connections {
            list: List::open(stats),
            routes: Arc::clone(routes),
            rows: Vec::new(),
            looked: Instant::now(),
            selected: None,
            filter: Input::default(),
            filtering: false,
            paused: false,
            active_only: false,
        }
    }

    /// Looks again, unless it is paused.
    pub fn refresh(&mut self, now: Instant) {
        if !self.paused {
            self.rows = self.list.flows().into_iter().map(|flow| Row::new(flow, now)).collect();
            self.looked = now;
        }
    }

    /// Those that the filter lets through.
    pub fn shown(&self) -> Vec<&Row> {
        let words = self.filter.text().to_lowercase();
        let fits = |row: &Row| {
            if self.active_only && row.state != State::Active {
                return false;
            }
            if words.is_empty() {
                return true;
            }
            let Flow { app, protocol, .. } = &*row.flow;
            let text = format!("{} {app} {protocol} {}", row.destination(), row.route()).to_lowercase();
            words.split_whitespace().all(|word| text.contains(word))
        };
        self.rows.iter().filter(|row| fits(row)).collect()
    }

    /// Which of those shown is selected. If it is gone, the next older one is.
    pub fn selection(&self, shown: &[&Row]) -> usize {
        let newer = |row: &&Row| self.selected.is_some_and(|selected| row.flow.number > selected);
        shown.partition_point(newer).min(shown.len().saturating_sub(1))
    }

    fn select(&mut self, step: isize) {
        let shown = self.shown();
        let to = self.selection(&shown).saturating_add_signed(step);
        let to = to.min(shown.len().saturating_sub(1));
        self.selected = shown.get(to).filter(|_| to > 0).map(|row| row.flow.number);
    }

    /// The time of day so long before the last look.
    pub fn time(&self, ago: Duration) -> String {
        clock(ago + self.looked.elapsed())
    }

    /// What decided about the route.
    pub fn why(&self, row: &Row) -> String {
        self.routes.why(&row.flow.dest).1.to_string()
    }

    pub fn paste(&mut self, text: &str) {
        if self.filtering {
            self.filter.insert(text);
        }
    }

    /// Returns whether it stays open.
    pub fn key(&mut self, key: KeyEvent) -> bool {
        if self.filtering {
            match key.code {
                KeyCode::Enter => self.filtering = false,
                KeyCode::Esc | KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown => {}
                _ => {
                    self.filter.key(key);
                }
            }
        } else if key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) {
            return true;
        }
        let code = match key.code {
            KeyCode::Char(_) if self.filtering => return true,
            KeyCode::Char(c) => KeyCode::Char(c.to_ascii_lowercase()),
            code => code,
        };
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.select(-1),
            KeyCode::Down | KeyCode::Char('j') => self.select(1),
            KeyCode::PageUp => self.select(-PAGE),
            KeyCode::PageDown => self.select(PAGE),
            KeyCode::Home if !self.filtering => self.select(isize::MIN),
            KeyCode::End if !self.filtering => self.select(isize::MAX),
            KeyCode::Esc if self.filtering || !self.filter.text().is_empty() => {
                self.filtering = false;
                self.filter = Input::default();
            }
            KeyCode::Esc | KeyCode::Char('c') => return false,
            KeyCode::Char('/') => self.filtering = true,
            KeyCode::Char('a') => self.active_only = !self.active_only,
            KeyCode::Char('p' | ' ') => {
                self.paused = !self.paused;
                self.refresh(Instant::now());
            }
            _ => {}
        }
        true
    }
}

#[cfg(test)]
pub mod tests {
    use super::super::super::flows::Open;
    use super::super::super::route::Routing;
    use super::super::super::socks::Destination;
    use super::*;
    use std::path::Path;

    pub fn to(name: &str) -> Destination {
        (Address::Domain(name.into()), 443)
    }

    pub fn open(stats: &Arc<ClientStats>, app: u16, protocol: &'static str, dest: Destination, route: Route) -> Open {
        Open::new(stats, SocketAddr::from(([127, 0, 0, 1], app)), protocol, dest, route)
    }

    fn start() -> (Arc<ClientStats>, Connections) {
        let stats = Arc::<ClientStats>::default();
        let routing = Routing {
            direct: vec!["direct.test".into()],
            block: vec!["ads.test".into()],
            ..Routing::default()
        };
        let routes = Arc::new(Routes::new(&routing, Path::new("/")).unwrap());
        let connections = Connections::open(&stats, &routes);
        (stats, connections)
    }

    impl Connections {
        fn press(&mut self, code: KeyCode) -> bool {
            self.key(KeyEvent::from(code))
        }

        fn write(&mut self, text: &str) {
            for c in text.chars() {
                assert!(self.press(KeyCode::Char(c)));
            }
        }

        fn look(&mut self) {
            self.refresh(Instant::now());
        }

        fn names(&self) -> Vec<String> {
            let name = |row: &&Row| row.destination().replace(":443", "");
            self.shown().iter().map(name).collect()
        }

        fn selected(&self) -> String {
            self.names().swap_remove(self.selection(&self.shown()))
        }
    }

    #[test]
    fn the_selection_follows_the_newest_or_stays_where_it_was_put() {
        let (stats, mut list) = start();
        let tcp = |name: &str| open(&stats, 5000, "SOCKS5", to(name), Route::Proxy);
        let _open = ["1", "2", "3"].map(tcp);
        list.look();
        assert_eq!(list.names(), ["3", "2", "1"]);
        assert_eq!(list.selected(), "3");
        let _four = tcp("4");
        list.look();
        assert_eq!(list.selected(), "4");

        list.press(KeyCode::Down);
        list.press(KeyCode::Char('j'));
        assert_eq!(list.selected(), "2");
        let _five = tcp("5");
        list.look();
        assert_eq!(list.selected(), "2");
        list.press(KeyCode::Char('k'));
        assert_eq!(list.selected(), "3");
        list.press(KeyCode::PageDown);
        list.press(KeyCode::Down);
        assert_eq!(list.selected(), "1");
        // Up to the first one is back to the newest.
        list.press(KeyCode::PageUp);
        let _six = tcp("6");
        list.look();
        assert_eq!(list.selected(), "6");
        list.press(KeyCode::End);
        assert_eq!(list.selected(), "1");
        list.press(KeyCode::Home);
        assert_eq!(list.selected(), "6");
    }

    #[test]
    fn the_filter_takes_any_part_of_what_is_shown() {
        let (stats, mut list) = start();
        let v6 = (Address::V6("2001:db8::1".parse().unwrap()), 53);
        let _open = [
            open(&stats, 5001, "SOCKS5", to("www.example.com"), Route::Proxy),
            open(&stats, 5002, "HTTP", to("direct.test"), Route::Direct),
            open(&stats, 5003, "XUDP", v6, Route::Proxy),
        ];
        drop(open(&stats, 5004, "HTTP", to("ads.test"), Route::Block));
        list.look();
        for (filter, names) in [
            ("EXAMPLE", &["www.example.com"][..]),
            ("http", &["ads.test", "direct.test"]),
            ("http direct", &["direct.test"]),
            ("127.0.0.1:5003", &["[2001:db8::1]:53"]),
            ("db8", &["[2001:db8::1]:53"]),
            ("block", &["ads.test"]),
            ("proxy", &["[2001:db8::1]:53", "www.example.com"]),
            ("nothing", &[]),
        ] {
            list.press(KeyCode::Char('/'));
            list.write(filter);
            assert_eq!(list.names(), names, "{filter}");
            // Letters are keys again after Enter.
            list.press(KeyCode::Enter);
            list.press(KeyCode::Down);
            assert!(!list.filtering && list.filter.text() == filter);
            assert!(list.press(KeyCode::Esc), "it clears the filter first");
            assert_eq!(list.names().len(), 4);
        }
        list.press(KeyCode::Char('/'));
        list.write("cap");
        assert_eq!(
            (list.filter.text(), list.paused, list.active_only),
            ("cap", false, false)
        );
        assert!(list.press(KeyCode::Esc));
        assert!(!list.filtering && list.filter.text().is_empty());
        assert!(!list.press(KeyCode::Esc));
        assert!(!list.press(KeyCode::Char('c')));
        assert!(!list.press(KeyCode::Char('C')));
    }

    #[test]
    fn it_can_stand_still_and_leave_out_what_is_over() {
        let (stats, mut list) = start();
        let first = open(&stats, 5001, "SOCKS5", to("first"), Route::Proxy);
        first.sent(10);
        drop(open(&stats, 5002, "SOCKS5", to("over"), Route::Proxy));
        let failed = open(&stats, 5003, "SOCKS5", to("failed"), Route::Proxy);
        failed.fail(&std::io::Error::other("no"));
        drop(failed);
        drop(open(&stats, 5004, "SOCKS5", to("ads.test"), Route::Block));
        let blocked = open(&stats, 5005, "UDP", to("ads.test"), Route::Block);
        list.look();
        let states: Vec<_> = list.rows.iter().map(|row| (row.state, row.ended.is_some())).collect();
        use State::{Active, Blocked, Closed, Failed};
        let expected = [
            (Blocked, false),
            (Blocked, true),
            (Failed, true),
            (Closed, true),
            (Active, false),
        ];
        assert_eq!(states, expected);
        drop(blocked);

        list.press(KeyCode::Char('a'));
        assert_eq!(list.names(), ["first"]);
        for key in ['p', ' '] {
            list.look();
            list.press(KeyCode::Char(key));
            assert!(list.paused);
            first.sent(5);
            let _new = open(&stats, 5006, "SOCKS5", to("new"), Route::Proxy);
            let before = list.rows[list.rows.len() - 1].up;
            list.look();
            assert_eq!(
                (list.names(), list.rows[list.rows.len() - 1].up),
                (vec!["first".into()], before)
            );
            // It does not wait for the next look.
            list.press(KeyCode::Char(key));
            assert!(!list.paused);
            assert_eq!(list.names(), ["new", "first"]);
            assert_eq!(list.rows[list.rows.len() - 1].up, before + 5);
        }
        list.press(KeyCode::Char('a'));
        assert_eq!(list.names().len(), 7);
    }

    #[test]
    fn times_stand_still_with_the_list() {
        let (_stats, mut list) = start();
        let minute = Duration::from_secs(60);
        list.refresh(Instant::now() - minute);
        list.paused = true;
        list.look();
        // The clock may move on in between.
        let expected = [clock(minute), list.time(Duration::ZERO), clock(minute)];
        assert!(expected[1] == expected[0] || expected[1] == expected[2], "{expected:?}");
    }

    #[test]
    fn it_tells_which_rule_decided() {
        let (stats, mut list) = start();
        let _open = [
            open(&stats, 1, "HTTP", to("a.direct.test"), Route::Direct),
            open(&stats, 1, "HTTP", to("other.test"), Route::Proxy),
        ];
        list.look();
        let why: Vec<_> = list.rows.iter().map(|row| list.why(row)).collect();
        assert_eq!(why, ["by default", "rule direct.test"]);
    }
}
