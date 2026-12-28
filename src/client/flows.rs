//! The connections of apps one by one, for whoever opens a list of them.
//!
//! A list has to start with what is open already, so each TCP connection has
//! its record here, for as long as it lasts and no longer. Where datagrams go
//! and what has ended is only noted while there is a list.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use super::route::Route;
use super::socks::Destination;
use super::stats::ClientStats;
use crate::session::vless::Address;

/// How many of those that have ended a list remembers.
const RECENT: usize = 500;
/// How many destinations of one UDP association a list has at a time.
const DESTINATIONS: usize = 256;

#[derive(Default)]
pub struct Flows {
    /// The number of the list that is open, or 0.
    list: AtomicU64,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The last number given to a flow or a list.
    number: u64,
    open: BTreeMap<u64, Arc<Flow>>,
    recent: VecDeque<Arc<Flow>>,
}

/// A TCP connection, or the datagrams between an app and one destination.
pub struct Flow {
    /// Later ones have higher numbers.
    pub number: u64,
    pub app: SocketAddr,
    pub protocol: &'static str,
    pub dest: Destination,
    pub route: Route,
    pub since: Instant,
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub ended: OnceLock<Instant>,
    pub error: OnceLock<String>,
    /// The only list that shows it, or 0 for every one.
    list: u64,
}

impl Flow {
    pub(super) fn sent(&self, bytes: usize) {
        self.up.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(super) fn received(&self, bytes: usize) {
        self.down.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

impl Flows {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("a panic ends the whole program")
    }

    fn list(&self) -> u64 {
        self.list.load(Ordering::Relaxed)
    }
}

/// A flow that has not ended. Dropping it is its end.
pub(super) struct Open {
    stats: Arc<ClientStats>,
    flow: Arc<Flow>,
}

impl Deref for Open {
    type Target = Flow;

    fn deref(&self) -> &Flow {
        &self.flow
    }
}

impl Open {
    pub(super) fn new(
        stats: &Arc<ClientStats>,
        app: SocketAddr,
        protocol: &'static str,
        dest: Destination,
        route: Route,
    ) -> Self {
        Self::on(stats, 0, app, protocol, dest, route)
    }

    fn on(
        stats: &Arc<ClientStats>,
        list: u64,
        app: SocketAddr,
        protocol: &'static str,
        dest: Destination,
        route: Route,
    ) -> Self {
        let flows = &stats.flows;
        let mut state = flows.state();
        state.number += 1;
        let number = state.number;
        let flow = Arc::new(Flow {
            number,
            app,
            protocol,
            dest,
            route,
            since: Instant::now(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            ended: OnceLock::new(),
            error: OnceLock::new(),
            list,
        });
        if list == 0 || list == flows.list() {
            state.open.insert(number, Arc::clone(&flow));
        }
        drop(state);
        Open {
            stats: Arc::clone(stats),
            flow,
        }
    }

    /// Why it is about to end. The first reason counts.
    pub(super) fn fail(&self, why: &io::Error) {
        if self.stats.flows.list() != 0 {
            let _ = self.flow.error.set(why.to_string());
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        let flows = &self.stats.flows;
        let mut state = flows.state();
        if state.open.remove(&self.flow.number).is_some() && flows.list() != 0 {
            let _ = self.flow.ended.set(Instant::now());
            if state.recent.len() == RECENT {
                state.recent.pop_front();
            }
            state.recent.push_back(Arc::clone(&self.flow));
        }
    }
}

/// The destinations of one UDP association.
pub(super) struct Association {
    stats: Arc<ClientStats>,
    listed: RefCell<Listed>,
}

#[derive(Default)]
struct Listed {
    /// Which list these are for.
    list: u64,
    flows: HashMap<Destination, Open>,
    last: Option<Destination>,
}

impl Association {
    pub(super) fn new(stats: &Arc<ClientStats>) -> Self {
        Association {
            stats: Arc::clone(stats),
            listed: RefCell::default(),
        }
    }

    /// Whether anybody wants to know about datagrams.
    pub(super) fn listed(&self) -> bool {
        self.stats.flows.list() != 0
    }

    /// `n` bytes from the app to `dest`.
    pub(super) fn sent(&self, app: SocketAddr, protocol: &'static str, dest: &Destination, route: Route, n: usize) {
        let list = self.stats.flows.list();
        let mut listed = self.listed.borrow_mut();
        if listed.list != list {
            *listed = Listed {
                list,
                ..Listed::default()
            };
        }
        if list == 0 {
            return;
        }
        if !listed.flows.contains_key(dest) {
            if listed.flows.len() == DESTINATIONS {
                let first = listed.flows.iter().min_by_key(|(_, flow)| flow.number);
                let first = first.map(|(dest, _)| dest.clone());
                first.map(|dest| listed.flows.remove(&dest));
            }
            let flow = Open::on(&self.stats, list, app, protocol, dest.clone(), route);
            listed.flows.insert(dest.clone(), flow);
        }
        listed.flows[dest].sent(n);
        if listed.last.as_ref() != Some(dest) {
            listed.last = Some(dest.clone());
        }
    }

    /// `n` bytes to the app. What comes from an address the app has not named
    /// is an answer to a name, most likely the last one.
    pub(super) fn received(&self, from: &Destination, n: usize) {
        let listed = self.listed.borrow();
        if listed.list == 0 || listed.list != self.stats.flows.list() {
            return;
        }
        let last = || listed.last.as_ref().and_then(|dest| listed.flows.get(dest));
        if let Some(flow) = listed.flows.get(from).or_else(last) {
            flow.received(n);
        }
    }
}

/// Shows what is open and what ends from now on. There is one at a time.
#[cfg(any(test, feature = "tui"))]
pub struct List(Arc<ClientStats>);

#[cfg(any(test, feature = "tui"))]
impl List {
    pub fn open(stats: &Arc<ClientStats>) -> Self {
        let mut state = stats.flows.state();
        state.number += 1;
        stats.flows.list.store(state.number, Ordering::Relaxed);
        drop(state);
        List(Arc::clone(stats))
    }

    /// The latest first.
    pub fn flows(&self) -> Vec<Arc<Flow>> {
        let state = self.0.flows.state();
        let mut flows: Vec<_> = state.open.values().chain(&state.recent).cloned().collect();
        drop(state);
        flows.sort_unstable_by_key(|flow| std::cmp::Reverse(flow.number));
        flows
    }
}

#[cfg(any(test, feature = "tui"))]
impl Drop for List {
    fn drop(&mut self) {
        let mut state = self.0.flows.state();
        self.0.flows.list.store(0, Ordering::Relaxed);
        state.recent = VecDeque::new();
        state.open.retain(|_, flow| flow.list == 0);
    }
}

/// How people write a destination. Apps choose the names, so nothing in them
/// may reach a terminal as a command.
pub fn written((address, port): &Destination) -> String {
    match address {
        Address::Domain(name) => format!("{}:{port}", name.escape_debug()),
        Address::V4(ip) => format!("{ip}:{port}"),
        Address::V6(ip) => format!("[{ip}]:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to(name: &str) -> Destination {
        (Address::Domain(name.into()), 443)
    }

    fn app() -> SocketAddr {
        "127.0.0.1:5000".parse().unwrap()
    }

    fn tcp(stats: &Arc<ClientStats>, name: &str) -> Open {
        Open::new(stats, app(), "SOCKS5", to(name), Route::Proxy)
    }

    fn names(list: &List) -> Vec<String> {
        let name = |flow: &Arc<Flow>| match &flow.dest.0 {
            Address::Domain(name) => format!("{name}{}", if flow.ended.get().is_some() { " ended" } else { "" }),
            _ => unreachable!(),
        };
        list.flows().iter().map(name).collect()
    }

    fn bytes(list: &List, name: &str) -> [u64; 2] {
        let flows = list.flows();
        let flow = flows.iter().find(|flow| flow.dest == to(name)).unwrap();
        [&flow.up, &flow.down].map(|n| n.load(Ordering::Relaxed))
    }

    #[test]
    fn destinations_are_written_for_people() {
        let named = |name: &str| Address::Domain(name.into());
        for (address, text) in [
            (Address::V4([192, 0, 2, 1].into()), "192.0.2.1:443"),
            (Address::V6([0, 0, 0, 0, 0, 0, 0, 1].into()), "[::1]:443"),
            (named("b\u{fc}cher.example"), "b\u{fc}cher.example:443"),
            (named("\x1b[2Jx\n.example"), "\\u{1b}[2Jx\\n.example:443"),
        ] {
            assert_eq!(written(&(address, 443)), text);
        }
    }

    #[test]
    fn a_list_starts_with_what_is_open_and_follows_it() {
        let stats = Arc::<ClientStats>::default();
        let first = tcp(&stats, "first");
        first.sent(5);
        drop(tcp(&stats, "over"));
        let list = List::open(&stats);
        assert_eq!(names(&list), ["first"]);
        first.sent(2);
        first.received(9);
        assert_eq!(bytes(&list, "first"), [7, 9]);

        let second = tcp(&stats, "second");
        let third = tcp(&stats, "third");
        third.fail(&io::Error::other("no way"));
        third.fail(&io::Error::other("later"));
        drop(third);
        drop(first);
        assert_eq!(names(&list), ["third ended", "second", "first ended"]);
        let errors: Vec<_> = list.flows().iter().map(|flow| flow.error.get().cloned()).collect();
        assert_eq!(errors, [Some("no way".into()), None, None]);
        // Reading it changes nothing.
        assert_eq!(names(&list).len(), 3);

        drop(list);
        drop(second);
        let list = List::open(&stats);
        assert!(names(&list).is_empty(), "nothing is remembered without a list");
    }

    #[test]
    fn a_list_remembers_only_so_many() {
        let stats = Arc::<ClientStats>::default();
        let list = List::open(&stats);
        let stays = tcp(&stats, "stays");
        for i in 0..RECENT + 10 {
            drop(tcp(&stats, &i.to_string()));
        }
        let names = names(&list);
        assert_eq!(names.len(), RECENT + 1);
        assert_eq!(names[0], format!("{} ended", RECENT + 9));
        assert_eq!(names[RECENT - 1], "10 ended");
        assert_eq!(names[RECENT], "stays");
        drop(list);
        let state = stats.flows.state();
        assert_eq!((state.open.len(), state.recent.capacity()), (1, 0));
        drop(state);
        drop(stays);
        assert!(stats.flows.state().open.is_empty());
    }

    #[test]
    fn datagrams_are_noted_only_for_a_list() {
        let stats = Arc::<ClientStats>::default();
        let udp = Association::new(&stats);
        let send = |name: &str, n| udp.sent(app(), "UDP", &to(name), Route::Direct, n);
        send("before", 1);
        assert!(!udp.listed() && stats.flows.state().open.is_empty());

        let list = List::open(&stats);
        assert!(udp.listed());
        udp.received(&to("before"), 1);
        assert!(names(&list).is_empty());
        send("a", 10);
        send("b", 20);
        send("a", 1);
        udp.received(&to("b"), 300);
        // An answer to a name comes from an address.
        udp.received(&(Address::V4([192, 0, 2, 1].into()), 443), 4000);
        assert_eq!(names(&list), ["b", "a"]);
        assert_eq!((bytes(&list, "a"), bytes(&list, "b")), ([11, 4000], [20, 300]));

        // The next list does not begin with what another one noted.
        drop(list);
        assert!(stats.flows.state().open.is_empty());
        let list = List::open(&stats);
        udp.received(&to("b"), 1);
        assert!(names(&list).is_empty());
        send("a", 5);
        assert_eq!(names(&list), ["a"]);
        assert_eq!(bytes(&list, "a"), [5, 0]);
        drop(udp);
        assert_eq!(names(&list), ["a ended"]);
    }

    #[test]
    fn an_association_with_many_destinations_lists_the_latest() {
        let stats = Arc::<ClientStats>::default();
        let list = List::open(&stats);
        let udp = Association::new(&stats);
        for i in 0..DESTINATIONS + 3 {
            udp.sent(app(), "XUDP", &to(&i.to_string()), Route::Proxy, 1);
        }
        let names = names(&list);
        let open = |name: &&String| !name.ends_with("ended");
        assert_eq!(names.iter().filter(open).count(), DESTINATIONS);
        assert_eq!(names[DESTINATIONS + 2], "0 ended");
    }

    #[test]
    fn a_datagram_that_is_late_for_its_list_leaves_nothing() {
        let stats = Arc::<ClientStats>::default();
        let list = List::open(&stats);
        let number = stats.flows.list();
        drop(list);
        let late = Open::on(&stats, number, app(), "UDP", to("late"), Route::Proxy);
        assert!(stats.flows.state().open.is_empty());
        let list = List::open(&stats);
        drop(late);
        assert!(names(&list).is_empty());
    }
}
