//! Brings TCP connections of apps to a listener of the client.
//!
//! The system itself speaks TCP with the app. A packet that an app sends to
//! some site comes back to the system as one from `PEER` to the listener, with
//! a port that stands for the connection. What the listener's side answers
//! goes to the app as if the site had sent it.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Both ends of a connection, as the app sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ends {
    pub app: SocketAddr,
    pub site: SocketAddr,
}

/// How long an app may try to connect while the listener has no room.
const OPENING: Duration = Duration::from_secs(120);
/// How long the last packets of a connection still find their way. An app that
/// does not hang up after that is told that the connection is gone.
const CLOSING: Duration = Duration::from_secs(75);
/// Below are the ports that no app gets by chance.
const FIRST: u16 = 1024;
const PORTS: usize = (u16::MAX - FIRST) as usize + 1;

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Opening,
    /// The client has a session for it.
    Open,
    Closing,
}

#[derive(Debug)]
struct Entry {
    ends: Ends,
    state: State,
    opened: Instant,
}

#[derive(Default)]
pub struct Nat {
    ports: HashMap<Ends, u16>,
    /// By port, up to the highest one used so far.
    entries: Vec<Option<Entry>>,
    /// The one that rested the longest first.
    free: VecDeque<u16>,
    /// When the state of a port began, the oldest first.
    opening: VecDeque<(Instant, u16)>,
    closing: VecDeque<(Instant, u16)>,
}

impl Nat {
    /// The port of a connection, for a packet from the app. Without one, there
    /// is no such connection, or no room for it.
    pub fn port(&mut self, ends: Ends, opens: bool, now: Instant) -> Option<u16> {
        if opens {
            self.forget(now);
        }
        if let Some(&port) = self.ports.get(&ends)
            // An app may use its port for a new connection at once. The last
            // one keeps the other port, where the listener's side still waits.
            && !(opens && self.state(port) == Some(State::Closing))
        {
            return Some(port);
        }
        if !opens {
            return None;
        }
        let port = match self.free.pop_front() {
            Some(port) => port,
            None if self.entries.len() < PORTS => {
                self.entries.push(None);
                FIRST + (self.entries.len() - 1) as u16
            }
            None => return None,
        };
        *self.entry(port)? = Some(Entry {
            ends,
            state: State::Opening,
            opened: now,
        });
        self.opening.push_back((now, port));
        self.ports.insert(ends, port);
        Some(port)
    }

    /// Frees the ports of what is over.
    fn forget(&mut self, now: Instant) {
        while let Some((_, port)) = self.closing.pop_front_if(|(since, _)| now - *since > CLOSING) {
            self.free(port);
        }
        while let Some((opened, port)) = self.opening.pop_front_if(|(since, _)| now - *since > OPENING) {
            // The port may belong to a later connection by now.
            if self
                .get(port)
                .is_some_and(|e| e.state == State::Opening && e.opened == opened)
            {
                self.free(port);
            }
        }
    }

    fn free(&mut self, port: u16) {
        if let Some(entry) = self.entry(port).and_then(Option::take) {
            if self.ports.get(&entry.ends) == Some(&port) {
                self.ports.remove(&entry.ends);
            }
            self.free.push_back(port);
        }
    }

    fn entry(&mut self, port: u16) -> Option<&mut Option<Entry>> {
        self.entries.get_mut(usize::from(port.checked_sub(FIRST)?))
    }

    fn get(&self, port: u16) -> Option<&Entry> {
        self.entries.get(usize::from(port.checked_sub(FIRST)?))?.as_ref()
    }

    fn state(&self, port: u16) -> Option<State> {
        Some(self.get(port)?.state)
    }

    /// Whose connection it is, for a packet from the listener's side.
    pub fn ends(&self, port: u16) -> Option<Ends> {
        Some(self.get(port)?.ends)
    }

    /// The listener has it now. Nothing if it is not one of these connections.
    pub fn accept(&mut self, port: u16) -> Option<Ends> {
        let entry = self.entry(port)?.as_mut()?;
        (entry.state == State::Opening).then(|| {
            entry.state = State::Open;
            entry.ends
        })
    }

    /// The session is over.
    pub fn close(&mut self, port: u16, now: Instant) {
        if let Some(Some(entry)) = self.entry(port)
            && entry.state == State::Open
        {
            entry.state = State::Closing;
            self.closing.push_back((now, port));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ends(app: u16) -> Ends {
        Ends {
            app: SocketAddr::from(([198, 18, 0, 1], app)),
            site: SocketAddr::from(([203, 0, 113, 7], 443)),
        }
    }

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn a_connection_keeps_its_port_until_its_last_packets() {
        let (mut nat, mut now) = (Nat::default(), Instant::now());
        assert_eq!(nat.port(ends(1), false, now), None, "nobody opened it");
        let port = nat.port(ends(1), true, now).unwrap();
        let other = nat.port(ends(2), true, now).unwrap();
        assert_ne!(port, other);
        // The app repeats the first packet until there is an answer.
        assert_eq!(nat.port(ends(1), true, now), Some(port));
        assert_eq!(nat.ends(port), Some(ends(1)));
        assert_eq!(nat.accept(port), Some(ends(1)));
        assert_eq!(nat.accept(port), None, "there is just one of it");
        now += 1000 * OPENING;
        assert_eq!(nat.port(ends(1), false, now), Some(port));
        nat.close(port, now);
        now += CLOSING;
        assert_eq!(nat.port(ends(1), false, now), Some(port));
        assert_eq!(nat.ends(port), Some(ends(1)));
    }

    #[test]
    fn a_new_connection_from_the_same_port_is_another_one() {
        let (mut nat, now) = (Nat::default(), Instant::now());
        let first = nat.port(ends(1), true, now).unwrap();
        nat.accept(first);
        // Still the old one, for all the client knows.
        assert_eq!(nat.port(ends(1), true, now), Some(first));
        nat.close(first, now);
        let second = nat.port(ends(1), true, now).unwrap();
        assert_ne!(first, second);
        assert_eq!((nat.ends(first), nat.ends(second)), (Some(ends(1)), Some(ends(1))));
        // The end of the old one is not the end of the new one.
        let later = now + CLOSING + SECOND;
        nat.accept(second);
        nat.port(ends(2), true, later);
        assert_eq!(nat.port(ends(1), false, later), Some(second));
    }

    #[test]
    fn what_is_over_makes_room() {
        let (mut nat, mut now) = (Nat::default(), Instant::now());
        let all: Vec<_> = (0..PORTS as u16)
            .map(|app| nat.port(ends(app), true, now).unwrap())
            .collect();
        assert_eq!((all[0], all[PORTS - 1]), (FIRST, u16::MAX));
        assert_eq!(nat.port(ends(u16::MAX), true, now), None);
        nat.accept(all[7]);
        nat.accept(all[8]);
        nat.close(all[8], now);
        now += CLOSING + SECOND;
        assert_eq!(nat.port(ends(u16::MAX), true, now), Some(all[8]));
        now += OPENING;
        for app in 0..100 {
            nat.port(ends(app), true, now).unwrap();
        }
        assert_eq!(nat.ends(all[7]), Some(ends(7)), "it is still open");
        assert_eq!(nat.ports.len(), 101);
    }

    #[test]
    fn a_port_rests_as_long_as_there_are_others() {
        let (mut nat, mut now) = (Nat::default(), Instant::now());
        let ports = [1, 2, 3].map(|app| nat.port(ends(app), true, now).unwrap());
        for port in ports {
            nat.accept(port);
            nat.close(port, now);
        }
        now += CLOSING + SECOND;
        // Something may still be on its way to the last one.
        assert_eq!([4, 5, 6].map(|app| nat.port(ends(app), true, now).unwrap()), ports);
    }

    #[test]
    fn the_table_does_not_grow_with_what_is_over() {
        let (mut nat, mut now) = (Nat::default(), Instant::now());
        for app in 0..300_000_u32 {
            let port = nat.port(ends(app as u16), true, now).unwrap();
            nat.accept(port);
            nat.close(port, now);
            // A hundred new ones per second.
            now += SECOND / 100;
        }
        assert_eq!(nat.entries.len(), 7501);
        assert_eq!((nat.ports.len(), nat.closing.len()), (7501, 7501));
        assert!(nat.opening.len() < 12_100);
    }

    #[test]
    fn unknown_ports_are_nobodys() {
        let mut nat = Nat::default();
        nat.port(ends(1), true, Instant::now()).unwrap();
        for port in [0, FIRST - 1, FIRST + 1, u16::MAX] {
            assert_eq!((nat.ends(port), nat.accept(port)), (None, None));
            nat.close(port, Instant::now());
        }
        assert!(nat.closing.is_empty());
    }
}
