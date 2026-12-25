//! Runs the client on a thread of its own, so the screen never waits for it.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::JoinHandle;

use tokio::sync::oneshot;

use super::super::{ClientOptions, ClientStats, Event, Listen, Profile, Routes, run_proxy};

pub struct Engine {
    pub socks: SocketAddr,
    pub http: Option<SocketAddr>,
    pub stats: Arc<ClientStats>,
    pub routes: Arc<Routes>,
    events: Receiver<Event>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Engine {
    /// Returns as soon as apps can connect.
    pub fn start(profile: Profile, opts: ClientOptions, routes: Routes, listen: Listen) -> Result<Self, String> {
        let stats = Arc::<ClientStats>::default();
        let routes = Arc::new(routes);
        let (stop, stopped) = oneshot::channel();
        let (send, events) = sync_channel(1024);
        let (socks, http) = (listen.socks, listen.http);
        let serve = {
            let (stats, routes) = (Arc::clone(&stats), Arc::clone(&routes));
            move || {
                // A flood of errors may lose some: sessions must not wait.
                let report = move |event| drop(send.try_send(event));
                run_proxy(profile, opts, routes, listen, stats, report, async {
                    let _ = stopped.await;
                    Ok(())
                })
            }
        };
        let thread = std::thread::Builder::new()
            .name("client".into())
            .spawn(serve)
            .map_err(|e| format!("Could not start the client: {e}"))?;
        let mut engine = Engine {
            socks,
            http: None,
            stats,
            routes,
            events,
            stop: Some(stop),
            thread: Some(thread),
        };
        // Both come at once, or the thread ends.
        for _ in 0..1 + usize::from(http.is_some()) {
            match engine.events.recv() {
                Ok(Event::Listening(addr)) => engine.socks = addr,
                Ok(Event::HttpListening(addr)) => engine.http = Some(addr),
                _ => {
                    let error = engine
                        .join()
                        .err()
                        .unwrap_or_else(|| io::Error::other("it ended at once"));
                    return Err(match error.kind() {
                        io::ErrorKind::AddrInUse => in_use([Some(socks), http]),
                        _ => format!("Could not start the client: {error}"),
                    });
                }
            }
        }
        Ok(engine)
    }

    fn join(&mut self) -> io::Result<()> {
        drop(self.stop.take());
        match self.thread.take() {
            Some(thread) => thread.join().expect("a panic ends the whole program"),
            None => Ok(()),
        }
    }

    /// What went wrong in sessions since the last call.
    pub fn errors(&self) -> impl Iterator<Item = String> {
        self.events.try_iter().filter_map(|event| match event {
            Event::SessionError(error) => Some(error),
            _ => None,
        })
    }

    /// Whether it ended without being told to.
    pub fn finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Ends every session and waits for the threads.
    pub fn stop(mut self) -> Result<(), String> {
        self.join().map_err(|e| e.to_string())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.join();
    }
}

/// The error does not say which address it is about.
fn in_use(addresses: [Option<SocketAddr>; 2]) -> String {
    let taken = addresses
        .into_iter()
        .flatten()
        .find(|addr| std::net::TcpListener::bind(addr).is_err());
    match taken {
        Some(addr) => format!("{addr} is already in use. Stop the other program or change the address (s)."),
        None => "An address was in use a moment ago. Try again.".into(),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::client::tests::{loopback_profile, with_test_server};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    const ANY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

    fn start(socks: SocketAddr, http: Option<SocketAddr>) -> Result<Engine, String> {
        Engine::start(
            loopback_profile(),
            ClientOptions::default(),
            Routes::default(),
            Listen { socks, http, tun: None },
        )
    }

    /// Whether nothing listens there anymore. A program that another test is
    /// starting holds copies of all sockets for some milliseconds.
    pub fn closed(addr: SocketAddr) -> bool {
        let started = Instant::now();
        while TcpStream::connect(addr).is_ok() {
            if started.elapsed() > Duration::from_secs(5) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    #[test]
    fn it_listens_until_it_is_stopped() {
        let engine = start(ANY, Some(ANY)).unwrap();
        let ports = [engine.socks, engine.http.unwrap()];
        for port in ports {
            TcpStream::connect(port).unwrap();
        }
        assert!(!engine.finished());
        engine.stop().unwrap();
        assert!(ports.into_iter().all(closed));
        // The next connection takes the same ports.
        let again = start(ports[0], Some(ports[1])).unwrap();
        assert_eq!([again.socks, again.http.unwrap()], ports);
        drop(again);
        assert!(closed(ports[0]), "dropping it stops it too");
    }

    #[test]
    fn a_port_that_gets_free_at_once_is_waited_for() {
        let taken = [(); 2].map(|()| TcpListener::bind(ANY).unwrap());
        let [socks, http] = [0, 1].map(|i| taken[i].local_addr().unwrap());
        let ends = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            drop(taken);
        });
        let engine = start(socks, Some(http)).unwrap();
        assert_eq!((engine.socks, engine.http), (socks, Some(http)));
        ends.join().unwrap();
    }

    #[test]
    fn a_taken_port_is_named() {
        let taken = TcpListener::bind(ANY).unwrap();
        let addr = taken.local_addr().unwrap();
        for (listen, http) in [(addr, Some(ANY)), (ANY, Some(addr))] {
            let error = start(listen, http).err().unwrap();
            assert!(error.contains(&addr.to_string()) && error.contains("in use"), "{error}");
        }
    }

    /// Ends in the middle of its request.
    pub fn fail_a_session(socks: SocketAddr) {
        let mut app = TcpStream::connect(socks).unwrap();
        app.write_all(&[5, 1, 0]).unwrap();
        // Closed with this unread, it would hang up instead.
        app.read_exact(&mut [0; 2]).unwrap();
        app.write_all(&[5]).unwrap();
    }

    #[test]
    fn failed_sessions_are_reported() {
        let engine = start(ANY, None).unwrap();
        fail_a_session(engine.socks);
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = loop {
            if let Some(error) = engine.errors().next() {
                break error;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(error.starts_with("SOCKS5 session: "), "{error}");
    }

    #[tokio::test]
    async fn it_carries_traffic_and_the_self_test_measures_it() {
        with_test_server(async |_, link, pin| {
            let web = TcpListener::bind(ANY).unwrap();
            let addr = web.local_addr().unwrap();
            super::super::probe::tests::answer(web, "HTTP/1.1 204 No Content\r\n\r\n", 4);
            let test = move || {
                let opts = ClientOptions {
                    kernel_tls: crate::ktls::sol::probe(),
                    xudp: true,
                    ..ClientOptions::default()
                };
                let profile = Profile::parse(&link, Some(&pin)).unwrap();
                let listen = Listen {
                    socks: ANY,
                    http: None,
                    tun: None,
                };
                let engine = Engine::start(profile, opts, Routes::default(), listen).unwrap();
                let report = super::super::probe::run(engine.socks, "127.0.0.1", addr.port()).unwrap();
                assert!(report.rtt.unwrap() <= report.first);
                // Counted after the app got it.
                let deadline = Instant::now() + Duration::from_secs(5);
                while engine.stats.rx_bytes.load(Ordering::Relaxed) < 4 * 27 {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(1));
                }
                engine.stop().unwrap();
            };
            tokio::task::spawn_blocking(test).await.unwrap();
        })
        .await;
    }
}
