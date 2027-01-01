//! Points macOS at the local proxies, and back again whatever happens.
//!
//! The settings found are written to a file before the first change. Should
//! the client be killed, the next one puts them back.

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::super::dir::{Dir, explain};
use super::super::programs::{NETWORKSETUP, ROUTE, Runner, service_of, services};
use crate::util::lock;

/// The options of networksetup that read, set and switch one kind of proxy.
const KINDS: [[&str; 3]; 3] = [
    ["-getwebproxy", "-setwebproxy", "-setwebproxystate"],
    ["-getsecurewebproxy", "-setsecurewebproxy", "-setsecurewebproxystate"],
    [
        "-getsocksfirewallproxy",
        "-setsocksfirewallproxy",
        "-setsocksfirewallproxystate",
    ],
];

const RECORD: &str = "system-proxy.toml";

/// Reached directly: this machine and private networks, where the server
/// could not go anyway.
const LOCAL: [&str; 8] = [
    "localhost",
    "127.0.0.1",
    "::1",
    "*.local",
    "169.254.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
struct Proxy {
    enabled: bool,
    server: String,
    port: u16,
    password: bool,
}

/// The settings of one network service.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
struct Settings {
    bypass: Vec<String>,
    /// In the order of `KINDS`.
    proxies: [Proxy; 3],
}

#[derive(Debug, Deserialize, Serialize)]
struct Record {
    service: String,
    before: Settings,
    ours: Settings,
}

enum State {
    Off,
    On(Box<Record>),
    /// The client is on its way out.
    Closed,
}

pub struct SystemProxy {
    run: Runner,
    file: PathBuf,
    state: Mutex<State>,
}

impl SystemProxy {
    pub fn new(run: Runner, dir: &Path) -> Self {
        SystemProxy {
            run,
            file: dir.join(RECORD),
            state: Mutex::new(State::Off),
        }
    }

    fn dir(&self) -> &Path {
        self.file.parent().expect("the record has a directory")
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    pub fn is_on(&self) -> bool {
        matches!(*self.state(), State::On(_))
    }

    /// Sends the traffic of the primary network service to these addresses.
    pub fn enable(&self, socks: SocketAddr, http: Option<SocketAddr>) -> Result<(), String> {
        let mut state = self.state();
        match *state {
            State::Off => {}
            State::On(_) => return Err("The system proxy is already on.".into()),
            State::Closed => return Err("The client is closing.".into()),
        }
        self.undo_leftovers()?;
        let service = primary_service(&self.run)?;
        let mut before = self.read(&service)?;
        if before.proxies.iter().any(|proxy| proxy.password) {
            // macOS does not show it, so it could not be put back.
            return Err("The network already uses a proxy with a password. \
                        Remove it in the network settings to use this one."
                .into());
        }
        let mut ours = before.clone();
        for ((proxy, before), address) in
            ours.proxies
                .iter_mut()
                .zip(&mut before.proxies)
                .zip([http, http, Some(socks)])
        {
            match address {
                Some(address) => {
                    *proxy = Proxy {
                        enabled: true,
                        server: address.ip().to_string(),
                        port: address.port(),
                        password: false,
                    };
                    // Left by a client whose record is gone. Nobody answers there.
                    before.enabled &= before != proxy;
                }
                // Web traffic would otherwise pass the client by.
                None => proxy.enabled = false,
            }
        }
        for host in LOCAL {
            if !ours.bypass.iter().any(|known| known == host) {
                ours.bypass.push(host.into());
            }
        }
        let mut record = Record { service, before, ours };
        self.save(&record)?;
        if let Err(error) = self.apply(&mut record) {
            return Err(match self.undo(&mut record) {
                Ok(()) => error,
                Err(undo) => {
                    *state = State::On(Box::new(record));
                    format!("{error} Undoing it failed too: {undo}")
                }
            });
        }
        *state = State::On(Box::new(record));
        Ok(())
    }

    fn apply(&self, record: &mut Record) -> Result<(), String> {
        let Record { service, before, ours } = record;
        // First, so that local addresses never take the detour.
        self.set_bypass(service, &ours.bypass)?;
        for ((kind, ours), before) in KINDS.iter().zip(&ours.proxies).zip(&before.proxies) {
            if ours.enabled {
                self.set(service, kind, ours)?;
            } else if before.enabled {
                self.switch_off(service, kind)?;
            }
        }
        let now = self.read(service)?;
        if now.proxies != ours.proxies {
            return Err("macOS did not keep the proxy settings. Does a profile manage them?".into());
        }
        // macOS may spell the list in its own way.
        if now.bypass != ours.bypass {
            ours.bypass = now.bypass;
            self.save(record)?;
        }
        Ok(())
    }

    /// Puts the settings back. After an error it can be tried again.
    pub fn restore(&self) -> Result<(), String> {
        self.restore_locked(&mut self.state())
    }

    fn restore_locked(&self, state: &mut State) -> Result<(), String> {
        if let State::On(record) = state {
            self.undo(record)?;
            *state = State::Off;
        }
        Ok(())
    }

    /// Restores for good: nothing can turn the proxy on afterwards. A panic
    /// hook may call this while its own thread holds the lock, so it only
    /// waits a while. The file is still there for the next start.
    pub fn close(&self) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut state = loop {
            match self.state.try_lock() {
                Ok(state) => break state,
                Err(TryLockError::Poisoned(state)) => break state.into_inner(),
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err("The system proxy is still being changed.".into());
                }
            }
        };
        self.restore_locked(&mut state)?;
        *state = State::Closed;
        Ok(())
    }

    /// Undoes what a client that was killed left behind. Returns whether
    /// there was anything.
    pub fn recover(&self) -> Result<bool, String> {
        let state = self.state();
        match *state {
            State::Off => self.undo_leftovers(),
            _ => Ok(false),
        }
    }

    fn undo_leftovers(&self) -> Result<bool, String> {
        let file = Dir::open(self.dir()).and_then(|dir| dir.open_file(RECORD, libc::O_RDONLY));
        let text = match file.and_then(std::io::read_to_string) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("{}: {}", self.file.display(), explain(&e, self.dir()))),
        };
        let mut record: Record = toml::from_str(&text).map_err(|_| {
            format!(
                "The saved proxy settings are damaged. Check the proxies in the network settings, then delete {}.",
                self.file.display()
            )
        })?;
        self.undo(&mut record)?;
        Ok(true)
    }

    /// Restores whatever still is as the client left it.
    fn undo(&self, record: &mut Record) -> Result<(), String> {
        let now = match self.read(&record.service) {
            Ok(now) => now,
            Err(error) => {
                let order = self.networksetup(&["-listnetworkserviceorder"])?;
                if services(&order).any(|(_, name, _)| name == record.service) {
                    return Err(error);
                }
                // The service was deleted, and its settings with it.
                return self.forget();
            }
        };
        let Record { service, before, ours } = &mut *record;
        let mut failed = None;
        for (i, kind) in KINDS.iter().enumerate() {
            let (before, ours) = (&before.proxies[i], &mut ours.proxies[i]);
            if now.proxies[i] != *ours || ours == before {
                continue;
            }
            let mut put_back = || {
                // An address cannot be cleared, but it does no harm.
                if !before.server.is_empty() {
                    self.set(service, kind, before)?;
                    *ours = Proxy {
                        enabled: true,
                        ..before.clone()
                    };
                }
                if before.enabled {
                    Ok(())
                } else {
                    self.switch_off(service, kind)
                }
            };
            if let Err(error) = put_back() {
                failed = Some(error);
            }
        }
        if now.bypass == ours.bypass
            && ours.bypass != before.bypass
            && let Err(error) = self.set_bypass(service, &before.bypass)
        {
            failed = Some(error);
        }
        match failed {
            Some(error) => {
                // How far it got, in case the next client has to finish it.
                let _ = self.save(record);
                Err(error)
            }
            None => self.forget(),
        }
    }

    fn read(&self, service: &str) -> Result<Settings, String> {
        let proxy = |kind: [&str; 3]| {
            let text = self.networksetup(&[kind[0], service])?;
            parse_proxy(&text).ok_or_else(|| "The proxy settings of macOS could not be read.".to_string())
        };
        let bypass = self.networksetup(&["-getproxybypassdomains", service])?;
        Ok(Settings {
            // Without any, macOS says so in a sentence.
            bypass: bypass
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.contains(' '))
                .map(String::from)
                .collect(),
            proxies: [proxy(KINDS[0])?, proxy(KINDS[1])?, proxy(KINDS[2])?],
        })
    }

    /// Sets the address, which also turns the proxy on.
    fn set(&self, service: &str, kind: &[&str; 3], proxy: &Proxy) -> Result<(), String> {
        self.networksetup(&[kind[1], service, &proxy.server, &proxy.port.to_string()])
            .map(drop)
    }

    fn switch_off(&self, service: &str, kind: &[&str; 3]) -> Result<(), String> {
        self.networksetup(&[kind[2], service, "off"]).map(drop)
    }

    fn set_bypass(&self, service: &str, list: &[String]) -> Result<(), String> {
        let mut args = vec!["-setproxybypassdomains", service];
        args.extend(list.iter().map(String::as_str));
        if list.is_empty() {
            args.push("Empty");
        }
        self.networksetup(&args).map(drop)
    }

    fn networksetup(&self, args: &[&str]) -> Result<String, String> {
        (self.run)(NETWORKSETUP, args)
    }

    fn save(&self, record: &Record) -> Result<(), String> {
        let write = || {
            let dir = Dir::open(self.dir())?;
            let mut file = dir.temp_file()?;
            let text = toml::to_string(record).map_err(std::io::Error::other)?;
            file.write_all(text.as_bytes())?;
            file.as_file().sync_all()?;
            dir.publish(file, RECORD, true)
        };
        write().map_err(|e: std::io::Error| format!("Could not save the proxy settings of macOS: {e}"))
    }

    fn forget(&self) -> Result<(), String> {
        match Dir::open(self.dir()).and_then(|dir| dir.remove(RECORD)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", self.file.display())),
            _ => Ok(()),
        }
    }
}

/// Reads the answer to one of the `-get...proxy` options.
fn parse_proxy(text: &str) -> Option<Proxy> {
    let value = |key: &str| {
        text.lines()
            .find_map(|line| line.trim().strip_prefix(key)?.strip_prefix(':'))
            .map(str::trim)
    };
    Some(Proxy {
        enabled: value("Enabled")? == "Yes",
        server: value("Server")?.into(),
        port: value("Port")?.parse().ok()?,
        password: value("Authenticated Proxy Enabled")? != "0",
    })
}

/// The network service the default route goes through.
fn primary_service(run: &Runner) -> Result<String, String> {
    let route = run(ROUTE, &["-n", "get", "default"])?;
    let device = interface(&route).ok_or("There is no network connection.")?;
    let order = run(NETWORKSETUP, &["-listnetworkserviceorder"])?;
    service_of(&order, device)
        .map(String::from)
        .ok_or_else(|| format!("The network goes through {device}, which has no proxy settings. Is another VPN on?"))
}

/// The interface in the output of `route -n get default`.
fn interface(route: &str) -> Option<&str> {
    route
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))
        .map(str::trim)
}

#[cfg(test)]
pub mod tests;
