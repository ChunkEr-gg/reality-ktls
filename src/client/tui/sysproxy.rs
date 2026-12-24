//! Points macOS at the local proxies, and back again whatever happens.
//!
//! The settings found are written to a file before the first change. Should
//! the client be killed, the next one puts them back.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Runs a program and returns what it printed.
pub type Runner = Box<dyn Fn(&str, &[&str]) -> Result<String, String> + Send + Sync>;

const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const ROUTE: &str = "/sbin/route";
/// A program that prints more than this is cut short.
const MAX_ANSWER: u64 = 1024 * 1024;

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
            file: dir.join("system-proxy.toml"),
            state: Mutex::new(State::Off),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
        let text = match std::fs::read_to_string(&self.file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("{}: {e}", self.file.display())),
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
            let dir = self.file.parent().expect("the record has a directory");
            // Only its owner can read a temporary file.
            let mut file = tempfile::NamedTempFile::new_in(dir)?;
            let text = toml::to_string(record).map_err(std::io::Error::other)?;
            file.write_all(text.as_bytes())?;
            file.as_file().sync_all()?;
            file.persist(&self.file)?;
            Ok(())
        };
        write().map_err(|e: std::io::Error| format!("Could not save the proxy settings of macOS: {e}"))
    }

    fn forget(&self) -> Result<(), String> {
        match std::fs::remove_file(&self.file) {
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

/// Runs a real program. One that hangs is stopped.
pub fn system() -> Runner {
    run_limited(Duration::from_secs(10))
}

fn run_limited(limit: Duration) -> Runner {
    Box::new(move |program, args| {
        let error = |e: std::io::Error| format!("{program}: {e}");
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // What ends the client must not end a change halfway.
            .process_group(0)
            .spawn()
            .map_err(error)?;
        // Read on the side: a long answer would fill the pipe and stop there.
        let stdout = child.stdout.take().expect("it is piped");
        let answer = std::thread::spawn(move || {
            let mut text = Vec::new();
            stdout.take(MAX_ANSWER).read_to_end(&mut text).map(|_| text)
        });
        let deadline = Instant::now() + limit;
        while child.try_wait().map_err(error)?.is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} did not finish."));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let output = child.wait_with_output().map_err(error)?;
        let text = answer.join().expect("reading does not panic").map_err(error)?;
        let text = String::from_utf8_lossy(&text).into_owned();
        if output.status.success() && !text.contains("** Error") {
            return Ok(text);
        }
        let all = text + &String::from_utf8_lossy(&output.stderr);
        let reason = all.lines().map(str::trim).filter(|line| !line.is_empty());
        let reason = reason.collect::<Vec<_>>().join(" ");
        Err(match reason.as_str() {
            "" => format!("{program}: {}", output.status),
            reason => reason.into(),
        })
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

/// Finds the service of a device in `networksetup -listnetworkserviceorder`.
/// People rename services, so the hardware port's name would not do.
fn service_of<'a>(order: &'a str, device: &str) -> Option<&'a str> {
    services(order)
        .find(|&(enabled, _, its)| enabled && its == device)
        .map(|(_, name, _)| name)
}

/// Whether each service is enabled, its name and its device.
fn services(order: &str) -> impl Iterator<Item = (bool, &str, &str)> {
    order.lines().zip(order.lines().skip(1)).filter_map(|(first, second)| {
        let (number, name) = first.strip_prefix('(')?.split_once(") ")?;
        let port = second.strip_prefix("(Hardware Port: ")?.strip_suffix(')')?;
        let (_, device) = port.rsplit_once(", Device: ")?;
        Some((number != "*", name, device))
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    /// The keys the values of a `Mac` are under.
    pub const HTTP_KINDS: [&str; 2] = [KINDS[0][0], KINDS[1][0]];
    pub const SOCKS_KIND: &str = KINDS[2][0];

    /// Imitates the parts of macOS this module talks to.
    #[derive(Default)]
    pub struct Mac {
        pub values: Mutex<BTreeMap<String, String>>,
        /// Commands that fail from now on.
        pub broken: Mutex<Vec<&'static str>>,
        pub changes: Mutex<Vec<String>>,
    }

    const ORDER: &str = "An asterisk (*) denotes that a network service is disabled.\n\
        (1) USB 10/100 (LAN)\n(Hardware Port: USB 10/100 LAN, Device: en7)\n\n\
        (*) Old Wi-Fi\n(Hardware Port: Wi-Fi, Device: en1)\n\n\
        (2) Home, sweet home\n(Hardware Port: Wi-Fi, Device: en0)\n\n\
        (3) Thunderbolt Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n\n";
    const SERVICE: &str = "Home, sweet home";

    impl Mac {
        pub fn new() -> Arc<Self> {
            let mac = Arc::new(Self::default());
            for [get, ..] in KINDS {
                mac.put(get, "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n");
            }
            mac.put("bypass", "*.local\n169.254/16\n");
            mac
        }

        pub fn put(&self, key: &str, value: &str) {
            self.values.lock().unwrap().insert(key.into(), value.into());
        }

        pub fn get(&self, key: &str) -> String {
            self.values.lock().unwrap()[key].clone()
        }

        pub fn runner(self: &Arc<Self>) -> Runner {
            let mac = Arc::clone(self);
            Box::new(move |program, args| mac.answer(program, args))
        }

        fn answer(&self, program: &str, args: &[&str]) -> Result<String, String> {
            if self.broken.lock().unwrap().iter().any(|b| args.contains(b)) {
                return Err("** Error: Command requires admin privileges.".into());
            }
            if program == ROUTE {
                return Ok(
                    "   route to: default\ndestination: default\n    gateway: 192.168.1.1\n  \
                           interface: en0\n      flags: <UP,GATEWAY,DONE>\n"
                        .into(),
                );
            }
            assert_eq!(program, NETWORKSETUP);
            if args == ["-listnetworkserviceorder"] {
                return Ok(ORDER.into());
            }
            if args[1] != SERVICE {
                return Err(format!("{} is not a recognized network service.", args[1]));
            }
            match args[0] {
                "-getproxybypassdomains" => return Ok(self.get("bypass")),
                "-setproxybypassdomains" => {
                    let list = match &args[2..] {
                        ["Empty"] => format!("There aren't any bypass domains set on {SERVICE}.\n"),
                        list => list.join("\n") + "\n",
                    };
                    self.put("bypass", &list);
                }
                option => {
                    let [get, set, _] = KINDS.into_iter().find(|kind| kind.contains(&option)).unwrap();
                    if option == get {
                        return Ok(self.get(get));
                    }
                    let old = self.get(get);
                    let rest = old.split_once('\n').unwrap().1;
                    let new = if option == set {
                        assert_eq!(args.len(), 4);
                        let (server, port) = (args[2], args[3]);
                        format!("Enabled: Yes\nServer: {server}\nPort: {port}\nAuthenticated Proxy Enabled: 0\n")
                    } else {
                        let on = if args[2] == "on" { "Yes" } else { "No" };
                        format!("Enabled: {on}\n{rest}")
                    };
                    self.put(get, &new);
                }
            }
            self.changes.lock().unwrap().push(args.join(" "));
            Ok(String::new())
        }
    }

    const SOCKS: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1080);
    const HTTP: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8080);

    /// A proxy of the user's own, which has to come back.
    fn office(mac: &Mac) {
        mac.put(
            KINDS[0][0],
            "Enabled: Yes\nServer: proxy.office.test\nPort: 3128\nAuthenticated Proxy Enabled: 0\n",
        );
        mac.put(
            KINDS[2][0],
            "Enabled: No\nServer: old.test\nPort: 1\nAuthenticated Proxy Enabled: 0\n",
        );
    }

    #[test]
    fn everything_points_at_the_client_and_then_back() {
        for bypass in ["*.local\n169.254/16\n", "There aren't any bypass domains set on x.\n"] {
            let dir = crate::test_dir();
            let mac = Mac::new();
            office(&mac);
            mac.put("bypass", bypass);
            let before = mac.values.lock().unwrap().clone();
            let proxy = SystemProxy::new(mac.runner(), dir.path());
            proxy.enable(SOCKS, Some(HTTP)).unwrap();
            assert!(proxy.is_on());
            for (kind, port) in KINDS.iter().zip([8080, 8080, 1080]) {
                let now = mac.get(kind[0]);
                assert!(
                    now.starts_with(&format!("Enabled: Yes\nServer: 127.0.0.1\nPort: {port}\n")),
                    "{now}"
                );
            }
            let direct = mac.get("bypass");
            assert!(
                LOCAL.iter().all(|host| direct.lines().any(|line| line == *host)),
                "{direct}"
            );
            assert_eq!(direct.matches("*.local").count(), 1);

            proxy.restore().unwrap();
            assert!(!proxy.is_on());
            let mut after = mac.values.lock().unwrap().clone();
            // An address cannot be cleared, only switched off.
            assert!(after[KINDS[1][0]].starts_with("Enabled: No\n"));
            after.insert(KINDS[1][0].into(), before[KINDS[1][0]].clone());
            if bypass.starts_with("There") {
                assert!(after["bypass"].starts_with("There aren't any"));
                after.insert("bypass".into(), bypass.into());
            }
            assert_eq!(after, before);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
            let done = mac.changes.lock().unwrap().len();
            proxy.restore().unwrap();
            assert_eq!(mac.changes.lock().unwrap().len(), done, "nothing left to restore");
        }
    }

    #[test]
    fn without_an_http_listener_only_socks_is_used() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        office(&mac);
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        proxy.enable(SOCKS, None).unwrap();
        // Web traffic would otherwise still go to the office.
        assert!(
            mac.get(KINDS[0][0])
                .starts_with("Enabled: No\nServer: proxy.office.test\n")
        );
        assert!(
            mac.get(KINDS[2][0])
                .starts_with("Enabled: Yes\nServer: 127.0.0.1\nPort: 1080\n")
        );
        proxy.restore().unwrap();
        assert!(
            mac.get(KINDS[0][0])
                .starts_with("Enabled: Yes\nServer: proxy.office.test\n")
        );
        assert!(
            mac.get(KINDS[2][0])
                .starts_with("Enabled: No\nServer: old.test\nPort: 1\n")
        );
    }

    #[test]
    fn what_the_user_changed_meanwhile_is_left_alone() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        proxy.enable(SOCKS, Some(HTTP)).unwrap();
        let theirs = "Enabled: Yes\nServer: new.test\nPort: 9\nAuthenticated Proxy Enabled: 0\n";
        mac.put(KINDS[0][0], theirs);
        let secret = "Enabled: Yes\nServer: new.test\nPort: 9\nAuthenticated Proxy Enabled: 1\n";
        mac.put(KINDS[1][0], secret);
        proxy.restore().unwrap();
        assert_eq!(mac.get(KINDS[0][0]), theirs);
        assert_eq!(mac.get(KINDS[1][0]), secret);
        assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\n"));
    }

    #[test]
    fn a_change_that_fails_halfway_is_undone() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        office(&mac);
        let before = mac.get(KINDS[0][0]);
        mac.broken.lock().unwrap().push(KINDS[2][1]);
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        let error = proxy.enable(SOCKS, Some(HTTP)).unwrap_err();
        assert!(error.contains("admin privileges"), "{error}");
        assert!(!proxy.is_on());
        assert_eq!(mac.get(KINDS[0][0]), before);
        assert!(mac.get(KINDS[1][0]).starts_with("Enabled: No\n"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_failed_restore_can_be_repeated() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        proxy.enable(SOCKS, Some(HTTP)).unwrap();
        mac.broken.lock().unwrap().push(KINDS[0][2]);
        assert!(proxy.restore().is_err());
        assert!(proxy.is_on());
        // The others are done at once.
        assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\n"));
        mac.broken.lock().unwrap().clear();
        proxy.restore().unwrap();
        assert!(mac.get(KINDS[0][0]).starts_with("Enabled: No\n"));
        assert!(!proxy.is_on());
    }

    #[test]
    fn the_next_client_cleans_up_after_one_that_was_killed() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        office(&mac);
        let before = mac.get(KINDS[0][0]);
        SystemProxy::new(mac.runner(), dir.path())
            .enable(SOCKS, Some(HTTP))
            .unwrap();

        let next = SystemProxy::new(mac.runner(), dir.path());
        mac.broken.lock().unwrap().push(KINDS[0][1]);
        assert!(next.recover().is_err());
        // Taking the client's own address for the user's would be the end of it.
        assert!(next.enable(SOCKS, Some(HTTP)).is_err());
        mac.broken.lock().unwrap().clear();
        assert!(next.recover().unwrap());
        assert_eq!(mac.get(KINDS[0][0]), before);
        assert!(!next.recover().unwrap());
        next.enable(SOCKS, Some(HTTP)).unwrap();
        next.restore().unwrap();
        assert_eq!(mac.get(KINDS[0][0]), before);
    }

    #[test]
    fn an_address_of_ours_without_a_record_counts_as_off() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        mac.put(
            KINDS[2][0],
            "Enabled: Yes\nServer: 127.0.0.1\nPort: 1080\nAuthenticated Proxy Enabled: 0\n",
        );
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        proxy.enable(SOCKS, Some(HTTP)).unwrap();
        proxy.restore().unwrap();
        assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\n"));
    }

    #[test]
    fn a_closed_proxy_stays_off() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        proxy.enable(SOCKS, Some(HTTP)).unwrap();
        proxy.close().unwrap();
        assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\n"));
        assert!(proxy.enable(SOCKS, Some(HTTP)).is_err());
        proxy.close().unwrap();
    }

    #[test]
    fn a_proxy_with_a_password_is_not_touched() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        mac.put(
            KINDS[1][0],
            "Enabled: Yes\nServer: a.test\nPort: 1\nAuthenticated Proxy Enabled: 1\n",
        );
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        assert!(proxy.enable(SOCKS, Some(HTTP)).unwrap_err().contains("password"));
        assert!(mac.changes.lock().unwrap().is_empty());
    }

    #[test]
    fn the_primary_service_is_found_by_its_device() {
        assert_eq!(service_of(ORDER, "en0"), Some(SERVICE));
        assert_eq!(service_of(ORDER, "en7"), Some("USB 10/100 (LAN)"));
        assert_eq!(service_of(ORDER, "en1"), None, "it is disabled");
        assert_eq!(service_of(ORDER, "en"), None);
        assert_eq!(service_of(ORDER, "utun3"), None);
        assert_eq!(interface("  interface: en0\n"), Some("en0"));
        assert_eq!(interface("route: writing to routing socket: not in table\n"), None);

        let other_vpn: Runner = Box::new(|program, _| {
            let answer = if program == ROUTE { "interface: utun3" } else { ORDER };
            Ok(answer.into())
        });
        assert!(primary_service(&other_vpn).unwrap_err().contains("utun3"));
    }

    #[test]
    fn a_record_of_a_deleted_service_is_dropped() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        SystemProxy::new(mac.runner(), dir.path())
            .enable(SOCKS, Some(HTTP))
            .unwrap();
        let file = dir.path().join("system-proxy.toml");
        let text = std::fs::read_to_string(&file).unwrap();
        let next = SystemProxy::new(mac.runner(), dir.path());

        std::fs::write(&file, "service = 1").unwrap();
        let error = next.recover().unwrap_err();
        assert!(error.contains("system-proxy.toml"), "{error}");
        std::fs::write(&file, text.replace(SERVICE, "Old dock")).unwrap();
        assert!(next.recover().unwrap());
        assert!(!file.exists());
    }

    #[test]
    fn a_restore_that_stopped_after_the_address_is_finished_later() {
        let dir = crate::test_dir();
        let mac = Mac::new();
        office(&mac);
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        proxy.enable(SOCKS, Some(HTTP)).unwrap();
        mac.broken.lock().unwrap().push(KINDS[2][2]);
        assert!(proxy.restore().is_err());
        assert!(mac.get(KINDS[2][0]).starts_with("Enabled: Yes\nServer: old.test\n"));
        mac.broken.lock().unwrap().clear();
        assert!(SystemProxy::new(mac.runner(), dir.path()).recover().unwrap());
        assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\nServer: old.test\n"));
    }

    #[test]
    fn the_record_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_dir();
        let mac = Mac::new();
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        proxy.enable(SOCKS, Some(HTTP)).unwrap();
        let meta = std::fs::metadata(dir.path().join("system-proxy.toml")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn programs_report_their_errors_and_cannot_hang() {
        let run = run_limited(Duration::from_millis(300));
        assert_eq!(run("/bin/sh", &["-c", "echo a; echo b >&2"]).unwrap(), "a\n");
        assert_eq!(
            run("/bin/sh", &["-c", "echo a; echo b >&2; exit 1"]).unwrap_err(),
            "a b"
        );
        assert_eq!(
            run("/bin/sh", &["-c", "echo '** Error: no'"]).unwrap_err(),
            "** Error: no"
        );
        assert!(run("/bin/sh", &["-c", "exit 3"]).unwrap_err().contains('3'));
        assert!(run("/nonexistent/x", &[]).unwrap_err().contains("/nonexistent/x"));
        let started = Instant::now();
        assert!(
            run("/bin/sh", &["-c", "exec sleep 20"])
                .unwrap_err()
                .contains("did not finish")
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
