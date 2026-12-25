//! What only the administrator may do: have the system send everything to the
//! device, and undo that.
//!
//! On Linux all but one of the changes belong to the device, and go away with
//! it. A Mac keeps its resolvers, so [`services`](super::services) does more.

use std::path::{Path, PathBuf};

use super::services::Servers;
use super::{PEER_V4, V4, V6, network};
use crate::client::around::{default_v6, read_resolv_conf};
use crate::client::programs::{ROUTE, Runner};

/// All of IPv4 but multicast, and all of IPv6 that anybody uses. The network
/// nearby has routes of its own, which are more specific. So is each of these
/// next to the default route, which stays as it is.
const EVERYTHING: [&str; 3] = ["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3"];
const EVERYTHING_V6: &str = "::/1";
/// The same for a Mac, but without 0.0.0.0 and `::`. A Mac asks for these two
/// when it looks for its default route, and takes the most specific one that
/// has them. If that is one to the device, a socket that is tied to another
/// interface, like all of ours, has no route at all.
const EVERYTHING_MAC: [&str; 9] = [
    "1.0.0.0/8",
    "2.0.0.0/7",
    "4.0.0.0/6",
    "8.0.0.0/5",
    "16.0.0.0/4",
    "32.0.0.0/3",
    "64.0.0.0/2",
    "128.0.0.0/2",
    "192.0.0.0/3",
];
/// Of all that begins with a zero byte, only NAT64 goes anywhere.
const EVERYTHING_MAC_V6: [&str; 8] = [
    "64:ff9b::/32",
    "100::/8",
    "200::/7",
    "400::/6",
    "800::/5",
    "1000::/4",
    "2000::/3",
    "4000::/2",
];
const PLACEHOLDERS: &str = "198.18.0.0/15";

const IFCONFIG: &str = "/sbin/ifconfig";
/// Where the files of this are on Linux.
const CHECKS: &str = "proc/sys/net/ipv4/conf";

pub struct Takeover {
    run: Runner,
    device: String,
    mac: bool,
    /// Where the files of the system are.
    root: PathBuf,
    /// Without an address, IPv6 would go past the device.
    has_v6: bool,
    /// The `resolv.conf` whose resolvers lead to the device, once it is up.
    resolvers: Option<String>,
    /// What to put back into the file for all interfaces.
    checks: Option<String>,
    /// Whom the services of a Mac asked.
    servers: Option<Servers>,
    /// The routes of a Mac that are ours, with their families.
    routes: Vec<[&'static str; 2]>,
}

impl Takeover {
    /// Gives a new device its addresses.
    pub fn new(run: Runner, device: String, mac: bool, root: &Path) -> Result<Self, String> {
        let mut new = Takeover {
            run,
            device,
            mac,
            root: root.into(),
            has_v6: false,
            resolvers: None,
            checks: None,
            servers: None,
            routes: Vec::new(),
        };
        new.has_v6 = new.set_addresses()?;
        Ok(new)
    }

    fn set_addresses(&self) -> Result<bool, String> {
        let device = &self.device;
        if self.mac {
            let (own, peer) = (V4.to_string(), PEER_V4.to_string());
            let v4 = [
                device,
                "inet",
                &own,
                &peer,
                "netmask",
                "255.254.0.0",
                "mtu",
                "9000",
                "up",
            ];
            (self.run)(IFCONFIG, &v4)?;
            return Ok((self.run)(IFCONFIG, &[device, "inet6", &V6.to_string(), "prefixlen", "64"]).is_ok());
        }
        self.ip(&["addr", "add", &format!("{V4}/15"), "dev", device])?;
        self.ip(&["link", "set", device, "mtu", "65535", "up"])?;
        let v6 = self.ip(&["-6", "addr", "add", &format!("{V6}/64"), "dev", device, "nodad"]);
        Ok(v6.is_ok())
    }

    /// Has the system send everything to the device. Afterwards either all of
    /// it goes there, or nothing.
    pub fn up(&mut self) -> Result<(), String> {
        let done = if self.mac { self.up_mac() } else { self.up_linux() };
        done.map_err(|error| {
            let error = match error.contains("File exists") {
                true => ANOTHER_VPN.into(),
                false => error,
            };
            match self.down() {
                Ok(()) => error,
                Err(undo) => format!("{error} Undoing it failed too: {undo}"),
            }
        })
    }

    /// Undoes all of that. Afterwards it can be done again.
    pub fn down(&mut self) -> Result<(), String> {
        let results = if self.mac { self.down_mac() } else { self.down_linux() };
        results.into_iter().collect()
    }

    fn up_linux(&mut self) -> Result<(), String> {
        self.loosen_checks()?;
        let device = self.device.clone();
        let add = |family, net: &str| self.ip(&[family, "route", "add", net, "dev", &device, "proto", "static"]);
        for net in EVERYTHING {
            add("-4", net)?;
        }
        if self.has_v6 {
            add("-6", EVERYTHING_V6)?;
        } else if default_v6(&self.read("proc/net/ipv6_route")).is_some() {
            return Err(NO_V6.into());
        }
        let resolvers = self.read("etc/resolv.conf");
        self.take_resolvers(&resolvers)?;
        self.resolvers = Some(resolvers);
        if self.has_resolved() {
            let peer = PEER_V4.to_string();
            self.resolved(&["dns", &device, &peer])?;
            self.resolved(&["domain", &device, "~."])?;
            self.resolved(&["default-route", &device, "yes"])?;
            self.resolved(&["dnssec", &device, "no"])?;
            self.resolved(&["dnsovertls", &device, "no"])?;
            // What it knows by now are not our addresses.
            let _ = self.resolved(&["flush-caches"]);
        }
        Ok(())
    }

    /// Those nearby would be asked past the device. Where somebody else has a
    /// route to one, it is not nearby.
    fn take_resolvers(&self, conf: &str) -> Result<(), String> {
        for server in read_resolv_conf(conf).servers {
            let family = if server.is_ipv4() { "-4" } else { "-6" };
            if server.is_ipv4() || self.has_v6 {
                let ip = server.ip().to_string();
                match self.ip(&[family, "route", "add", &ip, "dev", &self.device, "proto", "static"]) {
                    Err(error) if !error.contains("File exists") => return Err(error),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Another network has others, whom Linux would ask from then on. A Mac
    /// has its services ask the device wherever it is.
    pub fn follow_resolvers(&mut self) {
        let Some(before) = &self.resolvers else { return };
        let now = self.read("etc/resolv.conf");
        // What failed is tried again.
        if *before != now && self.take_resolvers(&now).is_ok() {
            self.resolvers = Some(now);
        }
    }

    fn down_linux(&mut self) -> Vec<Result<(), String>> {
        self.resolvers = None;
        let device = &self.device;
        let flush = |family| self.ip(&[family, "route", "flush", "dev", device, "proto", "static"]);
        let mut results = vec![flush("-4")];
        if self.has_v6 {
            results.push(flush("-6"));
        }
        if self.has_resolved() {
            results.push(self.resolved(&["revert", device]));
            let _ = self.resolved(&["flush-caches"]);
        }
        if let Some(before) = self.checks.take() {
            let file = self.root.join(CHECKS).join("all/rp_filter");
            results.push(std::fs::write(&file, before).map_err(|e| format!("{}: {e}", file.display())));
        }
        results
    }

    /// With strict checks the system drops packets that come from elsewhere
    /// than where its own would go, which is the device now. The highest
    /// value counts, that for all interfaces or that for one.
    fn loosen_checks(&mut self) -> Result<(), String> {
        let dir = self.root.join(CHECKS);
        let of = |name: &std::ffi::OsStr| {
            let text = std::fs::read_to_string(dir.join(name).join("rp_filter")).unwrap_or_default();
            text.trim().parse().unwrap_or(0)
        };
        let all: u8 = of("all".as_ref());
        let interfaces = std::fs::read_dir(&dir).into_iter().flatten().flatten();
        let strict = interfaces
            .map(|entry| entry.file_name())
            .filter(|name| name != "lo")
            .any(|name| all.max(of(&name)) == 1);
        if strict {
            let file = dir.join("all/rp_filter");
            std::fs::write(&file, "2").map_err(|e| format!("{}: {e}", file.display()))?;
            self.checks = Some(all.to_string());
        }
        Ok(())
    }

    fn up_mac(&mut self) -> Result<(), String> {
        // Ours would not collide with those.
        if network::mac_has_halves(&self.run) {
            return Err(ANOTHER_VPN.into());
        }
        self.add_route(["-inet", PLACEHOLDERS])?;
        for net in EVERYTHING_MAC {
            self.add_route(["-inet", net])?;
        }
        if self.has_v6 {
            for net in EVERYTHING_MAC_V6 {
                self.add_route(["-inet6", net])?;
            }
        } else if (self.run)(ROUTE, &["-n", "get", "-inet6", "default"]).is_ok_and(|text| text.contains("interface:")) {
            return Err(NO_V6.into());
        }
        let servers = Servers::read(&self.run)?;
        self.servers = Some(servers.clone());
        servers.replace(&self.run)?;
        self.forget_names();
        Ok(())
    }

    fn down_mac(&mut self) -> Vec<Result<(), String>> {
        let mut results = Vec::new();
        if let Some(servers) = &self.servers {
            let done = servers.put_back(&self.run).map(drop);
            // Otherwise it can be tried again.
            if done.is_ok() {
                self.servers = None;
            }
            results.push(done);
        }
        // Only ours: `route` does not look at whose they are.
        for route in std::mem::take(&mut self.routes) {
            results.push(self.route("delete", route));
        }
        self.forget_names();
        results
    }

    /// Has a Mac use the resolvers from before a client that was killed, see
    /// [`Servers::lines`].
    pub fn put_back(&self, line: &str) -> Result<(), String> {
        if Servers::parse(line).put_back(&self.run)? {
            self.forget_names();
        }
        Ok(())
    }

    fn add_route(&mut self, route: [&'static str; 2]) -> Result<(), String> {
        self.route("add", route)?;
        self.routes.push(route);
        Ok(())
    }

    /// `route` reports success whatever happens, so its words count.
    fn route(&self, change: &str, [family, net]: [&str; 2]) -> Result<(), String> {
        let answer = (self.run)(ROUTE, &["-n", change, family, net, "-interface", &self.device])?;
        let trouble = [
            "File exists",
            "not in table",
            "not permitted",
            "bad address",
            "unreachable",
        ];
        match trouble.iter().any(|words| answer.contains(words)) {
            true => Err(answer.trim().into()),
            false => Ok(()),
        }
    }

    /// Has a Mac ask again for what it asked before.
    fn forget_names(&self) {
        let _ = (self.run)("/usr/bin/dscacheutil", &["-flushcache"]);
        let _ = (self.run)("/usr/bin/killall", &["-HUP", "mDNSResponder"]);
    }

    fn ip(&self, args: &[&str]) -> Result<(), String> {
        (self.run)("ip", args).map(drop)
    }

    fn resolved(&self, args: &[&str]) -> Result<(), String> {
        (self.run)("resolvectl", args).map(drop)
    }

    fn has_resolved(&self) -> bool {
        self.root.join("run/systemd/resolve/resolv.conf").exists()
    }

    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.root.join(file)).unwrap_or_default()
    }
}

const ANOTHER_VPN: &str = "Another VPN already takes all traffic. Switch it off first.";
const NO_V6: &str = "The TUN device got no IPv6 address, so that traffic would go past the client.";

#[cfg(test)]
mod tests {
    use super::super::services::tests::{LAN, Mac, WIFI};
    use super::*;
    use crate::client::programs::NETWORKSETUP;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex};

    /// A system that writes down what it is told.
    #[derive(Clone, Default)]
    struct System {
        commands: Arc<Mutex<Vec<String>>>,
        /// Commands that contain this fail with that.
        broken: Arc<Mutex<Option<(&'static str, &'static str)>>>,
        mac: Mac,
    }

    impl System {
        fn runner(&self) -> Runner {
            let system = self.clone();
            Box::new(move |program, args| {
                if program == NETWORKSETUP {
                    return system.mac.answer(args);
                }
                let command = format!("{program} {}", args.join(" "));
                if let Some((which, error)) = *system.broken.lock().unwrap()
                    && command.contains(which)
                {
                    return Err(error.into());
                }
                system.commands.lock().unwrap().push(command);
                Ok(String::new())
            })
        }

        fn take(&self) -> Vec<String> {
            std::mem::take(&mut self.commands.lock().unwrap())
        }

        fn fail(&self, which: &'static str, error: &'static str) {
            *self.broken.lock().unwrap() = Some((which, error));
        }
    }

    fn put(root: &Path, file: &str, text: &str) {
        let file = root.join(file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }

    const ADDRESSES: [&str; 3] = [
        "ip addr add 198.18.0.1/15 dev tun7",
        "ip link set tun7 mtu 65535 up",
        "ip -6 addr add fd6e:6f72:7468::1/64 dev tun7 nodad",
    ];
    const FLUSH: [&str; 2] = [
        "ip -4 route flush dev tun7 proto static",
        "ip -6 route flush dev tun7 proto static",
    ];

    #[test]
    fn linux_sends_everything_and_its_questions_to_the_device() {
        let (system, root) = (System::default(), crate::test_dir());
        put(
            root.path(),
            "etc/resolv.conf",
            "nameserver 192.168.1.1\nnameserver 127.0.0.1\nnameserver 2001:db8::53\n",
        );
        let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
        assert_eq!(system.take(), ADDRESSES);
        takeover.up().unwrap();
        assert_eq!(
            system.take(),
            [
                "ip -4 route add 0.0.0.0/1 dev tun7 proto static",
                "ip -4 route add 128.0.0.0/2 dev tun7 proto static",
                "ip -4 route add 192.0.0.0/3 dev tun7 proto static",
                "ip -6 route add ::/1 dev tun7 proto static",
                "ip -4 route add 192.168.1.1 dev tun7 proto static",
                "ip -6 route add 2001:db8::53 dev tun7 proto static",
            ]
        );
        takeover.down().unwrap();
        assert_eq!(system.take(), FLUSH);
    }

    /// Another network has others, and nobody tells.
    #[test]
    fn new_resolvers_nearby_are_not_asked_past_the_device() {
        let (system, root) = (System::default(), crate::test_dir());
        let conf = "etc/resolv.conf";
        put(root.path(), conf, "nameserver 192.168.1.1\n");
        let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
        takeover.follow_resolvers();
        assert_eq!(system.take(), ADDRESSES, "nothing goes to the device yet");
        takeover.up().unwrap();
        system.take();
        takeover.follow_resolvers();
        assert!(system.take().is_empty(), "nothing is new");

        put(root.path(), conf, "nameserver 10.7.0.1\nnameserver 2001:db8::53\n");
        system.fail("10.7.0.1", "RTNETLINK answers: No buffer space available");
        takeover.follow_resolvers();
        system.take();
        system.fail("nothing", "");
        takeover.follow_resolvers();
        let routes = [
            "ip -4 route add 10.7.0.1 dev tun7 proto static",
            "ip -6 route add 2001:db8::53 dev tun7 proto static",
        ];
        assert_eq!(system.take(), routes, "what failed is tried again");
        takeover.follow_resolvers();
        assert!(system.take().is_empty());

        takeover.down().unwrap();
        assert_eq!(system.take(), FLUSH);
        put(root.path(), conf, "nameserver 10.8.0.1\n");
        takeover.follow_resolvers();
        assert!(system.take().is_empty(), "it is not ours any more");
    }

    #[test]
    fn systemd_resolved_asks_the_client_until_the_end() {
        let (system, root) = (System::default(), crate::test_dir());
        let resolved = root.path().join("run/systemd/resolve");
        std::fs::create_dir_all(&resolved).unwrap();
        std::fs::write(resolved.join("resolv.conf"), "").unwrap();
        let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
        takeover.up().unwrap();
        let commands = system.take();
        assert!(
            commands.contains(&"resolvectl dns tun7 198.18.0.2".into()),
            "{commands:?}"
        );
        assert!(commands.contains(&"resolvectl domain tun7 ~.".into()), "{commands:?}");
        takeover.down().unwrap();
        assert!(system.take().contains(&"resolvectl revert tun7".into()));
    }

    #[test]
    fn a_change_that_fails_halfway_is_undone() {
        let (system, root) = (System::default(), crate::test_dir());
        put(root.path(), "proc/sys/net/ipv4/conf/all/rp_filter", "0\n");
        put(root.path(), "proc/sys/net/ipv4/conf/eth0/rp_filter", "1\n");
        let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
        system.take();
        system.fail("192.0.0.0/3", "RTNETLINK answers: File exists");
        assert!(takeover.up().unwrap_err().contains("Another VPN"));
        let commands = system.take();
        assert_eq!(commands[commands.len() - 2..], FLUSH);
        let all = root.path().join("proc/sys/net/ipv4/conf/all/rp_filter");
        assert_eq!(std::fs::read_to_string(all).unwrap(), "0");
    }

    #[test]
    fn strict_checks_are_loosened_for_the_time_being() {
        let all = "proc/sys/net/ipv4/conf/all/rp_filter";
        for (before, eth0, during) in [
            ("0\n", "1\n", "2"),
            ("1\n", "0\n", "2"),
            ("0\n", "2\n", "0\n"),
            ("2\n", "1\n", "2\n"),
        ] {
            let (system, root) = (System::default(), crate::test_dir());
            put(root.path(), all, before);
            put(root.path(), "proc/sys/net/ipv4/conf/eth0/rp_filter", eth0);
            put(root.path(), "proc/sys/net/ipv4/conf/lo/rp_filter", "1\n");
            let now = || std::fs::read_to_string(root.path().join(all)).unwrap();
            let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
            takeover.up().unwrap();
            assert_eq!(now(), during, "{before:?} {eth0:?}");
            takeover.down().unwrap();
            assert_eq!(now().trim(), before.trim());
        }
    }

    #[test]
    fn ipv6_never_goes_past_the_device() {
        let (system, root) = (System::default(), crate::test_dir());
        system.fail("-6 addr", "RTNETLINK answers: Permission denied");
        let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
        takeover.up().unwrap();
        assert!(
            !system.take().iter().any(|command| command.contains("-6")),
            "there is none"
        );
        takeover.down().unwrap();
        let zeros = "0".repeat(32);
        put(
            root.path(),
            "proc/net/ipv6_route",
            &format!(
                "{zeros} 00 {zeros} 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n"
            ),
        );
        assert!(takeover.up().unwrap_err().contains("IPv6"));
    }

    #[test]
    fn a_mac_sends_everything_and_its_questions_to_the_device() {
        let (system, root) = (System::default(), crate::test_dir());
        system.mac.put(WIFI, &["9.9.9.9"]);
        let mut takeover = Takeover::new(system.runner(), "utun7".into(), true, root.path()).unwrap();
        assert_eq!(
            system.take(),
            [
                "/sbin/ifconfig utun7 inet 198.18.0.1 198.18.0.2 netmask 255.254.0.0 mtu 9000 up",
                "/sbin/ifconfig utun7 inet6 fd6e:6f72:7468::1 prefixlen 64",
            ]
        );
        takeover.up().unwrap();
        let commands = system.take();
        for net in [
            "-inet 198.18.0.0/15",
            "-inet 1.0.0.0/8",
            "-inet 192.0.0.0/3",
            "-inet6 2000::/3",
        ] {
            let command = format!("/sbin/route -n add {net} -interface utun7");
            assert!(commands.contains(&command), "{commands:?}");
        }
        assert_eq!(system.mac.get(WIFI), ["198.18.0.2"]);
        assert_eq!(system.mac.get(LAN), ["198.18.0.2"]);
        takeover.down().unwrap();
        assert_eq!(system.mac.get(WIFI), ["9.9.9.9"]);
        assert!(system.mac.get(LAN).is_empty());
        let commands = system.take();
        assert!(commands.contains(&"/sbin/route -n delete -inet 1.0.0.0/8 -interface utun7".into()));
        assert!(commands.contains(&"/usr/bin/killall -HUP mDNSResponder".into()));
    }

    /// Whether `net` has the address.
    fn has(net: &str, ip: IpAddr) -> bool {
        let number = |ip| match ip {
            IpAddr::V4(ip) => u128::from(u32::from(ip)) << 96,
            IpAddr::V6(ip) => ip.into(),
        };
        let (start, bits) = net.split_once('/').unwrap();
        let (start, bits): (IpAddr, u32) = (start.parse().unwrap(), bits.parse().unwrap());
        start.is_ipv4() == ip.is_ipv4() && (number(start) ^ number(ip)) >> (128 - bits) == 0
    }

    #[test]
    fn a_mac_still_finds_its_default_route() {
        let (system, root) = (System::default(), crate::test_dir());
        let mut takeover = Takeover::new(system.runner(), "utun7".into(), true, root.path()).unwrap();
        takeover.up().unwrap();
        let commands = system.take();
        let nets: Vec<&str> = commands
            .iter()
            .filter_map(|command| command.strip_prefix("/sbin/route -n add ")?.split(' ').nth(1))
            .collect();
        let is_ours = |ip: IpAddr| nets.iter().any(|net| has(net, ip));
        // It asks for these two when it looks for that route.
        for ip in ["0.0.0.0", "::", "::1", "224.0.0.251", "fe80::1", "ff02::fb"] {
            assert!(!is_ours(ip.parse().unwrap()), "{ip} of {nets:?}");
        }
        for first in 1..224 {
            let ip = Ipv4Addr::new(first, 2, 3, 4);
            assert!(is_ours(ip.into()), "{ip} of {nets:?}");
        }
        for first in (0x100..0x8000).chain([0x64]) {
            let ip = Ipv6Addr::new(first, 0xff9b, 0, 0, 0, 0, 0, 1);
            assert!(is_ours(ip.into()), "{ip} of {nets:?}");
        }
    }

    #[test]
    fn a_mac_with_another_vpn_is_left_alone() {
        for (family, route) in [
            ("inet", "0/1    10.8.0.1    UGSc    utun3"),
            ("inet6", "::/1    utun3    USc    utun3"),
        ] {
            let (system, root) = (System::default(), crate::test_dir());
            let inner = system.runner();
            let run: Runner = Box::new(move |program, args| match args {
                ["-rn", "-f", its] if *its == family => Ok(format!("Routing tables\n\n{route}\n")),
                _ => inner(program, args),
            });
            let mut takeover = Takeover::new(run, "utun7".into(), true, root.path()).unwrap();
            assert!(takeover.up().unwrap_err().contains("Another VPN"));
            assert!(system.mac.get(WIFI).is_empty(), "nothing was changed");
            let commands = system.take();
            assert!(!commands.iter().any(|command| command.contains("add")), "{commands:?}");
        }
    }

    #[test]
    fn a_mac_that_keeps_quiet_about_an_error_is_not_believed() {
        let (system, root) = (System::default(), crate::test_dir());
        let inner = system.runner();
        let run: Runner = Box::new(move |program, args| {
            let answer = inner(program, args)?;
            Ok(match args.contains(&"add") {
                true => "add net 1.0.0.0/8: gateway utun7: File exists\n".into(),
                false => answer,
            })
        });
        let mut takeover = Takeover::new(run, "utun7".into(), true, root.path()).unwrap();
        assert!(takeover.up().unwrap_err().contains("Another VPN"));
        assert!(system.mac.get(WIFI).is_empty(), "nothing was changed");
        // `route` does not look at whose route it deletes.
        let commands = system.take();
        assert!(
            !commands.iter().any(|command| command.contains("delete")),
            "{commands:?}"
        );
    }
}
