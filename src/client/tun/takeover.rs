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
mod tests;
