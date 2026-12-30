//! Which way a connection goes: through the server, straight to its
//! destination, or nowhere.

use std::fmt::{self, Display};
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::socks::Destination;
use crate::rules::{Hit, Rules};
use crate::session::vless::Address;

/// Some public lists of domains have several megabytes.
const MAX_FILE: u64 = 32 * 1024 * 1024;

/// The rules as the user writes them. The lists have the rules that [`Rules`]
/// reads, and `file:PATH` for a file with one of them per line.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Routing {
    /// Whether the server gets what no rule is about. Otherwise it goes
    /// directly to its destination.
    pub proxy_by_default: bool,
    /// Whether this machine and its local network count as `direct`, unless
    /// another rule is about them.
    pub private_direct: bool,
    /// Whether the domains that the network announces are its own: its
    /// resolver then answers for them, unless a rule is about the name. Older
    /// versions do not know this, so it is only written down if it is on.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub network_domains: bool,
    pub block: Vec<String>,
    pub direct: Vec<String>,
    pub proxy: Vec<String>,
}

impl Default for Routing {
    fn default() -> Self {
        Routing {
            proxy_by_default: true,
            private_direct: true,
            network_domains: false,
            block: Vec::new(),
            direct: Vec::new(),
            proxy: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Proxy,
    Direct,
    Block,
}

/// The rules, ready to be asked about each connection.
pub struct Routes {
    block: Rules,
    direct: Rules,
    proxy: Rules,
    proxy_by_default: bool,
    private_direct: bool,
    pub network_domains: bool,
    test: Option<Destination>,
}

/// Everything goes through the server.
impl Default for Routes {
    fn default() -> Self {
        Routes {
            block: Rules::default(),
            direct: Rules::default(),
            proxy: Rules::default(),
            proxy_by_default: true,
            private_direct: false,
            network_domains: false,
            test: None,
        }
    }
}

impl Routes {
    /// Paths in `routing` that are not absolute start at `dir`.
    pub fn new(routing: &Routing, dir: &Path) -> Result<Self, String> {
        Ok(Routes {
            block: compile(&routing.block, "block", dir)?,
            direct: compile(&routing.direct, "direct", dir)?,
            proxy: compile(&routing.proxy, "proxy", dir)?,
            proxy_by_default: routing.proxy_by_default,
            private_direct: routing.private_direct,
            network_domains: routing.network_domains,
            test: None,
        })
    }

    /// Reads the file for `--routes`.
    pub fn read(path: &Path) -> Result<Self, String> {
        let at = |why: &dyn Display| format!("{}: {why}", path.display());
        let routing = toml::from_str(&read_file(path)?).map_err(|e| at(&e))?;
        Self::new(&routing, path.parent().unwrap_or(Path::new(""))).map_err(|e| at(&e))
    }

    /// The self-test is about the server, whatever the rules say.
    pub fn with_test(self, test: Destination) -> Self {
        Routes {
            test: Some(test),
            ..self
        }
    }

    pub fn of(&self, destination: &Destination) -> Route {
        self.why(destination).0
    }

    pub fn why(&self, destination: &Destination) -> (Route, Why<'_>) {
        if self.test.as_ref() == Some(destination) {
            return (Route::Proxy, Why::Test);
        }
        let (address, port) = destination;
        let host = match address {
            Address::V4(ip) => Host::Ip((*ip).into()),
            Address::V6(ip) => Host::Ip((*ip).into()),
            // Some apps send an address as if it were a name.
            Address::Domain(name) => name.parse().map_or(Host::Name(name), Host::Ip),
        };
        // Rules for what happens anyway are exceptions from the others.
        let (default, exceptions, others, other) = if self.proxy_by_default {
            (Route::Proxy, &self.proxy, &self.direct, Route::Direct)
        } else {
            (Route::Direct, &self.direct, &self.proxy, Route::Proxy)
        };
        for (rules, route) in [(&self.block, Route::Block), (exceptions, default), (others, other)] {
            if let Some(rule) = rules.port(*port).or_else(|| host.find(rules)) {
                return (route, Why::Rule(rule));
            }
        }
        if self.private_direct && host.is_private() {
            (Route::Direct, Why::LocalNetwork)
        } else {
            (default, Why::Default)
        }
    }
}

/// What decided about a destination.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Why<'a> {
    Rule(Hit<'a>),
    LocalNetwork,
    Default,
    Test,
}

impl Display for Why<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Rule(rule) => write!(f, "rule {rule}"),
            Why::LocalNetwork => f.write_str("local network"),
            Why::Default => f.write_str("by default"),
            Why::Test => f.write_str("self-test"),
        }
    }
}

enum Host<'a> {
    Ip(IpAddr),
    Name(&'a str),
}

impl Host<'_> {
    fn find<'a>(&self, rules: &'a Rules) -> Option<Hit<'a>> {
        match self {
            Host::Ip(ip) => rules.ip(*ip),
            Host::Name(name) => rules.domain(name),
        }
    }

    /// Whether only this machine or its network can say where that is.
    fn is_private(&self) -> bool {
        const ENDS: [&str; 5] = [".localhost", ".local", ".lan", ".home.arpa", ".internal"];
        match self {
            Host::Ip(ip) => crate::net::is_private(*ip),
            Host::Name(name) => {
                let name = name.trim_end_matches('.');
                let ends_in = |end: &str| {
                    let start = name.len().checked_sub(end.len());
                    start.is_some_and(|start| name.as_bytes()[start..].eq_ignore_ascii_case(end.as_bytes()))
                };
                !name.contains('.') || ENDS.into_iter().any(ends_in)
            }
        }
    }
}

fn compile(list: &[String], what: &str, dir: &Path) -> Result<Rules, String> {
    let mut rules = Rules::default();
    for item in list {
        match item.trim().strip_prefix("file:") {
            Some("") => return Err(format!("{what}: `file:` needs a path")),
            Some(path) => add_file(&mut rules, &dir.join(path))?,
            None => rules.add(item).map_err(|why| format!("{what}: `{item}` {why}"))?,
        }
    }
    Ok(rules)
}

/// One rule per line, and comments after `#`.
fn add_file(rules: &mut Rules, path: &Path) -> Result<(), String> {
    for (i, line) in read_file(path)?.lines().enumerate() {
        let rule = line.split('#').next().unwrap_or_default().trim();
        if !rule.is_empty() {
            rules
                .add(rule)
                .map_err(|why| format!("{}, line {}: `{rule}` {why}", path.display(), i + 1))?;
        }
    }
    Ok(())
}

fn read_file(path: &Path) -> Result<String, String> {
    let at = |why: &dyn Display| format!("{}: {why}", path.display());
    // Opening a pipe would wait for somebody to write to it.
    if !std::fs::metadata(path).map_err(|e| at(&e))?.is_file() {
        return Err(at(&"is not a file"));
    }
    let mut text = String::new();
    let read = File::open(path).and_then(|file| file.take(MAX_FILE + 1).read_to_string(&mut text));
    if read.map_err(|e| at(&e))? as u64 > MAX_FILE {
        return Err(at(&format_args!("is longer than {} MiB", MAX_FILE >> 20)));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(rules: &[&str]) -> Vec<String> {
        rules.iter().map(|rule| rule.to_string()).collect()
    }

    fn routes(routing: Routing) -> Routes {
        Routes::new(&routing, Path::new("/nowhere")).unwrap()
    }

    fn of(routes: &Routes, host: &str, port: u16) -> Route {
        let address = host
            .parse::<IpAddr>()
            .map_or_else(|_| Address::Domain(host.into()), Address::from);
        routes.of(&(address, port))
    }

    #[test]
    fn a_file_without_new_settings_stays_readable_for_older_versions() {
        let mut routing = Routing::default();
        assert!(!toml::to_string(&routing).unwrap().contains("network_domains"));
        routing.network_domains = true;
        let written = toml::to_string(&routing).unwrap();
        assert_eq!(toml::from_str::<Routing>(&written).unwrap(), routing);
    }

    #[test]
    fn the_reason_is_what_decided() {
        let routes = routes(Routing {
            block: list(&["port:25"]),
            direct: list(&["example.com"]),
            proxy: list(&["10.0.0.0/8"]),
            ..Routing::default()
        });
        for (host, port, why) in [
            ("a.example.com", 25, "rule port:25"),
            ("a.example.com", 443, "rule example.com"),
            ("10.1.1.1", 443, "rule 10.0.0.0/8"),
            ("nas", 443, "local network"),
            ("example.org", 443, "by default"),
        ] {
            let address = Address::Domain(host.into());
            assert_eq!(routes.why(&(address, port)).1.to_string(), why);
        }
    }

    /// A directory of its own for each test, gone when that ends.
    struct Dir(std::path::PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("reality-ktls-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        fn write(&self, name: &str, text: impl AsRef<[u8]>) -> std::path::PathBuf {
            std::fs::write(self.0.join(name), text).unwrap();
            self.0.join(name)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_first_list_about_a_destination_decides() {
        let mut routing = Routing {
            private_direct: false,
            block: list(&["ads.test", "port:25", "192.0.2.0/24"]),
            direct: list(&["example.com", "198.51.100.0/24", "ads.test"]),
            proxy: list(&["full:www.example.com", "198.51.100.7"]),
            ..Routing::default()
        };
        for by_default in [true, false] {
            routing.proxy_by_default = by_default;
            let routes = routes(routing.clone());
            let default = if by_default { Route::Proxy } else { Route::Direct };
            for (host, port, route) in [
                ("x.ads.test", 443, Route::Block),
                ("example.com", 25, Route::Block),
                ("192.0.2.9", 443, Route::Block),
                ("example.com", 443, Route::Direct),
                ("a.www.example.com", 443, Route::Direct),
                ("198.51.100.8", 443, Route::Direct),
                ("example.org", 443, default),
                ("8.8.8.8", 53, default),
                ("2001:4860:4860::8888", 53, default),
                // In both lists: that is an exception from the list that changes something.
                ("www.example.com", 443, Route::Proxy),
                ("198.51.100.7", 443, Route::Proxy),
            ] {
                let expected = match (host, by_default) {
                    ("www.example.com" | "198.51.100.7", false) => Route::Direct,
                    _ => route,
                };
                assert_eq!(of(&routes, host, port), expected, "{host}:{port}, {by_default}");
            }
        }
    }

    #[test]
    fn no_rule_is_about_the_self_test() {
        let test = (Address::Domain("test.example".into()), 80);
        for proxy_by_default in [true, false] {
            let routing = Routing {
                proxy_by_default,
                block: list(&["test.example"]),
                ..Routing::default()
            };
            let routes = routes(routing).with_test(test.clone());
            assert_eq!(routes.of(&test), Route::Proxy);
            assert_eq!(of(&routes, "test.example", 443), Route::Block);
        }
    }

    #[test]
    fn this_machine_and_its_network_go_direct_unless_a_rule_says_otherwise() {
        let local = [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "239.255.255.250",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:192.168.1.1",
            "localhost",
            "LOCALHOST.",
            "a.localhost",
            "nas",
            "printer.local",
            "Router.LAN",
            "nas.home.arpa",
            "db.internal",
        ];
        let global = [
            "8.8.8.8",
            "2606:4700::1111",
            "example.com",
            "local.example.com",
            "xlocal.test",
        ];
        let private = routes(Routing::default());
        let off = routes(Routing {
            private_direct: false,
            ..Routing::default()
        });
        let ruled = routes(Routing {
            block: list(&["192.168.1.1"]),
            proxy: list(&["10.0.0.0/8", "nas"]),
            ..Routing::default()
        });
        for host in local {
            assert_eq!(of(&private, host, 80), Route::Direct, "{host}");
            assert_eq!(of(&off, host, 80), Route::Proxy, "{host}");
            assert_eq!(of(&Routes::default(), host, 80), Route::Proxy, "{host}");
            let expected = match host {
                "192.168.1.1" | "::ffff:192.168.1.1" => Route::Block,
                "10.1.2.3" | "nas" => Route::Proxy,
                _ => Route::Direct,
            };
            assert_eq!(of(&ruled, host, 80), expected, "{host}");
        }
        for host in global {
            assert_eq!(of(&private, host, 80), Route::Proxy, "{host}");
        }
        // Some apps send an address as if it were a name.
        let as_name = |ip: &str| (Address::Domain(ip.into()), 80);
        assert_eq!(private.of(&as_name("192.168.1.1")), Route::Direct);
        assert_eq!(private.of(&as_name("::1")), Route::Direct);
        assert_eq!(private.of(&as_name("8.8.8.8")), Route::Proxy);
        assert_eq!(ruled.of(&as_name("192.168.1.1")), Route::Block);
    }

    #[test]
    fn rules_come_from_files_too() {
        let dir = Dir::new("route-files");
        dir.write(
            "ads.txt",
            "# advertisers\r\nads.test\r\n\r\n  full:track.test # one name\nkeyword:banner\n192.0.2.0/24",
        );
        let absolute = dir.write("home.txt", "home.test");
        let config = dir.write(
            "routes.toml",
            format!(
                "block = ['file:ads.txt', 'spam.test']\ndirect = ['file:{}']\n",
                absolute.display()
            ),
        );
        let routes = Routes::read(&config).unwrap();
        for (host, route) in [
            ("a.ads.test", Route::Block),
            ("track.test", Route::Block),
            ("a.track.test", Route::Proxy),
            ("mybanner.test", Route::Block),
            ("192.0.2.1", Route::Block),
            ("spam.test", Route::Block),
            ("home.test", Route::Direct),
            ("192.168.0.1", Route::Direct),
            ("example.com", Route::Proxy),
        ] {
            assert_eq!(of(&routes, host, 443), route, "{host}");
        }
        let empty = dir.write("empty.toml", "");
        assert_eq!(of(&Routes::read(&empty).unwrap(), "example.com", 443), Route::Proxy);
    }

    #[test]
    fn a_rule_that_cannot_be_read_is_an_error_that_says_where_it_is() {
        let dir = Dir::new("route-errors");
        dir.write("bad.txt", "good.test\n\nnot a name\n");
        dir.write("nested.txt", "file:other.txt\n");
        dir.write("bittorrent.txt", "bittorrent");
        dir.write("binary.txt", [0xff, 0xfe, 0]);
        std::fs::File::create(dir.0.join("huge.txt"))
            .unwrap()
            .set_len(MAX_FILE + 1)
            .unwrap();
        let error = |rule: &str| {
            let routing = Routing {
                direct: list(&[rule]),
                ..Routing::default()
            };
            Routes::new(&routing, &dir.0).map(drop).unwrap_err()
        };
        for (rule, hints) in [
            ("exa mple.com", &["direct", "`exa mple.com`"][..]),
            ("bittorrent", &["direct", "not supported"]),
            ("file:", &["direct", "file:"]),
            ("file:bad.txt", &["bad.txt, line 3", "`not a name`"]),
            ("file:nested.txt", &["nested.txt, line 1", "file:other.txt"]),
            ("file:bittorrent.txt", &["bittorrent.txt, line 1", "not supported"]),
            ("file:binary.txt", &["binary.txt"]),
            ("file:huge.txt", &["huge.txt", "32 MiB"]),
            ("file:missing.txt", &["missing.txt"]),
            ("file:/", &["not a file"]),
            // Nobody writes to it: opening it would never end.
            ("file:pipe", &["pipe", "not a file"]),
        ] {
            if rule == "file:pipe" {
                let path = std::ffi::CString::new(dir.0.join("pipe").to_str().unwrap()).unwrap();
                // SAFETY: `path` is a string that ends in a zero byte.
                assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            }
            let error = error(rule);
            assert!(hints.iter().all(|hint| error.contains(hint)), "{rule}: {error}");
        }

        for (text, hint) in [
            ("blocked = ['a.test']", "blocked"),
            ("block = 'a.test'", "block"),
            ("block = ['a..test']", "a..test"),
        ] {
            let path = dir.write("routes.toml", text);
            let error = Routes::read(&path).map(drop).unwrap_err();
            assert!(error.contains(hint) && error.contains("routes.toml"), "{text}: {error}");
        }
        let missing = Routes::read(&dir.0.join("none.toml")).map(drop).unwrap_err();
        assert!(missing.contains("none.toml"), "{missing}");
    }
}
