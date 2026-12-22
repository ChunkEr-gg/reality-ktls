//! `reality-ktls setup`: a guided first configuration.

use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::path::Path;

use super::doc::{string, strings};
use super::term::{Color, Res, Term};
use super::{actions, show_cover_report, system, valid_address, valid_user_name};
use crate::check_cover::{Line, Target};
use crate::config::split_host_port;
use crate::{crypto, util};

/// Large sites that serve TLS 1.3 and h2; `check-cover` still vets the pick.
const SUGGESTED_COVERS: [&str; 4] = [
    "www.microsoft.com",
    "www.apple.com",
    "dl.google.com",
    "www.cloudflare.com",
];

pub struct RealityAnswers {
    pub private_key: String,
    pub public_key: String,
    pub cover: String,
    pub server_name: String,
}

pub struct KtlsAnswers {
    pub domain: String,
    pub cert: String,
    pub key: String,
    pub fallback: Option<String>,
}

pub struct Answers {
    pub port: u16,
    pub public_address: Option<String>,
    pub reality: Option<RealityAnswers>,
    pub ktls: Option<KtlsAnswers>,
    pub users: Vec<(String, String)>,
    pub block_bittorrent: bool,
    pub ip: &'static str,
    pub log_file: Option<String>,
}

/// What the wizard needs from the outside world, so tests can stand in.
pub struct Env<'a> {
    /// Probes a cover for a server listening on the given port; `None`
    /// skips the check.
    pub probe: &'a dyn Fn(&Target, u16) -> Option<Vec<Line>>,
    /// Global addresses on this host, offered for share links.
    pub public_ips: Vec<IpAddr>,
    pub exists: &'a dyn Fn(&str) -> bool,
}

fn ask_port<R: BufRead, W: Write>(t: &mut Term<R, W>) -> Res<u16> {
    t.ask_valid("Port to listen on", Some("443"), |s| match s.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err("enter a port from 1 to 65535".into()),
    })
}

fn ask_address<R: BufRead, W: Write>(t: &mut Term<R, W>, env: &Env, required: bool) -> Res<Option<String>> {
    t.note("Clients need this server's public IP address or a DNS name that points to it.");
    t.note("It is only used in share links.");
    let mut options: Vec<String> = env.public_ips.iter().map(|ip| ip.to_string()).collect();
    if !options.is_empty() {
        options.push("Something else (a DNS name, or the address in front of NAT)".into());
        let refs: Vec<&str> = options.iter().map(String::as_str).collect();
        let i = t.choose("Address clients will use", &refs, 0)?;
        if i < env.public_ips.len() {
            return Ok(Some(options[i].clone()));
        }
    }
    if options.is_empty() {
        t.note("No public address is configured on this host (it may be behind NAT).");
    }
    let q = if required {
        "Public address"
    } else {
        "Public address (empty to use the domain)"
    };
    t.ask_valid(q, None, |s| {
        if s.is_empty() {
            return if required {
                Err("an address is required for REALITY links".into())
            } else {
                Ok(None)
            };
        }
        valid_address(s).map(|()| Some(s.to_owned()))
    })
}

fn ask_cover<R: BufRead, W: Write>(t: &mut Term<R, W>, env: &Env, port: u16) -> Res<(String, String)> {
    t.note("Unauthenticated visitors are passed through to a real website (the cover),");
    t.note("so probes see that site. Pick a large HTTPS site that is reachable from this");
    t.note("server; one hosted near the server works best.");
    loop {
        let mut options: Vec<String> = SUGGESTED_COVERS.iter().map(|s| s.to_string()).collect();
        options.push("Another site".into());
        let refs: Vec<&str> = options.iter().map(String::as_str).collect();
        let i = t.choose("Cover site", &refs, 0)?;
        let (addr, sni) = if i < SUGGESTED_COVERS.len() {
            (format!("{}:443", SUGGESTED_COVERS[i]), SUGGESTED_COVERS[i].to_owned())
        } else {
            let site = t.ask_valid("Site (host or host:port)", None, |s| {
                let addr = if split_host_port(s).is_some() {
                    s.to_owned()
                } else if s.parse::<std::net::Ipv6Addr>().is_ok() {
                    format!("[{s}]:443")
                } else {
                    format!("{s}:443")
                };
                let (host, _) = split_host_port(&addr).ok_or("not a valid host or host:port")?;
                if host.is_empty() || host.contains(char::is_whitespace) {
                    return Err("not a host name".into());
                }
                Ok(addr)
            })?;
            let (host, _) = split_host_port(&site).unwrap_or_default();
            let sni = if host.parse::<IpAddr>().is_ok() {
                t.ask_valid("Server name (SNI) clients should send", None, |s| {
                    let s = s.to_ascii_lowercase();
                    if s.contains('.') && !s.starts_with("*.") && crate::config::valid_server_name(&s) {
                        Ok(s)
                    } else {
                        Err("enter a DNS name".into())
                    }
                })?
            } else {
                host.to_ascii_lowercase()
            };
            (site, sni)
        };
        let target = Target {
            addr: addr.clone(),
            sni: sni.clone(),
        };
        match (env.probe)(&target, port) {
            None => return Ok((addr, sni)),
            Some(lines) => {
                t.say(&format!("Checking {addr} (sni {sni}) ..."));
                if show_cover_report(t, &lines) || t.confirm("Use it anyway?", false)? {
                    return Ok((addr, sni));
                }
            }
        }
    }
}

fn ask_ktls<R: BufRead, W: Write>(t: &mut Term<R, W>, env: &Env, reality_name: Option<&str>) -> Res<KtlsAnswers> {
    t.note("kTLS needs a domain that points to this server and a certificate for it.");
    let domain = t.ask_valid("Domain", None, |s| {
        let s = s.to_ascii_lowercase();
        if !s.contains('.') || s.starts_with("*.") || !crate::config::valid_server_name(&s) {
            return Err("enter a DNS name such as vpn.example.org".into());
        }
        if reality_name == Some(s.as_str()) {
            return Err("this is the REALITY server name; kTLS needs a different name".into());
        }
        Ok(s)
    })?;
    let cert = t.ask("Certificate chain (PEM)", Some("/etc/reality-ktls/fullchain.pem"))?;
    let key = t.ask("Private key (PEM)", Some("/etc/reality-ktls/privkey.pem"))?;
    if !(env.exists)(&cert) || !(env.exists)(&key) {
        t.warn("The certificate files do not exist yet; the server will not start until they do.");
        t.note("With Let's Encrypt (port 80 free on this server):");
        t.note(&format!("  certbot certonly --standalone -d {domain}"));
        t.note("Setup can install a renewal hook that copies the files here and reloads.");
    }
    t.note("Visitors to the domain who are not clients see a website: your own web server");
    t.note("on this host, or a built-in 404 page that looks like nginx.");
    let fallback = t.ask_valid("Local web server (host:port, empty for the 404 page)", Some(""), |s| {
        if s.is_empty() {
            Ok(None)
        } else if split_host_port(s).is_some() {
            Ok(Some(s.to_owned()))
        } else {
            Err("enter host:port, e.g. 127.0.0.1:8080".into())
        }
    })?;
    Ok(KtlsAnswers {
        domain,
        cert,
        key,
        fallback,
    })
}

fn ask_users<R: BufRead, W: Write>(t: &mut Term<R, W>) -> Res<Vec<(String, String)>> {
    let mut users: Vec<(String, String)> = Vec::new();
    loop {
        let default = format!("user{}", users.len() + 1);
        let name = t.ask_valid("User name", Some(&default), |s| {
            valid_user_name(s)?;
            if users.iter().any(|(n, _)| n == s) {
                return Err(format!("`{s}` is already added"));
            }
            Ok(s.to_owned())
        })?;
        let uuid = util::format_uuid(&util::random_uuid());
        t.ok(&format!("{name}: {uuid}"));
        users.push((name, uuid));
        if !t.confirm("Add another user?", false)? {
            return Ok(users);
        }
    }
}

/// Asks everything; `None` when the user declines at the summary.
pub fn wizard<R: BufRead, W: Write>(t: &mut Term<R, W>, env: &Env) -> Res<Option<Answers>> {
    t.heading("1/5  How clients connect");
    let mode = t.choose(
        "Mode",
        &[
            "REALITY: looks like a big website, no domain or certificate needed (recommended)",
            "kTLS: your own domain and certificate, served with kernel TLS",
            "Both, on the same port",
        ],
        0,
    )?;
    let (want_reality, want_ktls) = (mode != 1, mode != 0);

    t.heading("2/5  Network");
    let port = ask_port(t)?;
    let public_address = ask_address(t, env, want_reality)?;

    t.heading("3/5  Transport");
    let reality = if want_reality {
        let (cover, server_name) = ask_cover(t, env, port)?;
        let (private, public) = crypto::generate_x25519();
        let public_key = util::base64url_encode(&public);
        t.ok(&format!("generated a REALITY key pair (public key {public_key})"));
        Some(RealityAnswers {
            private_key: util::base64url_encode(&private),
            public_key,
            cover,
            server_name,
        })
    } else {
        None
    };
    let ktls = if want_ktls {
        Some(ask_ktls(t, env, reality.as_ref().map(|r| r.server_name.as_str()))?)
    } else {
        None
    };

    t.heading("4/5  Users");
    let users = ask_users(t)?;

    t.heading("5/5  Options");
    let block_bittorrent = t.confirm("Block BitTorrent (recommended on rented servers)?", true)?;
    let ip = [
        ("auto", "Automatic (try IPv6 and IPv4)"),
        ("prefer_ipv4", "Prefer IPv4"),
        ("prefer_ipv6", "Prefer IPv6"),
        ("ipv4_only", "IPv4 only"),
        ("ipv6_only", "IPv6 only"),
    ];
    let labels: Vec<&str> = ip.iter().map(|(_, l)| *l).collect();
    let ip = ip[t.choose("How should the server reach websites?", &labels, 0)?].0;
    let log_file = match t.choose(
        "Where should logs go?",
        &[
            "The systemd journal (journalctl -u reality-ktls)",
            "A file: /var/log/reality-ktls/server.log",
        ],
        0,
    )? {
        0 => None,
        _ => Some("/var/log/reality-ktls/server.log".to_owned()),
    };

    let a = Answers {
        port,
        public_address,
        reality,
        ktls,
        users,
        block_bittorrent,
        ip,
        log_file,
    };
    summary(t, &a);
    Ok(if t.confirm("Write this configuration?", true)? {
        Some(a)
    } else {
        None
    })
}

fn summary<R: BufRead, W: Write>(t: &mut Term<R, W>, a: &Answers) {
    t.heading("Summary");
    let row = |t: &mut Term<R, W>, k: &str, v: &str| {
        let k = t.paint(Color::Dim, &format!("{k:<12}"));
        t.say(&format!("  {k} {v}"));
    };
    row(t, "Port", &a.port.to_string());
    row(t, "Address", a.public_address.as_deref().unwrap_or("(the kTLS domain)"));
    if let Some(r) = &a.reality {
        row(t, "REALITY", &format!("cover {} as {}", r.cover, r.server_name));
    }
    if let Some(k) = &a.ktls {
        row(
            t,
            "kTLS",
            &format!("{} ({})", k.domain, k.fallback.as_deref().unwrap_or("built-in 404")),
        );
    }
    let names: Vec<&str> = a.users.iter().map(|(n, _)| n.as_str()).collect();
    row(t, "Users", &names.join(", "));
    row(t, "BitTorrent", if a.block_bittorrent { "blocked" } else { "allowed" });
    row(t, "IP family", a.ip);
    row(t, "Logs", a.log_file.as_deref().unwrap_or("journal"));
}

/// The config file for `a`, with comments.
pub fn render(a: &Answers) -> String {
    let date = util::rfc3339(std::time::SystemTime::now());
    let mut s = format!(
        "# reality-ktls configuration, written by `reality-ktls setup` on {}.\n\
         # Manage it with `reality-ktls menu`, or edit it and run\n\
         # `systemctl reload reality-ktls`. All settings: deploy/config.example.toml.\n",
        &date[..10]
    );
    s += &format!("listen = {}\n", strings(&[format!("[::]:{}", a.port)]));
    if let Some(addr) = &a.public_address {
        s += &format!("public_address = {}   # used by share links\n", string(addr));
    }
    s += "log_level = \"info\"\n";
    if let Some(f) = &a.log_file {
        s += &format!("log_file = {}\n", string(f));
    }
    let block: Vec<String> = if a.block_bittorrent {
        vec!["bittorrent".into()]
    } else {
        vec![]
    };
    if !block.is_empty() || a.ip != "auto" {
        s += "\n[outbound]\n";
        if a.ip != "auto" {
            s += &format!("ip = {}\n", string(a.ip));
        }
        if !block.is_empty() {
            s += &format!("block = {}\n", strings(&block));
        }
    }
    if let Some(r) = &a.reality {
        s += &format!(
            "\n[reality]\n# Public key for clients: {}\nprivate_key = {}\ncovers = {}\nserver_names = {}\n",
            r.public_key,
            string(&r.private_key),
            strings(std::slice::from_ref(&r.cover)),
            strings(std::slice::from_ref(&r.server_name)),
        );
    }
    if let Some(k) = &a.ktls {
        s += &format!(
            "\n[ktls]\ndomains = {}\ncert = {}\nkey = {}\n",
            strings(std::slice::from_ref(&k.domain)),
            string(&k.cert),
            string(&k.key)
        );
        if let Some(f) = &k.fallback {
            s += &format!("\n[ktls.fallback]\nhttp1 = {}\n", string(f));
        }
    }
    for (name, uuid) in &a.users {
        s += &format!("\n[[users]]\nname = {}\nuuid = {}\n", string(name), string(uuid));
    }
    s
}

/// The interactive command.
pub fn command(config_path: &Path) -> Res<()> {
    if !super::term::stdin_is_tty() {
        return Err("setup asks questions; run it in a terminal".into());
    }
    let mut t = super::term::std_term();
    t.banner(&[&format!("reality-ktls {}  ·  setup", env!("CARGO_PKG_VERSION"))]);
    t.note("Answer each question, or press Enter to take the [default].");
    if !system::is_root() {
        t.warn("Not running as root: the service cannot be installed, and the config can only");
        t.warn("be written where you have permission. Rerun with sudo for a full install.");
        if !t.confirm("Continue anyway?", false)? {
            return Ok(());
        }
    }
    if config_path.exists() {
        t.warn(&format!("{} already exists.", config_path.display()));
        match t.choose(
            "What now?",
            &[
                "Replace it (the old file is kept as .bak)",
                "Open the management menu instead",
                "Cancel",
            ],
            1,
        )? {
            0 => {}
            1 => return super::menu::run(&mut t, config_path),
            _ => return Ok(()),
        }
    }

    let local = crate::net::LocalAddrs::new();
    let nobody = crate::net::LocalAddrs::with_addrs(vec![]);
    let public_ips: Vec<IpAddr> = local
        .addrs()
        .into_iter()
        .filter(|ip| !crate::net::is_blocked(*ip, false, &nobody))
        .collect();
    // The cover must not be this server on the port it is about to listen on.
    let probe = |target: &Target, port: u16| {
        let listen = [std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port))];
        let own = crate::check_cover::Own {
            addrs: &local,
            listen: &listen,
        };
        let (_, mut reports) = crate::check_cover::check(std::slice::from_ref(target), &own);
        reports.pop()
    };
    let exists = |p: &str| Path::new(p).exists();
    let env = Env {
        probe: &probe,
        public_ips,
        exists: &exists,
    };
    let Some(answers) = wizard(&mut t, &env)? else {
        t.say("Nothing was written.");
        return Ok(());
    };
    let text = render(&answers);
    let base = config_path.parent().unwrap_or(Path::new("."));
    let config =
        crate::config::parse(&text, base).map_err(|e| format!("setup produced an invalid config (a bug): {e}"))?;
    let new_dir = config_path
        .parent()
        .is_some_and(|d| !d.as_os_str().is_empty() && !d.exists());
    if config_path.exists() {
        // Replace means a fresh file with fresh permissions, after a backup.
        let bak = system::backup_path(config_path);
        std::fs::rename(config_path, &bak).map_err(|e| format!("{}: {e}", bak.display()))?;
        if let Err(e) = system::write_config(config_path, &text) {
            // Without a config the service cannot start, and the menu would
            // offer setup again: a new key, and every client broken.
            let _ = std::fs::remove_file(config_path);
            return Err(match std::fs::rename(&bak, config_path) {
                Ok(()) => format!("{e}; the previous config was put back"),
                Err(r) => format!(
                    "{e}; the previous config is {} (could not move it back: {r})",
                    bak.display()
                ),
            });
        }
    } else {
        system::write_config(config_path, &text)?;
    }
    t.ok(&format!("wrote {}", config_path.display()));

    // The service account first: the certificate hook hands files to its group.
    let installed = match actions::offer_service(&mut t, config_path, &config, new_dir) {
        Ok(i) => i,
        Err(e) => {
            t.err(&e);
            false
        }
    };
    // Certificate maintenance and readiness are separate: a failed renewal
    // still leaves a pair the unit loads (expired, REALITY up), while a pair
    // that was already in place may be one the service cannot read.
    let certificate = actions::offer_certbot_hook(&mut t, &config, config_path, false);
    if let Err(e) = &certificate {
        t.err(e);
    }
    if installed {
        match actions::ktls_ready(&config) {
            Ok(()) => {
                if let Err(e) = actions::start_service(&mut t) {
                    t.err(&e);
                }
            }
            Err(e) => {
                if certificate.is_ok() {
                    t.err(&e);
                }
                t.note("Not starting the service; fix the certificate, then `systemctl start reality-ktls`.");
            }
        }
    }

    t.heading("Share links");
    for (name, _) in &answers.users {
        actions::print_links(&mut t, &config, name, None);
    }
    t.blank();
    t.say(&format!(
        "Manage users and the service any time with {}.",
        t.paint(Color::Bold, "reality-ktls menu")
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_cover::Verdict;
    use crate::cli::term::tests::{output, scripted};

    fn env<'a>(probe: &'a dyn Fn(&Target, u16) -> Option<Vec<Line>>, exists: &'a dyn Fn(&str) -> bool) -> Env<'a> {
        Env {
            probe,
            public_ips: vec!["203.0.113.7".parse().unwrap()],
            exists,
        }
    }

    #[test]
    fn a_reality_setup_writes_a_valid_config() {
        // Mode 1, port default, the detected address, the second suggested
        // cover (whose probe fails), then a custom one, two users, no
        // BitTorrent block, prefer IPv4, log file, confirm.
        let input = "1\n\n1\n2\nn\n5\ncover.example:8443\nalice\ny\n\nn\nn\n2\n2\n\n";
        let mut t = scripted(input);
        let probe = |target: &Target, port: u16| {
            assert_eq!(port, 443);
            let verdict = if target.sni == "www.apple.com" {
                Verdict::Fail
            } else {
                Verdict::Ok
            };
            Some(vec![Line {
                verdict,
                text: "probed".into(),
            }])
        };
        let a = wizard(&mut t, &env(&probe, &|_| true)).unwrap().expect("confirmed");
        let out = output(&t);
        assert_eq!(a.port, 443);
        assert_eq!(a.public_address.as_deref(), Some("203.0.113.7"));
        let r = a.reality.as_ref().unwrap();
        assert_eq!(
            (r.cover.as_str(), r.server_name.as_str()),
            ("cover.example:8443", "cover.example")
        );
        assert!(a.ktls.is_none());
        let names: Vec<&str> = a.users.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["alice", "user2"]);
        assert!(!a.block_bittorrent);
        assert_eq!(a.ip, "prefer_ipv4");
        assert!(a.log_file.is_some());
        assert!(out.contains("Use it anyway?"), "{out}");

        let text = render(&a);
        let c = crate::config::parse(&text, Path::new("/")).unwrap_or_else(|e| panic!("{e}\n{text}"));
        assert_eq!(c.listen[0].port(), 443);
        assert_eq!(c.public_address.as_deref(), Some("203.0.113.7"));
        assert_eq!(c.users.len(), 2);
        assert!(c.reality.is_some() && c.ktls.is_none());
        // The public key in the comment belongs to the private key.
        let pk = crypto::StaticX25519::new(&c.reality.as_ref().unwrap().private_key)
            .unwrap()
            .public_key();
        assert!(text.contains(&util::base64url_encode(&pk)), "{text}");
        let links = crate::share::links(
            &c,
            "alice",
            &crate::share::Opts {
                address: None,
                sni: None,
                port: None,
                format: "uri",
            },
        )
        .unwrap();
        assert!(
            links.lines[0].1.starts_with("vless://"),
            "public_address feeds share links"
        );
        assert!(links.lines[0].1.contains("@203.0.113.7:443?"));
    }

    #[test]
    fn a_ktls_and_reality_setup_with_missing_certificates() {
        // Both modes; port 8443; another address; default cover; domain equal
        // to the REALITY name is refused; default cert paths (missing); a
        // fallback; one user; defaults for the rest; confirm.
        let input =
            "3\n8443\n2\nvpn.example.org\n\nwww.microsoft.com\nvpn.example.org\n\n\n127.0.0.1:8080\nbob\nn\n\n\n\n\n";
        let mut t = scripted(input);
        let probed = std::cell::Cell::new(0);
        let probe = |_: &Target, port: u16| {
            probed.set(port);
            None
        };
        let a = wizard(&mut t, &env(&probe, &|_| false)).unwrap().expect("confirmed");
        assert_eq!(probed.get(), 8443, "the cover is checked against the chosen port");
        let out = output(&t);
        assert!(out.contains("kTLS needs a different name"), "{out}");
        assert!(
            out.contains("certbot certonly --standalone -d vpn.example.org"),
            "{out}"
        );
        let k = a.ktls.as_ref().unwrap();
        assert_eq!(k.fallback.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(a.public_address.as_deref(), Some("vpn.example.org"));
        let text = render(&a);
        let c = crate::config::parse(&text, Path::new("/")).unwrap_or_else(|e| panic!("{e}\n{text}"));
        assert_eq!(c.listen[0].port(), 8443);
        assert!(c.reality.is_some() && c.ktls.is_some());
        assert!(c.outbound.block.bittorrent);
        assert!(c.log_file.is_none());
    }

    #[test]
    fn declining_the_summary_writes_nothing() {
        let input = "1\n\n1\n\nalice\nn\n\n\n\nn\n";
        let mut t = scripted(input);
        assert!(wizard(&mut t, &env(&|_, _| None, &|_| true)).unwrap().is_none());
    }
}
