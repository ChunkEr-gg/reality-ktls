//! Client share links (vless:// URIs or Xray outbound JSON) for a user.

use std::fmt::Write as _;

use crate::config::{Config, User};
use crate::{crypto, util};

/// Maximum input size for the native client's link file and desktop importer.
pub const MAX_LINK_SIZE: u64 = 16 * 1024;

fn percent(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `s` as a JSON string body: quotes, backslashes and control characters
/// escaped.
fn json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Whether `s` is served by any of `names`, wildcards included.
fn sni_in(names: &[String], s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    names.iter().any(|n| crate::server::name_matches(n, &s))
}

/// `sni_in` for `[ktls] domains`, whose wildcards cover one label, as
/// `route()` matches them.
fn ktls_sni_in(domains: &[String], s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    domains.iter().any(|n| crate::server::cert_name_matches(n, &s))
}

/// `host:port`, bracketing an IPv6 literal. A bare `2001:db8::1:443` in a URI
/// authority parses as a host, not as host plus port.
fn authority(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// What a share link should point at; everything defaults from the config.
pub struct Opts<'a> {
    pub address: Option<&'a str>,
    pub sni: Option<&'a str>,
    pub port: Option<u16>,
    /// `uri` (vless://) or `xray` (an outbound JSON object).
    pub format: &'a str,
}

/// Client links for one user, labelled `ktls` or `reality`, plus notes about
/// links that could not be made.
pub struct Links {
    pub lines: Vec<(&'static str, String)>,
    pub notes: Vec<String>,
}

pub fn links(config: &Config, name: &str, o: &Opts) -> Result<Links, String> {
    let user = find_user(config, name)?;
    Ok(prepare(config, o)?.for_user(user))
}

pub fn find_user<'a>(config: &'a Config, name: &str) -> Result<&'a User, String> {
    config
        .users
        .iter()
        .find(|u| u.name == name)
        .ok_or_else(|| format!("share: no user `{name}`"))
}

enum Target {
    Ktls { host: String, sni: String, alpn: String },
    Reality { host: String, sni: String, pbk: String },
}

/// One export shares endpoint selection and the server public key across all users.
pub struct Export {
    targets: Vec<Target>,
    notes: Vec<String>,
    port: u16,
    xray: bool,
}

pub fn prepare(config: &Config, o: &Opts) -> Result<Export, String> {
    if o.port == Some(0) {
        return Err("share: --port must be nonzero".into());
    }
    let port = o
        .port
        .unwrap_or_else(|| config.listen.first().map_or(443, |a| a.port()));
    let mut targets = Vec::new();
    let mut notes = Vec::new();
    if !matches!(o.format, "uri" | "xray") {
        return Err(format!("share: --format must be uri or xray, not `{}`", o.format));
    }
    // --address, else the config's public_address.
    let address = match o.address {
        Some(raw) => {
            let trimmed = raw
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .filter(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
                .unwrap_or(raw);
            crate::config::check_public_address(trimmed).map_err(|e| format!("share: {e}"))?;
            Some(trimmed.to_owned())
        }
        None => config.public_address.clone(),
    };
    if let Some(s) = o.sni
        && (s.starts_with("*.") || !crate::config::valid_server_name(s))
    {
        return Err(format!("share: --sni `{s}` must be a concrete server name"));
    }
    // `--sni` can only serve one SNI namespace: route() checks the ktls domains
    // first, so a REALITY link carrying a ktls name is handed to rustls and can
    // never authenticate, and a ktls link carrying a REALITY name is spliced to
    // the cover.
    let sni_hits_ktls = config
        .ktls
        .as_ref()
        .zip(o.sni)
        .is_some_and(|(k, s)| ktls_sni_in(&k.domains, s));
    // ktls wins in `route()`, so a name both namespaces claim can never
    // authenticate as REALITY and must not be exported as one.
    let sni_hits_reality = !sni_hits_ktls
        && config
            .reality
            .as_ref()
            .zip(o.sni)
            .is_some_and(|(r, s)| sni_in(&r.server_names, s));
    if o.sni.is_some() && !sni_hits_ktls && !sni_hits_reality {
        return Err("share: --sni matches neither ktls.domains nor reality.server_names".into());
    }
    if (o.sni.is_none() || sni_hits_ktls)
        && let Some(k) = &config.ktls
    {
        // A wildcard is not a usable SNI (`name_matches` rejects the bare
        // suffix) and stripping one gives a name the config never declares, so
        // both the SNI and the dial host come from a concrete entry.
        let concrete = k.domains.iter().find(|d| !d.starts_with("*.")).cloned();
        let sni = if sni_hits_ktls {
            o.sni.map(str::to_owned)
        } else {
            concrete.clone()
        };
        match sni {
            // A URI is decoded before splitting the comma-separated list.
            // Even an escaped comma would silently change one protocol into two.
            Some(_) if o.format == "uri" && k.alpn.iter().any(|a| a.contains(&b',')) => {
                notes.push(
                    "skipping the ktls link because a ktls.alpn entry contains a comma (use --format xray)".into(),
                );
            }
            Some(sni) => {
                let host = address
                    .clone()
                    .or_else(|| concrete.clone())
                    .unwrap_or_else(|| sni.clone());
                let protocols = k.alpn.iter().map(|a| String::from_utf8_lossy(a));
                let alpn = if o.format == "xray" {
                    protocols
                        .map(|a| format!("\"{}\"", json(&a)))
                        .collect::<Vec<_>>()
                        .join(",")
                } else {
                    percent(&protocols.collect::<Vec<_>>().join(","))
                };
                targets.push(Target::Ktls { host, sni, alpn });
            }
            None => notes.push("skipping the ktls link; ktls.domains are all wildcards (pass --sni)".into()),
        }
    }
    if (o.sni.is_none() || sni_hits_reality)
        && let Some(r) = &config.reality
    {
        let public = crypto::StaticX25519::new(&r.private_key)
            .ok_or("bad private key")?
            .public_key();
        let pbk = util::base64url_encode(&public);
        // A wildcard is not a usable SNI: `name_matches` rejects the bare
        // suffix, so exporting `*.example.com` would produce a dead link.
        let shadowed = |name: &str| config.ktls.as_ref().is_some_and(|k| ktls_sni_in(&k.domains, name));
        let has_concrete = r.server_names.iter().any(|s| !s.starts_with("*."));
        let concrete = r
            .server_names
            .iter()
            .find(|s| !s.starts_with("*.") && !shadowed(s))
            .cloned();
        let sni = if sni_hits_reality {
            o.sni.map(str::to_owned)
        } else {
            concrete
        };
        const NEEDS_ADDRESS: &str = "REALITY needs the server's address (--address, or public_address in the config)";
        match (sni, address.clone()) {
            // A kTLS link can dial its domain, so it is still worth printing.
            (Some(_), None) => notes.push(format!("skipping the reality link; {NEEDS_ADDRESS}")),
            (Some(sni), Some(host)) => {
                targets.push(Target::Reality { host, sni, pbk });
            }
            (None, _) => {
                let reason = if has_concrete {
                    "every concrete entry in reality.server_names is shadowed by ktls.domains (pass --sni)"
                } else {
                    "reality.server_names are all wildcards (pass --sni)"
                };
                notes.push(format!("skipping the reality link; {reason}"));
            }
        }
    }
    if targets.is_empty() {
        return Err(format!("share: {}", notes.join(". ")));
    }
    Ok(Export {
        targets,
        notes,
        port,
        xray: o.format == "xray",
    })
}

impl Export {
    pub fn for_user(&self, user: &User) -> Links {
        let port = self.port;
        let uuid = util::format_uuid(&user.uuid);
        let name = &user.name;
        let mut lines = Vec::with_capacity(self.targets.len());
        for target in &self.targets {
            match target {
                Target::Ktls { host, sni, alpn } => {
                    let line = if self.xray {
                        format!(
                            r#"{{"tag":"ktls","protocol":"vless","settings":{{"vnext":[{{"address":"{}","port":{port},"users":[{{"id":"{uuid}","encryption":"none","flow":""}}]}}]}},"streamSettings":{{"network":"tcp","security":"tls","tlsSettings":{{"serverName":"{}","fingerprint":"chrome","alpn":[{}]}}}}}}"#,
                            json(host),
                            json(sni),
                            alpn
                        )
                    } else {
                        let addr = authority(host, port);
                        format!(
                            "vless://{uuid}@{addr}?encryption=none&security=tls&sni={}&fp=chrome&alpn={}&type=tcp#{}",
                            percent(sni),
                            alpn,
                            percent(&format!("{name}-ktls"))
                        )
                    };
                    lines.push(("ktls", line));
                }
                Target::Reality { host, sni, pbk } => {
                    let sid = util::hex(&user.short_id);
                    let line = if self.xray {
                        format!(
                            r#"{{"tag":"reality","protocol":"vless","settings":{{"vnext":[{{"address":"{}","port":{port},"users":[{{"id":"{uuid}","encryption":"none","flow":"xtls-rprx-vision"}}]}}]}},"streamSettings":{{"network":"tcp","security":"reality","realitySettings":{{"serverName":"{}","fingerprint":"chrome","publicKey":"{pbk}","shortId":"{sid}"}}}}}}"#,
                            json(host),
                            json(sni)
                        )
                    } else {
                        let addr = authority(host, port);
                        format!(
                            "vless://{uuid}@{addr}?encryption=none&flow=xtls-rprx-vision&security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}&type=tcp#{}",
                            percent(sni),
                            percent(&format!("{name}-reality"))
                        )
                    };
                    lines.push(("reality", line));
                }
            }
        }
        let mut notes = self.notes.clone();
        if !self.xray {
            for (label, line) in &lines {
                // The file produced by redirecting stdout includes a newline.
                if line.len() as u64 >= MAX_LINK_SIZE {
                    notes.push(format!(
                        "the {label} link with its newline exceeds the native client's {} KiB file limit",
                        MAX_LINK_SIZE / 1024
                    ));
                }
            }
        }
        Links { lines, notes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_in_respects_wildcards() {
        let names = vec!["*.example.com".to_string(), "vpn.example.org".to_string()];
        assert!(sni_in(&names, "a.example.com"));
        // The bare suffix is not covered by its own wildcard.
        assert!(!sni_in(&names, "example.com"));
        assert!(sni_in(&names, "VPN.example.org"));
        assert!(!sni_in(&names, "other.example.org"));
        assert!(ktls_sni_in(&names, "a.example.com"));
        assert!(
            !ktls_sni_in(&names, "a.b.example.com"),
            "a certificate wildcard is one label"
        );
    }

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(json(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(json("x\ny"), "x\\u000ay");
    }

    #[test]
    fn authority_brackets_ipv6_only() {
        assert_eq!(authority("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(authority("vpn.example.org", 443), "vpn.example.org:443");
    }

    fn dual_config() -> Config {
        crate::config::parse(
            r#"
public_address = "2001:db8::1"
[ktls]
domains = ["vpn.example.org"]
cert = "cert.pem"
key = "key.pem"
[reality]
private_key = "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY"
covers = ["127.0.0.1:443"]
server_names = ["cover.test"]
[[users]]
name = "alice"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
short_id = "1234567890abcdef"
[[users]]
name = "bob"
uuid = "d258fc18-0093-4c3b-ad62-1794d21bafb9"
short_id = "fedcba0987654321"
"#,
            std::path::Path::new("/"),
        )
        .unwrap()
    }

    #[test]
    fn alpn_with_an_embedded_comma_requires_json_but_keeps_other_links() {
        let mut config = dual_config();
        config.ktls.as_mut().unwrap().alpn = vec![b"one,two".to_vec(), b"http/1.1".to_vec()];
        let mut opts = Opts {
            address: None,
            sni: None,
            port: None,
            format: "uri",
        };
        let shared = links(&config, "alice", &opts).unwrap();
        assert_eq!(shared.lines.len(), 1);
        assert_eq!(shared.lines[0].0, "reality");
        assert!(shared.notes[0].contains("--format xray"));
        opts.sni = Some("vpn.example.org");
        let error = links(&config, "alice", &opts).err().unwrap();
        assert!(
            error.contains("ktls.alpn") && error.contains("--format xray"),
            "{error}"
        );
        opts.format = "xray";
        let shared = links(&config, "alice", &opts).unwrap();
        assert!(shared.lines[0].1.contains(r#""alpn":["one,two","http/1.1"]"#));
        assert!(shared.notes.is_empty());
    }

    #[test]
    fn long_links_warn_when_the_native_link_file_would_not_fit() {
        let mut config = dual_config();
        let opts = Opts {
            address: None,
            sni: Some("vpn.example.org"),
            port: None,
            format: "uri",
        };
        let original = links(&config, "alice", &opts).unwrap().lines[0].1.len();
        let user = &mut config.users[0];
        user.name.push_str(&"a".repeat(16 * 1024 - original - 1));
        let name = user.name.clone();
        let near = links(&config, &name, &opts).unwrap();
        assert_eq!(near.lines[0].1.len() + 1, 16 * 1024);
        assert!(near.notes.is_empty());
        config.users[0].name.push('x');
        let too_long = links(&config, &(name + "x"), &opts).unwrap();
        assert_eq!(too_long.lines[0].1.len(), 16 * 1024);
        assert!(too_long.notes.iter().any(|note| note.contains("16 KiB")));
        let opts = Opts { format: "xray", ..opts };
        assert!(links(&config, &config.users[0].name, &opts).unwrap().notes.is_empty());
    }

    #[test]
    fn both_exports_keep_user_credentials_separate_on_both_transports() {
        let config = dual_config();
        for format in ["uri", "xray"] {
            let opts = Opts {
                address: None,
                sni: None,
                port: Some(8443),
                format,
            };
            let export = prepare(&config, &opts).unwrap();
            for (i, user) in config.users.iter().enumerate() {
                let other = &config.users[1 - i];
                let result = export.for_user(user);
                assert_eq!(result.lines, links(&config, &user.name, &opts).unwrap().lines);
                assert!(result.notes.is_empty());
                assert_eq!(result.lines.len(), 2);
                for ((label, line), expected) in result.lines.iter().zip(["ktls", "reality"]) {
                    assert_eq!(*label, expected);
                    assert!(line.contains(&util::format_uuid(&user.uuid)));
                    assert!(!line.contains(&util::format_uuid(&other.uuid)));
                    assert_eq!(line.contains(&util::hex(&user.short_id)), expected == "reality");
                    assert!(!line.contains(&util::hex(&other.short_id)));
                    if format == "uri" {
                        assert!(line.contains("@[2001:db8::1]:8443?"));
                        assert!(line.ends_with(&format!("#{}-{expected}", user.name)));
                    } else {
                        assert!(line.contains(r#""address":"2001:db8::1","port":8443"#));
                    }
                }
            }
        }
    }

    /// Without an address, the REALITY link cannot be made, but the kTLS one
    /// (which dials its domain) is still printed, with a note.
    #[test]
    fn a_missing_address_skips_only_the_reality_link() {
        let text = r#"
[reality]
private_key = "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY"
covers = ["www.example.com:443"]
server_names = ["edge.eu.example.org"]

[ktls]
domains = ["vpn.example.org", "*.example.org"]
cert = "c.pem"
key = "k.pem"

[[users]]
name = "alice"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
"#;
        let mut c = crate::config::parse(text, std::path::Path::new("/")).unwrap();
        let o = Opts {
            address: None,
            sni: None,
            port: None,
            format: "uri",
        };
        let l = links(&c, "alice", &o).unwrap();
        assert_eq!(l.lines.len(), 1);
        assert_eq!(l.lines[0].0, "ktls");
        assert!(l.lines[0].1.contains("@vpn.example.org:443?"), "{}", l.lines[0].1);
        assert!(l.notes.iter().any(|n| n.contains("REALITY needs the server's address")));

        c.ktls = None;
        let e = links(&c, "alice", &o).err().unwrap();
        assert!(e.contains("REALITY needs the server's address"), "{e}");
    }

    #[test]
    fn share_validates_address_sni_and_scopes_to_sni_namespace() {
        let text = r#"
[reality]
private_key = "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY"
covers = ["www.example.com:443"]
server_names = ["*.cover.example"]

[ktls]
domains = ["vpn.example.org"]
cert = "c.pem"
key = "k.pem"

[[users]]
name = "alice"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
"#;
        let c = crate::config::parse(text, std::path::Path::new("/")).unwrap();
        // Passing --sni for ktls emits only the ktls link and no wildcard skip note for reality.
        let l = links(
            &c,
            "alice",
            &Opts {
                address: Some("[2001:db8::1]"),
                sni: Some("vpn.example.org"),
                port: None,
                format: "uri",
            },
        )
        .unwrap();
        assert_eq!(l.lines.len(), 1);
        assert_eq!(l.lines[0].0, "ktls");
        assert!(l.lines[0].1.contains("@[2001:db8::1]:443?"));
        assert!(l.notes.is_empty(), "unexpected notes: {:?}", l.notes);

        // URI-injecting --address and wildcard --sni are refused.
        assert!(
            links(
                &c,
                "alice",
                &Opts {
                    address: Some("evil.example?foo=bar"),
                    sni: None,
                    port: None,
                    format: "uri",
                }
            )
            .is_err()
        );
        assert!(
            links(
                &c,
                "alice",
                &Opts {
                    address: Some("203.0.113.1"),
                    sni: Some("*.cover.example"),
                    port: None,
                    format: "uri",
                }
            )
            .is_err()
        );
    }
}
