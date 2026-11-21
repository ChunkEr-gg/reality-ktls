//! reality-ktls v2: one :443 socket serving VLESS over REALITY + Vision and
//! over kernel TLS, with every non-client handed to a cover or fallback.

mod config;
mod crypto;
mod fallback;
mod ktls;
mod net;
mod reality;
mod server;
mod session;
mod tls;
mod util;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
reality-ktls 2 — single-port VLESS server (REALITY + Vision, kernel TLS)

USAGE:
  reality-ktls run   [-c CONFIG] [--no-kernel-tls]
  reality-ktls check [-c CONFIG]
  reality-ktls share [-c CONFIG] USER [--address HOST] [--sni NAME] [--port PORT] [--format uri|xray]
  reality-ktls generate x25519 | uuid | short-id
  reality-ktls version

CONFIG defaults to /etc/reality-ktls/config.toml.";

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
    }

    #[test]
    fn authority_brackets_ipv6_only() {
        assert_eq!(authority("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(authority("vpn.example.org", 443), "vpn.example.org:443");
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match real_main(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Opts {
    config: PathBuf,
    no_kernel: bool,
    address: Option<String>,
    sni: Option<String>,
    port: Option<u16>,
    format: String,
    positional: Vec<String>,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        config: PathBuf::from("/etc/reality-ktls/config.toml"),
        no_kernel: false,
        address: None,
        sni: None,
        port: None,
        format: "uri".into(),
        positional: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "-c" | "--config" => o.config = PathBuf::from(value(a)?),
            "--no-kernel-tls" => o.no_kernel = true,
            "--address" => o.address = Some(value(a)?),
            "--sni" => o.sni = Some(value(a)?),
            "--port" => o.port = Some(value(a)?.parse().map_err(|_| "--port: not a port")?),
            "--format" => o.format = value(a)?,
            s if s.starts_with('-') => return Err(format!("unknown option {s}\n\n{USAGE}")),
            s => o.positional.push(s.to_owned()),
        }
    }
    Ok(o)
}

fn real_main(args: &[String]) -> Result<(), String> {
    let Some(command) = args.first() else {
        println!("{USAGE}");
        return Ok(());
    };
    let opts = parse_opts(&args[1..])?;
    match command.as_str() {
        "run" => {
            let config = config::load(&opts.config)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(server::serve(opts.config.clone(), config, opts.no_kernel))
        }
        "check" => {
            let config = config::load(&opts.config)?;
            server::Shared::build(config, true, None)?;
            println!("configuration OK");
            Ok(())
        }
        "share" => share(&opts),
        "generate" => generate(opts.positional.first().map(String::as_str)),
        "version" | "--version" | "-V" => {
            println!("reality-ktls {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown command `{other}`\n\n{USAGE}")),
    }
}

fn generate(what: Option<&str>) -> Result<(), String> {
    match what {
        Some("x25519") => {
            let (private, public) = crypto::generate_x25519();
            println!(
                "private_key = \"{}\"   # server config",
                util::base64url_encode(&private)
            );
            println!(
                "public_key  = \"{}\"   # clients (pbk)",
                util::base64url_encode(&public)
            );
        }
        Some("uuid") => {
            let mut u = util::random_bytes::<16>();
            u[6] = (u[6] & 0x0f) | 0x40;
            u[8] = (u[8] & 0x3f) | 0x80;
            println!("{}", util::format_uuid(&u));
        }
        Some("short-id") => println!("{}", util::hex(&util::random_bytes::<8>())),
        _ => return Err("generate: x25519 | uuid | short-id".into()),
    }
    Ok(())
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Whether `s` is served by any of `names`, wildcards included.
fn sni_in(names: &[String], s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    names.iter().any(|n| crate::server::name_matches(n, &s))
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

fn share(o: &Opts) -> Result<(), String> {
    let config = config::load(&o.config)?;
    let name = o.positional.first().ok_or("share: which user?")?;
    let user = config
        .users
        .iter()
        .find(|u| &u.name == name)
        .ok_or(format!("share: no user `{name}`"))?;
    let port = o
        .port
        .unwrap_or_else(|| config.listen.first().map_or(443, |a| a.port()));
    let uuid = util::format_uuid(&user.uuid);
    let mut lines = Vec::new();
    // `--sni` can only serve one SNI namespace: route() checks the ktls domains
    // first, so a REALITY link carrying a ktls name is handed to rustls and can
    // never authenticate, and a ktls link carrying a REALITY name is spliced to
    // the cover.
    let sni_hits_ktls = config
        .ktls
        .as_ref()
        .zip(o.sni.as_deref())
        .is_some_and(|(k, s)| sni_in(&k.domains, s));
    // ktls wins in `route()`, so a name both namespaces claim can never
    // authenticate as REALITY and must not be exported as one.
    let sni_hits_reality = !sni_hits_ktls
        && config
            .reality
            .as_ref()
            .zip(o.sni.as_deref())
            .is_some_and(|(r, s)| sni_in(&r.server_names, s));
    if o.sni.is_some() && !sni_hits_ktls && !sni_hits_reality {
        return Err("share: --sni matches neither ktls.domains nor reality.server_names".into());
    }
    if let Some(k) = &config.ktls {
        // A wildcard is not a usable SNI (`name_matches` rejects the bare
        // suffix) and stripping one gives a name the config never declares, so
        // both the SNI and the dial host come from a concrete entry.
        let concrete = k.domains.iter().find(|d| !d.starts_with("*.")).cloned();
        let sni = if sni_hits_ktls { o.sni.clone() } else { concrete.clone() };
        match sni {
            Some(sni) => {
                let host = o
                    .address
                    .clone()
                    .or_else(|| concrete.clone())
                    .unwrap_or_else(|| sni.clone());
                let addr = authority(&host, port);
                let alpn: Vec<String> =
                    k.alpn.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect();
                lines.push(match o.format.as_str() {
                    "xray" => format!(
                        r#"{{"tag":"ktls","protocol":"vless","settings":{{"vnext":[{{"address":"{host}","port":{port},"users":[{{"id":"{uuid}","encryption":"none","flow":""}}]}}]}},"streamSettings":{{"network":"tcp","security":"tls","tlsSettings":{{"serverName":"{sni}","fingerprint":"chrome","alpn":[{}]}}}}}}"#,
                        alpn.iter().map(|a| format!("\"{a}\"")).collect::<Vec<_>>().join(",")
                    ),
                    _ => format!(
                        "vless://{uuid}@{addr}?encryption=none&security=tls&sni={sni}&fp=chrome&alpn={}&type=tcp#{}",
                        percent(&alpn.join(",")),
                        percent(&format!("{name}-ktls"))
                    ),
                });
            }
            None => eprintln!(
                "share: skipping the ktls link; ktls.domains are all wildcards (pass --sni)"
            ),
        }
    }
    if let Some(r) = &config.reality {
        let public = crypto::StaticX25519::new(&r.private_key)
            .ok_or("bad private key")?
            .public_key();
        let pbk = util::base64url_encode(&public);
        let sid = util::hex(&user.short_id);
        // A wildcard is not a usable SNI: `name_matches` rejects the bare
        // suffix, so exporting `*.example.com` would produce a dead link.
        let shadowed = |name: &str| config.ktls.as_ref().is_some_and(|k| sni_in(&k.domains, name));
        let concrete = r
            .server_names
            .iter()
            .find(|s| !s.starts_with("*.") && !shadowed(s))
            .cloned();
        let sni = if sni_hits_reality { o.sni.clone() } else { concrete };
        match sni {
            Some(sni) => {
                let host = o
                    .address
                    .clone()
                    .ok_or("share: REALITY needs --address (the server's IP or name)")?;
                let addr = authority(&host, port);
                lines.push(match o.format.as_str() {
                    "xray" => format!(
                        r#"{{"tag":"reality","protocol":"vless","settings":{{"vnext":[{{"address":"{host}","port":{port},"users":[{{"id":"{uuid}","encryption":"none","flow":"xtls-rprx-vision"}}]}}]}},"streamSettings":{{"network":"tcp","security":"reality","realitySettings":{{"serverName":"{sni}","fingerprint":"chrome","publicKey":"{pbk}","shortId":"{sid}"}}}}}}"#
                    ),
                    _ => format!(
                        "vless://{uuid}@{addr}?encryption=none&flow=xtls-rprx-vision&security=reality&sni={sni}&fp=chrome&pbk={pbk}&sid={sid}&type=tcp#{}",
                        percent(&format!("{name}-reality"))
                    ),
                });
            }
            None => eprintln!(
                "share: skipping the reality link; reality.server_names are all wildcards (pass --sni)"
            ),
        }
    }
    if lines.is_empty() {
        return Err("share: no usable server name; pass --sni with a concrete name".into());
    }
    for l in lines {
        println!("{l}");
    }
    Ok(())
}
