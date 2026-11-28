//! reality-ktls v2: one :443 socket serving VLESS over REALITY + Vision and
//! over kernel TLS, with every non-client handed to a cover or fallback.

mod check_cover;
mod cli;
#[cfg(feature = "client")]
mod client;
mod config;
mod crypto;
mod dns;
mod fallback;
mod ktls;
mod net;
mod outbound;
mod reality;
mod server;
mod session;
mod share;
mod tls;
mod util;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
reality-ktls 2 — single-port VLESS server (REALITY + Vision, kernel TLS)

USAGE:
  reality-ktls setup [-c CONFIG]           guided first configuration and install
  reality-ktls menu  [-c CONFIG]           manage users, the service and settings
  reality-ktls user  [-c CONFIG] list | add NAME [UUID] | remove NAME
  reality-ktls run   [-c CONFIG] [--no-kernel-tls]
  reality-ktls check [-c CONFIG]
  reality-ktls check-cover [-c CONFIG] [HOST:PORT ...] [--sni NAME]
  reality-ktls share [-c CONFIG] USER [--address HOST] [--sni NAME] [--port PORT] [--format uri|xray]
  reality-ktls client --link-file FILE [--listen LOOPBACK:PORT] [--tls-pin SHA256]
  reality-ktls client gui                desktop client (requires the desktop feature)
  reality-ktls generate x25519 | uuid | short-id
  reality-ktls version

CONFIG defaults to /etc/reality-ktls/config.toml. check-cover without HOST:PORT
probes every [reality] cover with every concrete server name. With no command
in a terminal, the menu opens (or setup, when there is no config yet).
The client command requires the client feature, enabled by default.";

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
        if cli::stdin_is_tty() {
            return cli::menu(&PathBuf::from("/etc/reality-ktls/config.toml"));
        }
        println!("{USAGE}");
        return Ok(());
    };
    if command == "client" {
        #[cfg(feature = "client")]
        return client::run(&args[1..]);
        #[cfg(not(feature = "client"))]
        return Err("client support was not built into this binary (enable the client feature)".into());
    }
    let opts = parse_opts(&args[1..])?;
    match command.as_str() {
        "run" | "check" => {
            let activated = net::activated_listeners().map_err(|e| format!("socket activation: {e}"))?;
            let addresses = activated
                .as_ref()
                .map(|listeners| {
                    listeners
                        .iter()
                        .map(std::net::TcpListener::local_addr)
                        .collect::<std::io::Result<Vec<_>>>()
                })
                .transpose()
                .map_err(|e| format!("socket activation address: {e}"))?;
            let config = config::load_with_listeners(&opts.config, addresses.as_deref())?;
            if activated.is_none() {
                config::check_monitor_bind(&config)?;
            }
            if command == "check" {
                if activated.is_some()
                    && let Some(addr) = config.metrics_listen
                {
                    std::net::TcpListener::bind(addr).map_err(|e| format!("metrics_listen {addr}: {e}"))?;
                }
                server::Shared::build(config, true, None)?;
                println!("configuration OK");
                return Ok(());
            }
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(server::serve(opts.config.clone(), config, opts.no_kernel, activated))
        }
        "setup" => cli::setup(&opts.config),
        "menu" => cli::menu(&opts.config),
        "user" | "users" => cli::user(&opts.config, &opts.positional),
        "check-cover" => {
            let targets = cover_targets(&opts)?;
            // The listen addresses come from the config when there is one. A
            // config that exists but does not load is an error: guessing :443
            // would let a cover pointing back at this server on its real port
            // pass the self-reference check.
            let listen = if opts.config.exists() {
                config::load(&opts.config)?.listen
            } else {
                vec![std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 443))]
            };
            let addrs = net::LocalAddrs::new();
            let own = check_cover::Own {
                addrs: &addrs,
                listen: &listen,
            };
            if check_cover::run(&targets, &own) {
                Ok(())
            } else {
                Err("check-cover: some checks failed".into())
            }
        }
        "share" => {
            let config = config::load(&opts.config)?;
            let name = opts.positional.first().ok_or("share: which user?")?;
            let links = share::links(
                &config,
                name,
                &share::Opts {
                    address: opts.address.as_deref(),
                    sni: opts.sni.as_deref(),
                    port: opts.port,
                    format: &opts.format,
                },
            )?;
            for n in &links.notes {
                eprintln!("share: {n}");
            }
            for (_, l) in &links.lines {
                println!("{l}");
            }
            Ok(())
        }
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

/// What `check-cover` probes: the targets named on the command line, or every
/// configured cover with every SNI a client may send to it.
fn cover_targets(o: &Opts) -> Result<Vec<check_cover::Target>, String> {
    if !o.positional.is_empty() {
        return o
            .positional
            .iter()
            .map(|addr| {
                let (host, _) =
                    config::split_host_port(addr).ok_or(format!("check-cover: `{addr}` is not host:port"))?;
                let sni = match &o.sni {
                    Some(s) => s.clone(),
                    None if host.parse::<std::net::IpAddr>().is_err() => host.to_owned(),
                    None => return Err(format!("check-cover: `{addr}` is an IP address; pass --sni")),
                };
                Ok(check_cover::Target {
                    addr: addr.clone(),
                    sni,
                })
            })
            .collect();
    }
    let config = config::load(&o.config)?;
    let r = config
        .reality
        .ok_or("check-cover: the config has no [reality] section")?;
    Ok(check_cover::targets_from_config(&r, o.sni.as_deref()))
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
        Some("uuid") => println!("{}", util::format_uuid(&util::random_uuid())),
        Some("short-id") => println!("{}", util::hex(&util::random_bytes::<8>())),
        _ => return Err("generate: x25519 | uuid | short-id".into()),
    }
    Ok(())
}
