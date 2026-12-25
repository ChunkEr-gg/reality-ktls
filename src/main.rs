//! reality-ktls v2: one :443 socket serving VLESS over REALITY + Vision and
//! over kernel TLS, with every non-client handed to a cover or fallback.

mod arrivals;
mod check_cover;
mod cli;
#[cfg(feature = "client")]
mod client;
mod config;
mod crypto;
mod dns;
mod fallback;
mod host;
mod http1;
mod ktls;
mod net;
mod outbound;
mod reality;
mod rules;
mod server;
mod session;
mod share;
mod tls;
mod update;
mod util;
mod worker;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
reality-ktls 2 — single-port VLESS server (REALITY + Vision, kernel TLS)

USAGE:
  reality-ktls setup [-c CONFIG]           guided first configuration and install
  reality-ktls menu  [-c CONFIG]           manage users, the service and settings
  reality-ktls user  [-c CONFIG] list | add NAME [UUID] | remove NAME
  reality-ktls run   [-c CONFIG] [--no-kernel-tls]
  reality-ktls reload [-c CONFIG]         reload the matching running service
  reality-ktls check [-c CONFIG] [--ignore-bind-overlap]
  reality-ktls check-cover [-c CONFIG] [HOST:PORT ...] [--sni NAME]
  reality-ktls share [-c CONFIG] USER [--address HOST] [--sni NAME] [--port PORT] [--format uri|xray]
  reality-ktls client [tui]                the client in the terminal, with saved profiles
  reality-ktls client --link-file FILE [--listen LOOPBACK:PORT] [--http-listen LOOPBACK:PORT] [--routes FILE] [--tun] [--tls-pin SHA256] [--xudp] [--no-kernel-tls] [--spare-tunnels N] [--max-connections N] [--connect-timeout SECS] [--idle-timeout SECS]
  reality-ktls generate x25519 | uuid | short-id
  reality-ktls update [--check] [--version TAG]   install the newest release from GitHub
  reality-ktls version

CONFIG defaults to /etc/reality-ktls/config.toml. check-cover without HOST:PORT
probes every [reality] cover with every concrete server name. With no command
in a terminal, the menu opens (or setup, when there is no config yet). On
macOS the client opens instead.
The client command requires the client feature, enabled by default.";

fn invoked_as_client(argv0: Option<&std::ffi::OsStr>) -> bool {
    argv0
        .and_then(|arg| std::path::Path::new(arg).file_stem())
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("northstar-client"))
}

fn dispatch(argv0: Option<&std::ffi::OsStr>, args: &[String]) -> Result<(), String> {
    if invoked_as_client(argv0) {
        #[cfg(target_os = "macos")]
        util::raise_open_file_limit();
        if matches!(args, [arg] if arg == "version" || arg == "--version") {
            return real_main(&[String::from("version")]);
        }
        let client_args = match args.first().map(String::as_str) {
            Some("client") => &args[1..],
            _ => args,
        };
        #[cfg(feature = "client")]
        return client::run(client_args);
        #[cfg(not(feature = "client"))]
        {
            let _ = client_args;
            return Err("client support was not built into this binary (enable the client feature)".into());
        }
    }
    real_main(args)
}

fn main() -> ExitCode {
    let mut raw = std::env::args_os();
    let argv0 = raw.next();
    let args = raw
        .enumerate()
        .map(|(index, arg)| {
            arg.into_string()
                .map_err(|_| format!("argument {} must be valid UTF-8", index + 1))
        })
        .collect::<Result<Vec<_>, _>>();
    match args.and_then(|args| dispatch(argv0.as_deref(), &args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            util::diagnostic(format_args!("error: {e}"));
            ExitCode::FAILURE
        }
    }
}

struct Opts {
    config: PathBuf,
    config_explicit: bool,
    no_kernel: bool,
    ignore_bind_overlap: bool,
    help: bool,
    address: Option<String>,
    sni: Option<String>,
    port: Option<u16>,
    format: String,
    format_explicit: bool,
    positional: Vec<String>,
}

fn parse_port(val: &str) -> Result<u16, String> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("--port: `{val}` is not a valid port (1..=65535)"));
    }
    let port: u16 = val
        .parse()
        .map_err(|_| format!("--port: `{val}` is not a valid port (1..=65535)"))?;
    if port == 0 {
        return Err("--port: must be at least 1".into());
    }
    Ok(port)
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        config: PathBuf::from("/etc/reality-ktls/config.toml"),
        config_explicit: false,
        no_kernel: false,
        ignore_bind_overlap: false,
        help: false,
        address: None,
        sni: None,
        port: None,
        format: "uri".into(),
        format_explicit: false,
        positional: Vec::new(),
    };
    let mut args = cli::Arguments::new(args);
    while let Some((flag, inline_val)) = args.next() {
        if flag == "--" && inline_val.is_none() {
            o.positional.extend(args.remaining());
            break;
        }
        let mut value = || args.value(flag, inline_val);
        match flag {
            "-c" | "--config" => {
                o.config = PathBuf::from(value()?);
                o.config_explicit = true;
            }
            "--no-kernel-tls" if inline_val.is_none() => o.no_kernel = true,
            "--ignore-bind-overlap" if inline_val.is_none() => o.ignore_bind_overlap = true,
            "-h" | "--help" if inline_val.is_none() => o.help = true,
            "--address" => o.address = Some(value()?.to_owned()),
            "--sni" => o.sni = Some(value()?.to_owned()),
            "--port" => o.port = Some(parse_port(value()?)?),
            "--format" => {
                o.format = value()?.to_owned();
                o.format_explicit = true;
            }
            s if s.starts_with('-') => return Err(format!("unknown option {s}\n\n{USAGE}")),
            s => o.positional.push(s.to_owned()),
        }
    }
    Ok(o)
}

#[derive(Default)]
struct AllowedFlags {
    config: bool,
    no_kernel: bool,
    ignore_bind_overlap: bool,
    address: bool,
    sni: bool,
    port: bool,
    format: bool,
}

fn check_allowed(cmd: &str, o: &Opts, allowed: AllowedFlags) -> Result<(), String> {
    if o.config_explicit && !allowed.config {
        return Err(format!("{cmd}: -c/--config is not used by `{cmd}`"));
    }
    if o.no_kernel && !allowed.no_kernel {
        return Err(format!("{cmd}: --no-kernel-tls is not used by `{cmd}`"));
    }
    if o.ignore_bind_overlap && !allowed.ignore_bind_overlap {
        return Err(format!("{cmd}: --ignore-bind-overlap is not used by `{cmd}`"));
    }
    if o.address.is_some() && !allowed.address {
        return Err(format!("{cmd}: --address is not used by `{cmd}`"));
    }
    if o.sni.is_some() && !allowed.sni {
        return Err(format!("{cmd}: --sni is not used by `{cmd}`"));
    }
    if o.port.is_some() && !allowed.port {
        return Err(format!("{cmd}: --port is not used by `{cmd}`"));
    }
    if o.format_explicit && !allowed.format {
        return Err(format!("{cmd}: --format is not used by `{cmd}`"));
    }
    Ok(())
}

fn reject_positional(cmd: &str, o: &Opts, hint: Option<&str>) -> Result<(), String> {
    if let Some(arg) = o.positional.first() {
        return Err(match hint {
            Some(h) => format!("{cmd}: unexpected argument `{arg}` ({h})"),
            None => format!("{cmd}: unexpected argument `{arg}`"),
        });
    }
    Ok(())
}

fn check_server_options(command: &str, opts: &Opts) -> Result<(), String> {
    check_allowed(
        command,
        opts,
        AllowedFlags {
            config: true,
            no_kernel: command == "run",
            ignore_bind_overlap: command == "check",
            ..Default::default()
        },
    )?;
    reject_positional(command, opts, Some("pass the config path with -c <path>"))
}

fn run_server(service: impl Future<Output = Result<(), String>>) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let result = runtime.block_on(service);
    // A blocking system lookup can outlive the task that requested it.
    runtime.shutdown_timeout(std::time::Duration::from_millis(100));
    result
}

fn real_main(args: &[String]) -> Result<(), String> {
    let Some(command) = args.first() else {
        // A Mac is where people use the client, not where the server runs.
        #[cfg(all(target_os = "macos", feature = "tui"))]
        if cli::stdin_is_tty() {
            util::raise_open_file_limit();
            return client::run(args);
        }
        if cli::stdin_is_tty() {
            return cli::menu(&PathBuf::from("/etc/reality-ktls/config.toml"));
        }
        return cli::print_line(USAGE);
    };
    #[cfg(target_os = "macos")]
    util::raise_open_file_limit();
    if command == "client" {
        #[cfg(feature = "client")]
        return client::run(&args[1..]);
        #[cfg(not(feature = "client"))]
        return Err("client support was not built into this binary (enable the client feature)".into());
    }
    if command == "update" {
        return update::run(&args[1..]);
    }
    let opts = parse_opts(&args[1..])?;
    if opts.help {
        return cli::print_line(USAGE);
    }
    match command.as_str() {
        "run" | "check" => {
            check_server_options(command, &opts)?;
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
            if activated.is_none() && !opts.ignore_bind_overlap {
                config::check_monitor_bind(&config)?;
            }
            if command == "check" {
                if activated.is_some()
                    && !opts.ignore_bind_overlap
                    && let Some(addr) = config.metrics_listen
                {
                    std::net::TcpListener::bind(addr).map_err(|e| format!("metrics_listen {addr}: {e}"))?;
                }
                server::preflight(&config)?;
                return cli::print_line("configuration OK");
            }
            run_server(server::serve(
                opts.config,
                config,
                opts.no_kernel,
                activated,
                net::sd_notify,
            ))
        }
        "setup" | "menu" | "reload" | "user" | "users" => {
            let cmd = match command.as_str() {
                "users" => "user",
                other => other,
            };
            check_allowed(
                cmd,
                &opts,
                AllowedFlags {
                    config: true,
                    ..Default::default()
                },
            )?;
            if cmd == "user" {
                return cli::user(&opts.config, &opts.positional);
            }
            reject_positional(cmd, &opts, Some("pass the config path with -c <path>"))?;
            match cmd {
                "setup" => cli::setup(&opts.config),
                "menu" => cli::menu(&opts.config),
                "reload" => cli::reload(&opts.config),
                _ => unreachable!(),
            }
        }
        "check-cover" => {
            check_allowed(
                "check-cover",
                &opts,
                AllowedFlags {
                    config: true,
                    sni: true,
                    ..Default::default()
                },
            )?;
            let (targets, listen) = if !opts.positional.is_empty() {
                let targets = cover_targets_positional(&opts)?;
                let default_listen = vec![std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 443))];
                let listen = if opts.config_explicit {
                    config::load(&opts.config)?.listen
                } else {
                    match std::fs::File::open(&opts.config).and_then(config::config_text) {
                        Ok(text) => config::parse_at(&text, &opts.config, None)?.listen,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => default_listen,
                        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                            util::diagnostic(format_args!(
                                "warning: cannot read {} ({e}); assuming [::]:443 for self-loop check",
                                opts.config.display()
                            ));
                            default_listen
                        }
                        Err(e) => return Err(format!("{}: {e}", opts.config.display())),
                    }
                };
                (targets, listen)
            } else {
                let config = config::load(&opts.config)?;
                let r = config
                    .reality
                    .as_ref()
                    .ok_or("check-cover: the config has no [reality] section")?;
                (check_cover::targets_from_config(r, opts.sni.as_deref()), config.listen)
            };
            let addrs = net::LocalAddrs::new();
            let own = check_cover::Own {
                addrs: &addrs,
                listen: &listen,
            };
            check_cover::run(&targets, &own)
        }
        "share" => {
            check_allowed(
                "share",
                &opts,
                AllowedFlags {
                    config: true,
                    address: true,
                    sni: true,
                    port: true,
                    format: true,
                    ..Default::default()
                },
            )?;
            let name = opts.positional.first().ok_or("share: which user?")?;
            if let Some(extra) = opts.positional.get(1) {
                return Err(format!("share: unexpected argument `{extra}`"));
            }
            let config = config::load(&opts.config)?;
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
                util::diagnostic(format_args!("share: {n}"));
            }
            for (_, l) in &links.lines {
                cli::print_line(l)?;
            }
            Ok(())
        }
        "generate" => {
            check_allowed("generate", &opts, AllowedFlags::default())?;
            if let Some(extra) = opts.positional.get(1) {
                return Err(format!("generate: unexpected argument `{extra}`"));
            }
            generate(opts.positional.first().map(String::as_str))
        }
        "version" | "--version" | "-V" => {
            check_allowed("version", &opts, AllowedFlags::default())?;
            reject_positional("version", &opts, None)?;
            cli::print_line(concat!("reality-ktls ", env!("CARGO_PKG_VERSION")))
        }
        "help" | "--help" | "-h" => cli::print_line(USAGE),
        other => Err(format!("unknown command `{other}`\n\n{USAGE}")),
    }
}

/// What `check-cover` probes when explicit `HOST:PORT` targets were passed.
fn cover_targets_positional(o: &Opts) -> Result<Vec<check_cover::Target>, String> {
    o.positional
        .iter()
        .map(|addr| {
            let (host, _) = config::split_host_port(addr).ok_or(format!("check-cover: `{addr}` is not host:port"))?;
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
        .collect()
}

fn generate(what: Option<&str>) -> Result<(), String> {
    match what {
        Some("x25519") => {
            let (private, public) = crypto::generate_x25519();
            cli::print_line(format_args!(
                "private_key = \"{}\"   # server config",
                util::base64url_encode(&private)
            ))?;
            cli::print_line(format_args!(
                "public_key  = \"{}\"   # clients (pbk)",
                util::base64url_encode(&public)
            ))
        }
        Some("uuid") => cli::print_line(util::format_uuid(&util::random_uuid())),
        Some("short-id") => cli::print_line(util::hex(&util::random_bytes::<8>())),
        _ => Err("generate: x25519 | uuid | short-id".into()),
    }
}

/// Isolate fixtures even when a developer runs the suite with a permissive umask.
#[cfg(test)]
fn test_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        // macOS has its temporary directory behind a link (/var).
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn northstar_client_argv0_detection() {
        use std::ffi::OsStr;
        assert!(invoked_as_client(Some(OsStr::new("northstar-client"))));
        assert!(invoked_as_client(Some(OsStr::new(
            "/opt/homebrew/bin/northstar-client"
        ))));
        assert!(invoked_as_client(Some(OsStr::new("northstar-client.exe"))));
        assert!(!invoked_as_client(Some(OsStr::new("/usr/local/bin/reality-ktls"))));
        assert!(!invoked_as_client(None));
    }

    #[test]
    fn both_names_of_the_program_can_update_it() {
        let refused = |name: &str, args: &[&str]| {
            let args: Vec<_> = args.iter().map(|arg| arg.to_string()).collect();
            let error = dispatch(Some(std::ffi::OsStr::new(name)), &args).unwrap_err();
            assert!(error.contains("update does not take `--now`"), "{name}: {error}");
        };
        refused("reality-ktls", &["update", "--now"]);
        #[cfg(feature = "client")]
        refused("reality-ktls", &["client", "update", "--now"]);
        #[cfg(feature = "client")]
        refused("northstar-client", &["update", "--now"]);
    }

    #[test]
    fn shutdown_does_not_wait_for_an_uncancellable_lookup() {
        use std::sync::mpsc::channel;
        use std::time::Duration;

        let (release, blocked) = channel::<()>();
        let (done, stopped) = channel();
        let thread = std::thread::spawn(move || {
            let result = run_server(async move {
                let (running, started) = tokio::sync::oneshot::channel();
                let lookup = tokio::task::spawn_blocking(move || {
                    running.send(()).unwrap();
                    let _ = blocked.recv_timeout(Duration::from_secs(5));
                });
                started.await.unwrap();
                // Like getaddrinfo, this cannot be cancelled once running.
                lookup.abort();
                Ok(())
            });
            done.send(result).unwrap();
        });
        let result = stopped.recv_timeout(Duration::from_secs(2));
        drop(release);
        thread.join().unwrap();
        result.expect("runtime waited on a blocking lookup").unwrap();
    }

    #[test]
    fn value_options_are_unambiguous_before_opening_inputs() {
        for argv in [
            &["-c", "--help"][..],
            &["--config="],
            &["-c", "one", "--config=two"],
            &["--address=a", "--address", "b"],
            &["--sni", "--port", "493"],
            &["--format", "uri", "--format=xray"],
            &["--port=1", "--port=2"],
        ] {
            let args = argv.iter().copied().map(String::from).collect::<Vec<_>>();
            assert!(parse_opts(&args).is_err(), "{argv:?}");
        }
        let opts = parse_opts(&["--config=--help".into(), "--".into(), "--user=name".into(), "-c".into()]).unwrap();
        assert_eq!(opts.config, PathBuf::from("--help"));
        assert_eq!(opts.positional, ["--user=name", "-c"]);
        assert!(
            !parse_opts(&["--typo=private-value".into()])
                .err()
                .unwrap()
                .contains("private-value")
        );
    }

    #[test]
    fn config_commands_reject_unrelated_flags_and_stray_paths() {
        for cmd in ["menu", "setup", "reload"] {
            let invalid = |arg: &str| real_main(&[cmd.into(), arg.into()]).unwrap_err();
            assert!(invalid("--no-kernel-tls").contains("is not used by"), "{cmd}");
            assert!(invalid("--ignore-bind-overlap").contains("is not used by"), "{cmd}");
            assert!(invalid("config.toml").contains("pass the config path with -c"), "{cmd}");
        }
        for cmd in ["user", "users"] {
            let err = real_main(&[cmd.into(), "--format".into(), "uri".into()]).unwrap_err();
            assert!(err.starts_with("user: --format"), "{err}");
        }
    }
}
