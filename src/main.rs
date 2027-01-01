//! reality-ktls: one :443 socket serving VLESS over REALITY + Vision and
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
mod shares;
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
  reality-ktls check [-c CONFIG]
  reality-ktls check-cover [-c CONFIG] [HOST:PORT ...] [--sni NAME]
  reality-ktls share [-c CONFIG] USER [--address HOST] [--sni NAME] [--port PORT] [--format uri|xray]
  reality-ktls client [tui]                the client in the terminal, with saved profiles
  reality-ktls client --link-file FILE [--listen LOOPBACK:PORT] [--http-listen LOOPBACK:PORT] [--routes FILE] [--tun] [--tls-pin SHA256] [--no-kernel-tls] [--spare-tunnels N] [--max-connections N] [--connect-timeout SECS] [--idle-timeout SECS]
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
    util::raise_open_file_limit();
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
            // Changes nothing. Certificate hooks installed by earlier versions
            // pass it, and a renewal must not fail on it.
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

fn check_allowed(cmd: &str, o: &Opts, allowed: &[&str]) -> Result<(), String> {
    let given = [
        ("-c/--config", o.config_explicit),
        ("--no-kernel-tls", o.no_kernel),
        ("--ignore-bind-overlap", o.ignore_bind_overlap),
        ("--address", o.address.is_some()),
        ("--sni", o.sni.is_some()),
        ("--port", o.port.is_some()),
        ("--format", o.format_explicit),
    ];
    match given.iter().find(|(flag, given)| *given && !allowed.contains(flag)) {
        Some((flag, _)) => Err(format!("{cmd}: {flag} is not used by `{cmd}`")),
        None => Ok(()),
    }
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
    let own = match command {
        "run" => "--no-kernel-tls",
        _ => "--ignore-bind-overlap",
    };
    check_allowed(command, opts, &["-c/--config", own])?;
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
        #[cfg(all(target_os = "macos", feature = "client"))]
        if cli::stdin_is_tty() {
            return client::run(args);
        }
        if cli::stdin_is_tty() {
            return cli::menu(&PathBuf::from("/etc/reality-ktls/config.toml"));
        }
        return cli::print_line(USAGE);
    };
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
            let config = config::load(&opts.config)?;
            if command == "check" {
                server::preflight(&config)?;
                for doubt in server::doubts::doubts(&config, &opts.config) {
                    util::diagnostic(format_args!("warning: {doubt}"));
                }
                return cli::print_line("configuration OK");
            }
            let listeners =
                net::bind_listeners(&config.listen).map_err(|e| format!("bind {:?}: {e}", config.listen))?;
            run_server(server::serve(
                opts.config,
                config,
                opts.no_kernel,
                listeners,
                net::sd_notify,
            ))
        }
        "user" | "users" => {
            check_allowed("user", &opts, &["-c/--config"])?;
            cli::user(&opts.config, &opts.positional)
        }
        "setup" | "menu" | "reload" => {
            check_allowed(command, &opts, &["-c/--config"])?;
            reject_positional(command, &opts, Some("pass the config path with -c <path>"))?;
            let run = match command.as_str() {
                "setup" => cli::setup,
                "menu" => cli::menu,
                _ => cli::reload,
            };
            run(&opts.config)
        }
        "check-cover" => {
            check_allowed("check-cover", &opts, &["-c/--config", "--sni"])?;
            let (targets, listen) = if !opts.positional.is_empty() {
                let targets = cover_targets_positional(&opts)?;
                let default_listen = vec![std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 443))];
                let listen = if opts.config_explicit {
                    config::load(&opts.config)?.listen
                } else {
                    match std::fs::File::open(&opts.config).and_then(config::config_text) {
                        Ok(text) => config::parse_at(&text, &opts.config)?.listen,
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
                &["-c/--config", "--address", "--sni", "--port", "--format"],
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
            check_allowed("generate", &opts, &[])?;
            if let Some(extra) = opts.positional.get(1) {
                return Err(format!("generate: unexpected argument `{extra}`"));
            }
            generate(opts.positional.first().map(String::as_str))
        }
        "version" | "--version" | "-V" => {
            check_allowed("version", &opts, &[])?;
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

/// A home whose owner is not root. Only root can make one, so without `sudo`
/// the tests that need it tell nothing. CI runs those again with it: all that
/// have `of_a_user` in their names.
#[cfg(all(test, feature = "client"))]
fn home_of_a_user() -> Option<(tempfile::TempDir, (u32, u32))> {
    let (home, user) = (test_dir(), (54321, 54322));
    std::os::unix::fs::chown(home.path(), Some(user.0), Some(user.1)).ok()?;
    Some((home, user))
}

/// Who owns this, and its permissions.
#[cfg(all(test, feature = "client"))]
fn owner_and_mode(path: &std::path::Path) -> ((u32, u32), u32) {
    use std::os::unix::fs::MetadataExt;
    let its = path.symlink_metadata().unwrap();
    ((its.uid(), its.gid()), its.mode() & 0o777)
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
