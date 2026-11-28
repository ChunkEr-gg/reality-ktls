//! Local SOCKS5 client for the VLESS profiles emitted by `share`.

#[cfg(feature = "desktop")]
mod desktop;
mod profile;
mod reality;
mod socks;
mod tunnel;

use std::future::Future;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::time::Duration;

use profile::Profile;
use socks::Event;

const DEFAULT_LISTEN: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1080));
const MAX_LINK_SIZE: u64 = 16 * 1024;

const USAGE: &str = "reality-ktls client --link-file FILE [--listen LOOPBACK:PORT] [--tls-pin SHA256]\n\
FILE contains one vless:// link from reality-ktls share. Use - to read from stdin.\n\
The local SOCKS5 listener defaults to 127.0.0.1:1080.\n\n\
reality-ktls client gui opens the desktop app when built with --features desktop.";

pub fn run(args: &[String]) -> Result<(), String> {
    if args == ["gui"] {
        #[cfg(feature = "desktop")]
        return desktop::run();
        #[cfg(not(feature = "desktop"))]
        return Err("the desktop app requires a build with --features desktop".into());
    }
    let mut link_file = None;
    let mut pin = None;
    let mut listen = DEFAULT_LISTEN;
    let mut args = args.iter().map(String::as_str);
    while let Some(option) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{option} needs a value"));
        match option {
            "--link-file" => link_file = Some(value()?),
            "--tls-pin" => pin = Some(value()?),
            "--listen" => {
                listen = parse_listen(value()?)?;
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => return Err(USAGE.into()),
        }
    }
    let file = link_file.ok_or(USAGE)?;
    let input: Box<dyn Read> = if file == "-" {
        Box::new(io::stdin())
    } else {
        Box::new(std::fs::File::open(file).map_err(|e| format!("opening VLESS link file: {e}"))?)
    };
    let link = io::read_to_string(input.take(MAX_LINK_SIZE + 1)).map_err(|e| format!("reading VLESS link: {e}"))?;
    if link.len() as u64 > MAX_LINK_SIZE {
        return Err("VLESS link is too long".into());
    }
    let profile = Profile::parse(&link, pin)?;
    run_proxy(
        profile,
        listen,
        |event| match event {
            Event::Listening(addr) => eprintln!("SOCKS5 listening on {addr}"),
            Event::SessionError(error) => eprintln!("{error}"),
        },
        tokio::signal::ctrl_c(),
    )
    .map_err(|e| e.to_string())
}

fn parse_listen(listen: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = listen.parse().map_err(|_| "--listen needs a loopback IP and port")?;
    if !addr.ip().is_loopback() {
        return Err("--listen must be a loopback address".into());
    }
    Ok(addr)
}

fn run_proxy(
    profile: Profile,
    listen: SocketAddr,
    report: impl Fn(Event) + 'static,
    shutdown: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let local = tokio::task::LocalSet::new();
    let result = local.block_on(&runtime, async {
        tokio::select! {
            biased;
            r = shutdown => r,
            r = socks::serve(profile, listen, report) => r,
        }
    });
    drop(local);
    runtime.shutdown_timeout(Duration::from_millis(100));
    result
}
