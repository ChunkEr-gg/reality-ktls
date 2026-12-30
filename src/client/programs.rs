//! Runs the programs that come with the system, to look at its network
//! settings and to change them.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::util::SYSTEM_PATH;

/// Runs a program and returns what it printed.
pub type Runner = Box<dyn Fn(&str, &[&str]) -> Result<String, String> + Send + Sync>;

pub const NETWORKSETUP: &str = "/usr/sbin/networksetup";
pub const ROUTE: &str = "/sbin/route";
/// A program that prints more than this is cut short.
const MAX_ANSWER: u64 = 1024 * 1024;

/// Runs a real program. One that hangs is stopped.
pub fn system() -> Runner {
    run_limited(Duration::from_secs(10))
}

fn run_limited(limit: Duration) -> Runner {
    Box::new(move |program, args| {
        let error = |e: std::io::Error| format!("{program}: {e}");
        let mut child = Command::new(program)
            .args(args)
            // Some of them change the system, and not all have a full path.
            .env("PATH", SYSTEM_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // What ends the client must not end a change halfway.
            .process_group(0)
            .spawn()
            .map_err(error)?;
        // Read both pipes on the side: a long stdout or stderr would fill the
        // pipe buffer and deadlock `try_wait`.
        let drain = |pipe: Box<dyn Read + Send>| {
            std::thread::spawn(move || {
                let mut text = Vec::new();
                pipe.take(MAX_ANSWER).read_to_end(&mut text).map(|_| text)
            })
        };
        let stdout = drain(Box::new(child.stdout.take().expect("it is piped")));
        let stderr = drain(Box::new(child.stderr.take().expect("it is piped")));
        let deadline = Instant::now() + limit;
        let status = loop {
            if let Some(status) = child.try_wait().map_err(error)? {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} did not finish."));
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let text = stdout.join().expect("reading does not panic").map_err(error)?;
        let err_bytes = stderr.join().expect("reading does not panic").map_err(error)?;
        let text = String::from_utf8_lossy(&text).into_owned();
        if status.success() && !text.contains("** Error") {
            return Ok(text);
        }
        let all = text + &String::from_utf8_lossy(&err_bytes);
        let reason = all.lines().map(str::trim).filter(|line| !line.is_empty());
        let reason = reason.collect::<Vec<_>>().join(" ");
        Err(match reason.as_str() {
            "" => format!("{program}: {status}"),
            reason => reason.into(),
        })
    })
}

/// Finds the service of a device in `networksetup -listnetworkserviceorder`.
/// People rename services, so the hardware port's name would not do.
pub fn service_of<'a>(order: &'a str, device: &str) -> Option<&'a str> {
    services(order)
        .find(|&(enabled, _, its)| enabled && its == device)
        .map(|(_, name, _)| name)
}

/// Whether each service is enabled, its name and its device.
pub fn services(order: &str) -> impl Iterator<Item = (bool, &str, &str)> {
    order.lines().zip(order.lines().skip(1)).filter_map(|(first, second)| {
        let (number, name) = first.strip_prefix('(')?.split_once(") ")?;
        let port = second.strip_prefix("(Hardware Port: ")?.strip_suffix(')')?;
        let (_, device) = port.rsplit_once(", Device: ")?;
        Some((number != "*", name, device))
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const ORDER: &str = "An asterisk (*) denotes that a network service is disabled.\n\
        (1) USB 10/100 (LAN)\n(Hardware Port: USB 10/100 LAN, Device: en7)\n\n\
        (*) Old Wi-Fi\n(Hardware Port: Wi-Fi, Device: en1)\n\n\
        (2) Home, sweet home\n(Hardware Port: Wi-Fi, Device: en0)\n\n\
        (3) Thunderbolt Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n\n";
    pub const SERVICE: &str = "Home, sweet home";

    #[test]
    fn services_are_found_by_their_device() {
        assert_eq!(service_of(ORDER, "en0"), Some(SERVICE));
        assert_eq!(service_of(ORDER, "en7"), Some("USB 10/100 (LAN)"));
        assert_eq!(service_of(ORDER, "en1"), None, "it is disabled");
        assert_eq!(service_of(ORDER, "en"), None);
        assert_eq!(service_of(ORDER, "utun3"), None);
    }

    #[test]
    fn programs_are_the_ones_of_the_system() {
        // Whatever the shell of the user, or `sudo`, looks through.
        let path = system()("/bin/sh", &["-c", "echo $PATH"]).unwrap();
        assert_eq!(path.trim(), SYSTEM_PATH);
    }

    #[test]
    fn programs_report_their_errors_and_cannot_hang() {
        let run = run_limited(Duration::from_millis(300));
        assert_eq!(run("/bin/sh", &["-c", "echo a; echo b >&2"]).unwrap(), "a\n");
        assert_eq!(
            run("/bin/sh", &["-c", "echo a; echo b >&2; exit 1"]).unwrap_err(),
            "a b"
        );
        assert_eq!(
            run("/bin/sh", &["-c", "echo '** Error: no'"]).unwrap_err(),
            "** Error: no"
        );
        assert!(run("/bin/sh", &["-c", "exit 3"]).unwrap_err().contains('3'));
        assert!(run("/nonexistent/x", &[]).unwrap_err().contains("/nonexistent/x"));
        let started = Instant::now();
        assert!(
            run("/bin/sh", &["-c", "exec sleep 20"])
                .unwrap_err()
                .contains("did not finish")
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        // Over 64 KiB on stderr must not fill the pipe and deadlock before exit.
        let noisy = run_limited(Duration::from_secs(5))(
            "/bin/sh",
            &["-c", "head -c 131072 /dev/zero | tr '\\0' 'x' >&2; echo ok"],
        );
        assert_eq!(noisy.unwrap(), "ok\n");
    }
}
