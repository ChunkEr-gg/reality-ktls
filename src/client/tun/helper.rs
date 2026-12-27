//! The part of the client that has the rights of the administrator.
//!
//! The client starts it with `sudo` and stays without those rights itself.
//! The helper makes the device and hands it over. Then it has the system use
//! the device or not, as the client says. It undoes everything once the
//! client is gone, however that came about.

use std::io::{self, BufRead as _, BufReader, Write as _};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::signal::unix::{SignalKind, signal};

use super::services::{Record, Servers};
use super::takeover::Takeover;
use super::{Setup, device, network};
use crate::client::config_dir;
use crate::client::programs::{self, Runner};
use crate::util::{SYSTEM_PATH, is_root, private_dir, utility_thread};

/// After `client` on the command line. The path of a socket follows.
pub const COMMAND: &str = "tun-helper";
/// After that, if it is the helper itself and not what `sudo` waits for.
const STAY: &str = "stay";

/// The name of the socket in its directory.
const SOCKET: &str = "helper";

const MAC: bool = cfg!(target_os = "macos");
const PROMPT: &str = "The TUN device needs the rights of an administrator.\nPassword of %p: ";
/// How long the helper may take to come, and then for each request. A Mac
/// runs a program or two for each of its network services.
const ARRIVAL: Duration = Duration::from_secs(10);
const PATIENCE: Duration = Duration::from_secs(60);

pub fn run(args: &[String]) -> Result<(), String> {
    let start: fn(&str) -> _ = match args {
        [_] => detach,
        [_, stay] if stay == STAY => serve,
        _ => return Err("only the client itself starts its helper".into()),
    };
    if !is_root() {
        return Err("this needs the rights of an administrator".into());
    }
    start(&args[0])
}

/// Undoes what a client left behind on a Mac that lost its power, or whose
/// helper was killed as well. Returns whether there was anything. A Mac does
/// not let every user do that, but [`Link::setup`] has the helper do it.
pub fn recover() -> Result<bool, String> {
    if !MAC {
        return Ok(false);
    }
    let run = programs::system();
    Record::recover(&config_dir()?, |servers| servers.put_back(&run))
        .map_err(|e| format!("{e} Switching the TUN device on restores them as an administrator."))
}

/// Starts the helper apart from the terminal, whose end or Ctrl+C must not
/// keep it from cleaning up. `sudo` need not wait for it.
fn detach(socket: &str) -> Result<(), String> {
    let mut helper = Command::new(crate::update::running_program()?);
    helper
        .args(["client", COMMAND, socket, STAY])
        .current_dir("/")
        .env_clear()
        .env("PATH", SYSTEM_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: `setsid` may be called between fork and exec.
    unsafe {
        helper.pre_exec(|| match libc::setsid() {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    helper
        .spawn()
        .map(drop)
        .map_err(|e| format!("could not start the helper: {e}"))
}

fn serve(socket: &str) -> Result<(), String> {
    utility_thread();
    let mut client = UnixStream::connect(socket).map_err(|e| format!("{socket}: {e}"))?;
    let make = || {
        let (device, name) = device::create().map_err(|e| format!("The system gives no TUN device: {e}"))?;
        let takeover = Takeover::new(programs::system(), name.clone(), MAC, Path::new("/"))?;
        Ok::<_, String>((device, name, takeover))
    };
    let (device, name, mut takeover) = make().inspect_err(|error| {
        let _ = client.write_all(answer(Err(error.clone())).as_bytes());
    })?;
    // From here on it belongs to the client, and goes away with it.
    let handed = hand_over(&client, device, &format!("{name}\n"));
    let followed = handed.and_then(|()| {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(follow(client, &mut takeover))
    });
    let undone = takeover.down();
    followed.map_err(|e| e.to_string()).and(undone)
}

/// How soon a change of the resolvers is noticed.
const GLANCE: Duration = Duration::from_secs(1);

/// Does what the client says until that is gone, or the system shuts down.
async fn follow(client: UnixStream, takeover: &mut Takeover) -> io::Result<()> {
    client.set_nonblocking(true)?;
    let (requests, mut answers) = tokio::net::UnixStream::from_std(client)?.into_split();
    let mut requests = tokio::io::BufReader::new(requests).lines();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut hangup = signal(SignalKind::hangup())?;
    loop {
        let request = tokio::select! {
            request = requests.next_line() => request?,
            () = tokio::time::sleep(GLANCE) => {
                takeover.follow_resolvers();
                continue;
            }
            _ = terminate.recv() => None,
            _ = interrupt.recv() => None,
            _ = hangup.recv() => None,
        };
        let done = match request.as_deref() {
            Some("up") => takeover.up(),
            Some("down") => takeover.down(),
            Some(other) => match other.strip_prefix(PUT_BACK) {
                Some(servers) => takeover.put_back(servers),
                None => Err("The helper does not know what the client wants.".into()),
            },
            None => return Ok(()),
        };
        answers.write_all(answer(done).as_bytes()).await?;
    }
}

/// Before a line of a [`Record`], which a client that was killed has left.
const PUT_BACK: &str = "put back ";
const ERROR: &str = "error: ";

fn answer(done: Result<(), String>) -> String {
    match done {
        Ok(()) => "ok\n".into(),
        Err(error) => format!("{ERROR}{}\n", error.replace('\n', " ")),
    }
}

/// Room for one descriptor next to a message, aligned as the system wants it.
type Control = [u64; 8];

fn message(part: &mut libc::iovec, control: &mut Control) -> libc::msghdr {
    // SAFETY: the call takes no memory.
    let space = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) } as usize;
    debug_assert!(space <= size_of_val(control));
    // SAFETY: all-zero is a valid `msghdr`.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = part;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = space as _;
    message
}

/// Gives a descriptor to the other side, with some words that come first.
fn hand_over(to: &UnixStream, device: OwnedFd, words: &str) -> io::Result<()> {
    let mut part = libc::iovec {
        iov_base: words.as_ptr().cast_mut().cast(),
        iov_len: words.len(),
    };
    let mut control = Control::default();
    let message = message(&mut part, &mut control);
    // SAFETY: there is room for one header with one descriptor, and all of it
    // outlives the call, which does not change the words.
    let sent = unsafe {
        let head = libc::CMSG_FIRSTHDR(&raw const message);
        (*head).cmsg_level = libc::SOL_SOCKET;
        (*head).cmsg_type = libc::SCM_RIGHTS;
        (*head).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as _;
        libc::CMSG_DATA(head)
            .cast::<libc::c_int>()
            .write_unaligned(device.as_raw_fd());
        libc::sendmsg(to.as_raw_fd(), &raw const message, 0)
    };
    match usize::try_from(sent) {
        Ok(n) if n == words.len() => Ok(()),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

/// Takes the first line from the other side, with the descriptor if there is
/// one.
fn take_over(from: &UnixStream) -> io::Result<(String, Option<OwnedFd>)> {
    let mut words = [0_u8; 1024];
    let mut part = libc::iovec {
        iov_base: words.as_mut_ptr().cast(),
        iov_len: words.len(),
    };
    let mut control = Control::default();
    let mut message = message(&mut part, &mut control);
    // SAFETY: the buffers outlive the call. The descriptor in the header, if
    // there is one, is new and belongs to nobody else.
    let (n, device) = unsafe {
        let n = libc::recvmsg(from.as_raw_fd(), &raw mut message, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let head = libc::CMSG_FIRSTHDR(&raw const message);
        let is_ours =
            !head.is_null() && (*head).cmsg_level == libc::SOL_SOCKET && (*head).cmsg_type == libc::SCM_RIGHTS;
        let device = is_ours.then(|| {
            let fd = libc::CMSG_DATA(head).cast::<libc::c_int>().read_unaligned();
            OwnedFd::from_raw_fd(fd)
        });
        (n as usize, device)
    };
    if let Some(device) = &device {
        // SAFETY: the call takes no memory.
        unsafe { libc::fcntl(device.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    let words = String::from_utf8_lossy(&words[..n]);
    Ok((words.trim_end().into(), device))
}

/// The device, and the helper that has the system use it.
#[derive(Clone)]
pub struct Link(Arc<Inner>);

struct Inner {
    device: OwnedFd,
    name: String,
    mac: bool,
    helper: Mutex<Helper>,
    /// Whom the services of a Mac asked before.
    servers: Mutex<Servers>,
    run: Runner,
    /// Where to keep a record of them.
    dir: Result<PathBuf, String>,
}

struct Helper {
    stream: BufReader<UnixStream>,
    is_up: bool,
    /// Of what a Mac would keep if the helper failed to clean up.
    record: Option<Record>,
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Link {
    /// Starts the helper. If that takes a password, `sudo` asks for it on
    /// the terminal, or this fails if it `may_ask` nothing.
    pub fn open(may_ask: bool) -> Result<Self, String> {
        let failed = |e: io::Error| format!("Could not wait for the helper: {e}");
        let (dir, listener) = meeting_place().map_err(failed)?;
        start(&dir.path().join(SOCKET), may_ask)?;
        let stream = accept(&listener).map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut => "The helper of the client did not come.".into(),
            _ => failed(e),
        })?;
        let (words, device) = take_over(&stream).map_err(failed)?;
        match device {
            Some(device) => Ok(Self::new(stream, device, words, MAC, programs::system(), config_dir())),
            None => Err(match words.strip_prefix(ERROR) {
                Some(error) => error.into(),
                None => GONE.into(),
            }),
        }
    }

    fn new(
        stream: UnixStream,
        device: OwnedFd,
        name: String,
        mac: bool,
        run: Runner,
        dir: Result<PathBuf, String>,
    ) -> Self {
        Link(Arc::new(Inner {
            device,
            name,
            mac,
            helper: Mutex::new(Helper {
                stream: BufReader::new(stream),
                is_up: false,
                record: None,
            }),
            servers: Mutex::default(),
            run,
            dir,
        }))
    }

    /// What the client needs to serve the device. Its system uses the device
    /// from when that works until [`Self::down`].
    pub fn setup(&self) -> Result<Setup, String> {
        if self.0.mac {
            let mut helper = lock(&self.0.helper);
            if !helper.is_up {
                // The next record will take the place of the last one.
                Record::recover(self.0.dir.as_ref()?, |servers| {
                    let mut lines = servers.lines();
                    lines.try_for_each(|line| helper.ask(&format!("{PUT_BACK}{line}")))?;
                    Ok(true)
                })?;
                *lock(&self.0.servers) = Servers::read(&self.0.run)?;
            }
        }
        let device = self.0.device.try_clone();
        let (link, looking) = (self.clone(), self.clone());
        Ok(Setup {
            device: device.map_err(|e| format!("Could not use the TUN device: {e}"))?,
            name: self.0.name.clone(),
            look: Box::new(move || looking.look()),
            ready: Box::new(move || link.up()),
        })
    }

    fn look(&self) -> crate::client::around::Network {
        if self.0.mac {
            let servers = lock(&self.0.servers).clone();
            return network::mac(&self.0.run, &servers);
        }
        network::linux(Path::new("/"))
    }

    fn up(&self) -> Result<(), String> {
        let mut helper = lock(&self.0.helper);
        if helper.is_up {
            return Ok(());
        }
        if self.0.mac {
            helper.record = Some(Record::write(self.0.dir.as_ref()?, &lock(&self.0.servers))?);
        }
        let done = helper.ask("up");
        if done.is_err() {
            // It has undone what it did, unless it is gone.
            let _ = self.settle(&mut helper);
        }
        helper.is_up = done.is_ok();
        done
    }

    /// Has the system send everything where it went before. If this fails,
    /// the last of these and its [`Setup`] take the routes with them.
    pub fn down(&self) -> Result<(), String> {
        let mut helper = lock(&self.0.helper);
        if !helper.is_up {
            return Ok(());
        }
        helper.is_up = false;
        let done = helper.ask("down");
        self.settle(&mut helper).and(done)
    }

    /// Checks that nothing of ours is left where it could outlive us. The
    /// helper may be gone, and many a Mac lets a user change that, too. If
    /// not, the record stays for the next helper.
    fn settle(&self, helper: &mut Helper) -> Result<(), String> {
        if let Some(record) = helper.record.take() {
            lock(&self.0.servers).put_back(&self.0.run)?;
            record.clear();
        }
        Ok(())
    }
}

const GONE: &str = "The helper of the client is gone.";

impl Helper {
    fn ask(&mut self, request: &str) -> Result<(), String> {
        let failed = |e: io::Error| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "The helper of the client does not answer.".into(),
            _ => GONE.to_string(),
        };
        let request = format!("{request}\n");
        self.stream.get_mut().write_all(request.as_bytes()).map_err(failed)?;
        let mut answer = String::new();
        self.stream.read_line(&mut answer).map_err(failed)?;
        match answer.trim_end() {
            "ok" => Ok(()),
            answer => Err(answer.strip_prefix(ERROR).unwrap_or(GONE).into()),
        }
    }
}

fn start(socket: &Path, may_ask: bool) -> Result<(), String> {
    let program = crate::update::running_program()?;
    let mut command = if is_root() {
        Command::new(program)
    } else {
        let mut sudo = Command::new("sudo");
        if may_ask {
            sudo.args(["-p", PROMPT]);
        } else {
            sudo.arg("-n");
        }
        sudo.arg("--").arg(program);
        sudo
    };
    command.args(["client", COMMAND]).arg(socket);
    let failed = |e| format!("Could not start the helper with sudo: {e}");
    if may_ask && !is_root() {
        // What went wrong is on the terminal already.
        return match command.status().map_err(failed)?.success() {
            true => Ok(()),
            false => Err("The TUN device needs the rights of an administrator.".into()),
        };
    }
    let output = command.stdin(Stdio::null()).output().map_err(failed)?;
    let error = String::from_utf8_lossy(&output.stderr);
    match output.status.success() {
        true => Ok(()),
        false => Err(error.lines().last().unwrap_or(GONE).trim().into()),
    }
}

/// Where the helper comes to, in a directory that goes away with the first of
/// these. Nobody else can enter it.
fn meeting_place() -> io::Result<(tempfile::TempDir, UnixListener)> {
    let dir = private_dir(&std::env::temp_dir(), "northstar-")?;
    let listener = UnixListener::bind(dir.path().join(SOCKET))?;
    Ok((dir, listener))
}

fn accept(listener: &UnixListener) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + ARRIVAL;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // A Mac passes that on.
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(PATIENCE))?;
                return Ok(stream);
            }
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => return Err(e),
            Err(_) if Instant::now() > deadline => return Err(io::ErrorKind::TimedOut.into()),
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::super::services::tests::{LAN, Mac, WIFI};
    use super::*;
    use crate::client::programs::NETWORKSETUP;
    use std::fs::File;
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::mpsc;

    fn link(stream: UnixStream, device: UnixStream) -> Link {
        let dir = crate::test_dir().path().join("new");
        let run: Runner = Box::new(|_, _| Ok(String::new()));
        Link::new(stream, device.into(), "tun7".into(), false, run, Ok(dir))
    }

    /// A helper on a thread, whose commands arrive at the returned end.
    pub fn helper(broken: &'static str) -> (Link, mpsc::Receiver<String>, File) {
        let (ours, its) = UnixStream::pair().unwrap();
        let (send, commands) = mpsc::channel();
        std::thread::spawn(move || {
            let run: Runner = Box::new(move |program, args| {
                let command = format!("{program} {}", args.join(" "));
                let result = if !broken.is_empty() && command.contains(broken) {
                    Err("no\nway".into())
                } else {
                    Ok(String::new())
                };
                let _ = send.send(command);
                result
            });
            let root = crate::test_dir();
            help(its, Takeover::new(run, "tun7".into(), false, root.path()).unwrap());
        });
        let (device, other_end) = UnixStream::pair().unwrap();
        let link = link(ours, device);
        (link, commands, File::from(OwnedFd::from(other_end)))
    }

    fn help(client: UnixStream, mut takeover: Takeover) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(follow(client, &mut takeover)).unwrap();
        takeover.down().unwrap();
    }

    fn next(commands: &mpsc::Receiver<String>, what: &str) {
        let wait = Duration::from_secs(5);
        while !commands.recv_timeout(wait).expect(what).contains(what) {}
    }

    /// Whoever comes first hands over the device.
    #[test]
    fn only_the_helper_can_come_to_the_meeting_place() {
        let (dir, _listener) = meeting_place().unwrap();
        let mode = dir.path().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn a_new_resolver_is_noticed_while_the_device_is_up() {
        let (ours, its) = UnixStream::pair().unwrap();
        let (send, commands) = mpsc::channel();
        let root = crate::test_dir();
        let conf = root.path().join("etc/resolv.conf");
        std::fs::create_dir(root.path().join("etc")).unwrap();
        std::fs::write(&conf, "nameserver 192.168.1.1\n").unwrap();
        let path = root.path().to_owned();
        std::thread::spawn(move || {
            let run: Runner = Box::new(move |program, args| {
                let _ = send.send(format!("{program} {}", args.join(" ")));
                Ok(String::new())
            });
            help(its, Takeover::new(run, "tun7".into(), false, &path).unwrap());
        });
        let (device, _end) = UnixStream::pair().unwrap();
        let link = link(ours, device);
        (link.setup().unwrap().ready)().unwrap();
        next(&commands, "route add 192.168.1.1 dev tun7");
        std::fs::write(&conf, "nameserver 10.7.0.1\n").unwrap();
        next(&commands, "route add 10.7.0.1 dev tun7");
        link.down().unwrap();
    }

    #[test]
    fn a_descriptor_arrives_with_its_name() {
        let (ours, its) = UnixStream::pair().unwrap();
        let (device, mut other_end) = UnixStream::pair().unwrap();
        hand_over(&its, device.into(), "tun7\n").unwrap();
        let (name, device) = take_over(&ours).unwrap();
        assert_eq!(name, "tun7");
        File::from(device.unwrap()).write_all(b"hello").unwrap();
        let mut text = String::new();
        other_end.read_to_string(&mut text).unwrap();
        assert_eq!(text, "hello", "and nobody else has it open");

        (&its).write_all(b"error: no\n").unwrap();
        let (words, device) = take_over(&ours).unwrap();
        assert_eq!((words.as_str(), device.is_none()), ("error: no", true));
    }

    #[test]
    fn the_system_uses_the_device_from_ready_until_down() {
        let (link, commands, _end) = helper("");
        let setup = link.setup().unwrap();
        next(&commands, "nodad");
        assert!(commands.try_recv().is_err(), "nothing happens before");
        (setup.ready)().unwrap();
        next(&commands, "route add ::/1");
        // The next connection finds it up.
        (link.setup().unwrap().ready)().unwrap();
        assert!(commands.try_recv().is_err());
        link.down().unwrap();
        next(&commands, "-6 route flush");
        link.down().unwrap();
        assert!(commands.try_recv().is_err());
    }

    #[test]
    fn a_client_that_is_gone_leaves_nothing_behind() {
        let (link, commands, _end) = helper("");
        (link.setup().unwrap().ready)().unwrap();
        next(&commands, "route add ::/1");
        drop(link);
        next(&commands, "-4 route flush");
    }

    #[test]
    fn the_client_hears_what_went_wrong() {
        let (link, _commands, _end) = helper("192.0.0.0/3");
        assert_eq!((link.setup().unwrap().ready)(), Err("no way".into()));
        assert_eq!(link.down(), Ok(()), "there is nothing to undo");
    }

    #[test]
    fn a_helper_that_is_gone_is_an_error() {
        let (ours, its) = UnixStream::pair().unwrap();
        drop(its);
        let (device, _end) = UnixStream::pair().unwrap();
        let link = link(ours, device);
        assert_eq!((link.setup().unwrap().ready)(), Err(GONE.into()));
    }

    #[test]
    fn what_a_client_that_was_killed_left_on_a_mac_is_undone_by_the_helper() {
        let mac = Mac::default();
        mac.put(WIFI, &["9.9.9.9", "2620:fe::fe"]);
        let all = |mac: Mac| -> Runner {
            Box::new(move |program, args| match program {
                NETWORKSETUP => mac.answer(args),
                _ => Ok(String::new()),
            })
        };
        let dir = crate::test_dir();
        let servers = Servers::read(&all(mac.clone())).unwrap();
        drop(Record::write(dir.path(), &servers).unwrap());
        servers.replace(&all(mac.clone())).unwrap();

        let (ours, its) = UnixStream::pair().unwrap();
        let run = all(mac.clone());
        std::thread::spawn(move || help(its, Takeover::new(run, "utun7".into(), true, "/".as_ref()).unwrap()));
        // The client itself may look, but not change anything.
        let its_mac = mac.clone();
        let run: Runner = Box::new(move |_, args| match args[0] {
            "-setdnsservers" => Err("** Error: Command requires admin privileges.".into()),
            _ => its_mac.answer(args),
        });
        let (device, _end) = UnixStream::pair().unwrap();
        let link = Link::new(ours, device.into(), "utun7".into(), true, run, Ok(dir.path().into()));
        for _ in 0..2 {
            (link.setup().unwrap().ready)().unwrap();
            assert_eq!(mac.get(WIFI), ["198.18.0.2"]);
            link.down().unwrap();
            assert_eq!(mac.get(WIFI), ["9.9.9.9", "2620:fe::fe"]);
            assert!(mac.get(LAN).is_empty());
        }
    }

    #[test]
    fn nobody_else_starts_it() {
        assert!(run(&[]).is_err());
        assert!(run(&["a".into(), "b".into()]).is_err());
        if !is_root() {
            for args in [&["/nonexistent".into()][..], &["/nonexistent".into(), STAY.into()]] {
                assert!(run(args).unwrap_err().contains("administrator"));
            }
        }
    }
}
