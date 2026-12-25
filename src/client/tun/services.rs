//! The resolvers that a Mac's network services are set to use. It asks them
//! past the device if they are nearby, so the client puts its own in place.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, fchown};
use std::path::Path;

use super::PEER_V4;
use crate::client::programs::{NETWORKSETUP, Runner, services};
use crate::util::is_root;

const RECORD: &str = "tun-resolvers";

/// By service. One without any uses what its network offers.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Servers(BTreeMap<String, Vec<String>>);

impl FromIterator<(String, Vec<String>)> for Servers {
    fn from_iter<T: IntoIterator<Item = (String, Vec<String>)>>(list: T) -> Self {
        Servers(list.into_iter().collect())
    }
}

impl Servers {
    pub fn read(run: &Runner) -> Result<Self, String> {
        let order = run(NETWORKSETUP, &["-listnetworkserviceorder"])?;
        services(&order)
            .filter(|(enabled, ..)| *enabled)
            .map(|(_, service, _)| {
                let mut servers = set_for(run, service)?;
                // Left by a client that was killed. Nobody answers there.
                servers.retain(|server| !is_ours(server));
                Ok((service.into(), servers))
            })
            .collect()
    }

    /// One for each service, which [`Self::parse`] can read.
    pub fn lines(&self) -> impl Iterator<Item = String> {
        let servers = self.0.iter();
        servers.map(|(service, servers)| format!("{service}\t{}", servers.join(" ")))
    }

    pub fn parse(lines: &str) -> Self {
        let services = lines.lines().filter_map(|line| line.split_once('\t'));
        services
            .map(|(service, servers)| {
                let servers = servers.split(' ').filter(|server| server.parse::<IpAddr>().is_ok());
                (service.into(), servers.map(String::from).collect())
            })
            .collect()
    }

    pub fn of(&self, service: &str) -> &[String] {
        self.0.get(service).map_or(&[], Vec::as_slice)
    }

    /// Has all of them ask the client.
    pub fn replace(&self, run: &Runner) -> Result<(), String> {
        self.0
            .keys()
            .try_for_each(|service| set(run, service, &[PEER_V4.to_string()]))
    }

    /// Undoes that, except where somebody else has changed it since. Returns
    /// whether there was anything to undo.
    pub fn put_back(&self, run: &Runner) -> Result<bool, String> {
        let mut result = Ok(false);
        for (service, servers) in &self.0 {
            // A service that is gone has no settings.
            let ours = set_for(run, service).is_ok_and(|now| now.iter().any(|server| is_ours(server)));
            if ours {
                let done = set(run, service, servers);
                result = result.and_then(|_| done.map(|()| true));
            }
        }
        result
    }
}

fn is_ours(server: &str) -> bool {
    server.parse() == Ok(IpAddr::V4(PEER_V4))
}

fn set_for(run: &Runner, service: &str) -> Result<Vec<String>, String> {
    let text = run(NETWORKSETUP, &["-getdnsservers", service])?;
    // Without any, macOS says so in a sentence.
    let servers = text
        .lines()
        .map(str::trim)
        .filter(|line| line.parse::<IpAddr>().is_ok());
    Ok(servers.map(String::from).collect())
}

fn set(run: &Runner, service: &str, servers: &[String]) -> Result<(), String> {
    let mut args = vec!["-setdnsservers", service];
    args.extend(servers.iter().map(String::as_str));
    if servers.is_empty() {
        args.push("Empty");
    }
    run(NETWORKSETUP, &args).map(drop)
}

/// Remembers the resolvers in a file while the client has its own in place.
/// The lock on it tells others that the client still runs.
pub struct Record(File);

impl Record {
    fn open(dir: &Path) -> io::Result<Self> {
        // On a Mac, `sudo` leaves an administrator in the home of the user,
        // who has to get at what is new there without `sudo`, too.
        let new_dirs: Vec<_> = dir.ancestors().take_while(|dir| !dir.exists()).collect();
        let home = dir.ancestors().nth(new_dirs.len()).filter(|_| is_root());
        let owner = home.map(Path::metadata).transpose()?;
        let give = |new: &File| match &owner {
            Some(owner) => fchown(new, Some(owner.uid()), Some(owner.gid())),
            None => Ok(()),
        };
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(libc::O_NOFOLLOW);
        for dir in new_dirs {
            give(&options.open(dir)?)?;
        }
        options.write(true).mode(0o600);
        let path = dir.join(RECORD);
        let file = match options.clone().create_new(true).open(&path) {
            Ok(new) => {
                give(&new)?;
                new
            }
            // It may be a link to something else, so its owner stays.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => options.open(&path)?,
            Err(e) => return Err(e),
        };
        match file.try_lock() {
            Ok(()) => Ok(Record(file)),
            Err(TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    pub fn write(dir: &Path, servers: &Servers) -> Result<Self, String> {
        let write = || {
            let mut record = Self::open(dir)?;
            record.0.set_len(0)?;
            for line in servers.lines() {
                writeln!(record.0, "{line}")?;
            }
            record.0.sync_all()?;
            Ok(record)
        };
        write().map_err(|e: io::Error| match e.kind() {
            io::ErrorKind::WouldBlock => "Another client already has a TUN device.".into(),
            _ => format!("Could not save the DNS servers of macOS: {e}"),
        })
    }

    /// They are as they were.
    pub fn clear(self) {
        let _ = self.0.set_len(0);
    }

    /// Has `put_back` undo what a client that was killed left behind, and
    /// returns what that does: whether there was anything.
    pub fn recover(dir: &Path, put_back: impl FnOnce(&Servers) -> Result<bool, String>) -> Result<bool, String> {
        if !dir.join(RECORD).exists() {
            return Ok(false);
        }
        let mut record = match Self::open(dir) {
            Ok(record) => record,
            // That client is still there.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(format!("{}: {e}", dir.join(RECORD).display())),
        };
        let mut text = String::new();
        let read = record.0.rewind().and_then(|()| record.0.read_to_string(&mut text));
        read.map_err(|e| format!("{}: {e}", dir.join(RECORD).display()))?;
        if text.is_empty() {
            return Ok(false);
        }
        let undone = put_back(&Servers::parse(&text))?;
        record.clear();
        Ok(undone)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::client::programs::tests::ORDER;
    use std::sync::{Arc, Mutex};

    /// Imitates `networksetup`.
    #[derive(Clone, Default)]
    pub struct Mac(pub Arc<Mutex<BTreeMap<String, Vec<String>>>>);

    pub const LAN: &str = "USB 10/100 (LAN)";
    pub const WIFI: &str = "Home, sweet home";

    impl Mac {
        pub fn runner(&self) -> Runner {
            let mac = self.clone();
            Box::new(move |program, args| {
                assert_eq!(program, NETWORKSETUP);
                mac.answer(args)
            })
        }

        pub fn answer(&self, args: &[&str]) -> Result<String, String> {
            let mut set = self.0.lock().unwrap();
            match args {
                ["-listnetworkserviceorder"] => Ok(ORDER.into()),
                [_, "Old Wi-Fi", ..] => panic!("it is disabled"),
                ["-getdnsservers", service] => Ok(match set.get(*service) {
                    Some(servers) if !servers.is_empty() => servers.join("\n") + "\n",
                    _ => format!("There aren't any DNS Servers set on {service}.\n"),
                }),
                ["-setdnsservers", service, "Empty"] => {
                    set.remove(*service);
                    Ok(String::new())
                }
                ["-setdnsservers", service, servers @ ..] => {
                    set.insert((*service).into(), servers.iter().map(|s| String::from(*s)).collect());
                    Ok(String::new())
                }
                _ => panic!("{args:?}"),
            }
        }

        pub fn put(&self, service: &str, servers: &[&str]) {
            let servers = servers.iter().map(|s| String::from(*s)).collect();
            self.0.lock().unwrap().insert(service.into(), servers);
        }

        pub fn get(&self, service: &str) -> Vec<String> {
            self.0.lock().unwrap().get(service).cloned().unwrap_or_default()
        }
    }

    #[test]
    fn every_service_asks_the_client_and_then_whom_it_asked_before() {
        let mac = Mac::default();
        let run = mac.runner();
        mac.put(WIFI, &["9.9.9.9", "2620:fe::fe"]);
        let servers = Servers::read(&run).unwrap();
        assert_eq!(servers.of(WIFI), ["9.9.9.9", "2620:fe::fe"]);
        assert!(servers.of(LAN).is_empty());
        servers.replace(&run).unwrap();
        assert_eq!(mac.get(WIFI), ["198.18.0.2"]);
        assert_eq!(mac.get(LAN), ["198.18.0.2"]);
        assert!(Servers::read(&run).unwrap().of(WIFI).is_empty(), "nobody else is there");
        assert_eq!(servers.put_back(&run), Ok(true));
        assert_eq!(mac.get(WIFI), ["9.9.9.9", "2620:fe::fe"]);
        assert!(mac.get(LAN).is_empty());
    }

    #[test]
    fn a_record_can_only_say_whom_to_ask() {
        let text = "Wi-Fi\t9.9.9.9 -x 2620:fe::fe Empty\nLAN\t\nnonsense\n";
        let servers = Servers::parse(text);
        assert_eq!(servers.of("Wi-Fi"), ["9.9.9.9", "2620:fe::fe"]);
        let lines: Vec<_> = servers.lines().collect();
        assert_eq!(lines, ["LAN\t", "Wi-Fi\t9.9.9.9 2620:fe::fe"]);
        assert_eq!(Servers::parse(&lines.join("\n")), servers);
    }

    #[test]
    fn what_the_user_set_meanwhile_stays() {
        let mac = Mac::default();
        let run = mac.runner();
        let servers = Servers::read(&run).unwrap();
        servers.replace(&run).unwrap();
        mac.put(WIFI, &["1.0.0.1"]);
        assert_eq!(servers.put_back(&run), Ok(true));
        assert_eq!(mac.get(WIFI), ["1.0.0.1"]);
        assert_eq!(servers.put_back(&run), Ok(false));
    }

    #[test]
    fn the_next_client_cleans_up_after_one_that_was_killed() {
        let dir = crate::test_dir();
        let mac = Mac::default();
        let run = mac.runner();
        mac.put(WIFI, &["9.9.9.9", "8.8.8.8"]);
        assert_eq!(
            Record::recover(dir.path(), |servers| servers.put_back(&run)),
            Ok(false),
            "nothing happened yet"
        );
        let servers = Servers::read(&run).unwrap();
        let record = Record::write(dir.path(), &servers).unwrap();
        servers.replace(&run).unwrap();
        assert_eq!(
            Record::recover(dir.path(), |servers| servers.put_back(&run)),
            Ok(false),
            "that client still runs"
        );
        let error = Record::write(dir.path(), &servers).err().unwrap();
        assert!(error.contains("Another client"), "{error}");
        assert_eq!(mac.get(WIFI), ["198.18.0.2"]);
        drop(record);
        assert_eq!(Record::recover(dir.path(), |servers| servers.put_back(&run)), Ok(true));
        assert_eq!(mac.get(WIFI), ["9.9.9.9", "8.8.8.8"]);
        assert_eq!(Record::recover(dir.path(), |servers| servers.put_back(&run)), Ok(false));
    }

    /// Tells something only if an administrator runs it.
    #[test]
    fn a_record_in_the_home_of_a_user_belongs_to_that_user() {
        use std::os::unix::fs::chown;
        let home = crate::test_dir();
        let user = (54321, 54322);
        if chown(home.path(), Some(user.0), Some(user.1)).is_err() {
            return;
        }
        let dir = home.path().join("Library/new");
        for _ in 0..2 {
            Record::write(&dir, &Servers::default()).unwrap().clear();
            for path in [dir.parent().unwrap(), &dir, &dir.join(RECORD)] {
                let its = path.metadata().unwrap();
                assert_eq!((its.uid(), its.gid()), user, "{}", path.display());
            }
        }
    }

    #[test]
    fn a_record_that_was_cleared_has_nothing_to_undo() {
        let dir = crate::test_dir();
        let mac = Mac::default();
        let run = mac.runner();
        let servers = Servers::read(&run).unwrap();
        Record::write(dir.path(), &servers).unwrap().clear();
        mac.put(WIFI, &["198.18.0.2"]);
        assert_eq!(Record::recover(dir.path(), |servers| servers.put_back(&run)), Ok(false));
    }
}
