//! The resolvers that a Mac's network services are set to use. It asks them
//! past the device if they are nearby, so the client puts its own in place.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use super::PEER_V4;
use crate::client::programs::{NETWORKSETUP, Runner, services};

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
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(RECORD))?;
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
            for (service, servers) in &servers.0 {
                writeln!(record.0, "{service}\t{}", servers.join(" "))?;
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

    /// Undoes what a client that was killed left behind. Returns whether
    /// there was anything.
    pub fn recover(dir: &Path, run: &Runner) -> Result<bool, String> {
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
        let servers = text.lines().filter_map(|line| {
            let (service, servers) = line.split_once('\t')?;
            Some((
                service.into(),
                servers.split(' ').filter(|s| !s.is_empty()).map(String::from).collect(),
            ))
        });
        let undone = servers.collect::<Servers>().put_back(run)?;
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
        assert_eq!(Record::recover(dir.path(), &run), Ok(false), "nothing happened yet");
        let servers = Servers::read(&run).unwrap();
        let record = Record::write(dir.path(), &servers).unwrap();
        servers.replace(&run).unwrap();
        assert_eq!(Record::recover(dir.path(), &run), Ok(false), "that client still runs");
        let error = Record::write(dir.path(), &servers).err().unwrap();
        assert!(error.contains("Another client"), "{error}");
        assert_eq!(mac.get(WIFI), ["198.18.0.2"]);
        drop(record);
        assert_eq!(Record::recover(dir.path(), &run), Ok(true));
        assert_eq!(mac.get(WIFI), ["9.9.9.9", "8.8.8.8"]);
        assert_eq!(Record::recover(dir.path(), &run), Ok(false));
    }

    #[test]
    fn a_record_that_was_cleared_has_nothing_to_undo() {
        let dir = crate::test_dir();
        let mac = Mac::default();
        let run = mac.runner();
        let servers = Servers::read(&run).unwrap();
        Record::write(dir.path(), &servers).unwrap().clear();
        mac.put(WIFI, &["198.18.0.2"]);
        assert_eq!(Record::recover(dir.path(), &run), Ok(false));
    }
}
