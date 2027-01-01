//! The directory where the client keeps what it has to remember.
//!
//! On a Mac, `sudo` leaves `HOME` as it is. So root may be a guest in the home
//! of a user, who has to get at everything in there without `sudo`, too. What
//! is new goes to the owner of the directory that it is in. That user can also
//! put links there and swap things at any time, and none of that may lead root
//! anywhere else. A guest therefore goes by open directories, not by paths.

use std::ffi::{CStr, CString, c_int};
use std::fs::{DirBuilder, File, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

use crate::util::{checked, is_root};

pub struct Dir {
    path: PathBuf,
    /// The directory itself, if root is a guest there.
    held: Option<File>,
}

impl Dir {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::find(path, false)
    }

    /// Also makes what is missing of it.
    pub fn create(path: &Path) -> io::Result<Self> {
        Self::find(path, true)
    }

    fn find(path: &Path, create: bool) -> io::Result<Self> {
        let of_a_user = |dir: &Path| dir.metadata().is_ok_and(|its| its.uid() != 0);
        let held = if is_root() && path.ancestors().any(of_a_user) {
            Some(walk(path, create)?)
        } else {
            if create {
                DirBuilder::new().recursive(true).mode(0o700).create(path)?;
            }
            None
        };
        Ok(Self {
            path: path.into(),
            held,
        })
    }

    pub fn set_permissions(&self, permissions: Permissions) -> io::Result<()> {
        match &self.held {
            Some(dir) => dir.set_permissions(permissions),
            None => std::fs::set_permissions(&self.path, permissions),
        }
    }

    /// For `sync_all`.
    pub fn file(&self) -> io::Result<File> {
        self.held
            .as_ref()
            .map_or_else(|| File::open(&self.path), File::try_clone)
    }

    /// What system calls take for a file in here.
    fn at(&self, name: impl AsRef<Path>) -> io::Result<(RawFd, CString)> {
        match &self.held {
            Some(dir) => Ok((dir.as_raw_fd(), c_string(name.as_ref())?)),
            None => Ok((libc::AT_FDCWD, c_string(&self.path.join(name))?)),
        }
    }

    /// Opens a file with these flags of the system.
    pub fn open_file(&self, name: impl AsRef<Path>, flags: c_int) -> io::Result<File> {
        let (dir, name) = self.at(name)?;
        open_at(dir, &name, flags)
    }

    /// Fails if there is anything with this name.
    fn new_file(&self, name: impl AsRef<Path>) -> io::Result<File> {
        let file = self.open_file(&name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?;
        if let Some(dir) = &self.held {
            give(&file, dir).inspect_err(|_| drop(self.remove(&name)))?;
        }
        Ok(file)
    }

    /// Opens a file to lock it or to write in it, and makes it if it is
    /// missing. For one that was there, [`Self::check`] says whether to change it.
    pub fn lasting_file(&self, name: &str) -> io::Result<File> {
        match self.new_file(name) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => self.open_file(
                name,
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY,
            ),
            opened => opened,
        }
    }

    /// Whether a guest may change this file. A user can link a file of
    /// somebody else here, and take that away again before its links are
    /// counted. So it has to be the user's own.
    pub fn check(&self, file: &File) -> io::Result<()> {
        let Some(dir) = &self.held else { return Ok(()) };
        let its = file.metadata()?;
        if its.is_file() && its.nlink() == 1 && its.uid() == dir.metadata()?.uid() {
            return Ok(());
        }
        Err(denied("it must be a file of the directory's owner with a single link"))
    }

    /// A new file that only its owner can read, until [`Self::publish`].
    pub fn temp_file(&self) -> io::Result<NamedTempFile> {
        let new = |path: &Path| self.new_file(path.file_name().expect("it has a name"));
        tempfile::Builder::new().make_in(&self.path, new)
    }

    /// Gives a temporary file its name, in place of another if it may `replace` that.
    pub fn publish(&self, temp: NamedTempFile, name: &str, replace: bool) -> io::Result<()> {
        if self.held.is_none() {
            let path = self.path.join(name);
            let done = if replace {
                temp.persist(path)
            } else {
                temp.persist_noclobber(path)
            };
            return done.map(drop).map_err(|e| e.error);
        }
        let (dir, from) = self.at(temp.path().file_name().expect("it has a name"))?;
        let (_, to) = self.at(name)?;
        let (from, to) = (from.as_ptr(), to.as_ptr());
        // A second link fails if the name is taken. The first goes away with `temp`.
        // SAFETY: both names end with a zero and outlive the call.
        checked(unsafe {
            if replace {
                libc::renameat(dir, from, dir, to)
            } else {
                libc::linkat(dir, from, dir, to, 0)
            }
        })
        .map(drop)
    }

    pub fn remove(&self, name: impl AsRef<Path>) -> io::Result<()> {
        let (dir, name) = self.at(name)?;
        // SAFETY: the name ends with a zero and outlives the call.
        checked(unsafe { libc::unlinkat(dir, name.as_ptr(), 0) }).map(drop)
    }
}

fn c_string(name: &Path) -> io::Result<CString> {
    Ok(CString::new(name.as_os_str().as_bytes())?)
}

fn denied(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

fn open_at(dir: RawFd, name: &CStr, flags: c_int) -> io::Result<File> {
    let private: libc::c_uint = 0o600;
    // SAFETY: the name ends with a zero and outlives the call.
    let file = checked(unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, private) })?;
    // SAFETY: it is new, so nothing else owns it.
    Ok(unsafe { File::from_raw_fd(file) })
}

/// Has a new file belong to whom its directory belongs to.
fn give(new: &File, dir: &File) -> io::Result<()> {
    let its = dir.metadata()?;
    fchown(new, Some(its.uid()), Some(its.gid()))
}

/// Opens a directory step by step.
fn walk(path: &Path, create: bool) -> io::Result<File> {
    path.components().try_fold(File::open(".")?, |parent, name| {
        let name = c_string(name.as_ref())?;
        match enter(&parent, &name) {
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => match make(&parent, &name) {
                // Another client was faster.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => enter(&parent, &name),
                made => made,
            },
            entered => entered,
        }
    })
}

/// A link in a directory of a user may only lead to what belongs to that user.
fn enter(parent: &File, name: &CStr) -> io::Result<File> {
    let open = |flags| open_at(parent.as_raw_fd(), name, libc::O_DIRECTORY | flags);
    match open(libc::O_NOFOLLOW) {
        // Linux says the latter of a link, too.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {}
        opened => return opened,
    }
    let dir = open(0)?;
    let user = parent.metadata()?.uid();
    if user != 0 && dir.metadata()?.uid() != user {
        return Err(denied("a link there leads to the directory of somebody else"));
    }
    Ok(dir)
}

fn make(parent: &File, name: &CStr) -> io::Result<File> {
    // No other directory of root has this mode. So if the user puts one in the
    // place of this one before it is open, that one is not given away.
    const NEW: u32 = 0o100;
    // SAFETY: the name ends with a zero and outlives the call.
    checked(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), NEW as libc::mode_t) })?;
    let dir = open_at(parent.as_raw_fd(), name, libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
    let its = dir.metadata()?;
    if its.uid() != 0 || its.mode() & 0o777 != NEW {
        return Err(denied("the new directory was swapped for another"));
    }
    dir.set_permissions(Permissions::from_mode(0o700))?;
    give(&dir, parent)?;
    Ok(dir)
}

/// Says what went wrong in this directory. Clients up to 2.0.0-alpha.12 left
/// to root what they saved with `sudo`. If that is why, this tells how to get it back.
pub fn explain(error: &io::Error, dir: &Path) -> String {
    if error.kind() != io::ErrorKind::PermissionDenied {
        return error.to_string();
    }
    // Whose it should be. What links lead to can be root's for a reason.
    let owner = |path: &Path| {
        let its = path.symlink_metadata().ok()?;
        let user = path.parent()?.metadata().ok()?;
        let lost = its.uid() == 0 && user.uid() != 0 && (its.is_dir() || its.is_file() && its.nlink() == 1);
        lost.then(|| format!("{}:{}", user.uid(), user.gid()))
    };
    let mut lost: Vec<PathBuf> = match dir.ancestors().find(|path| owner(path).is_some()) {
        Some(top) => vec![top.into()],
        None => {
            let all = std::fs::read_dir(dir).into_iter().flatten().flatten();
            all.map(|entry| entry.path())
                .filter(|path| owner(path).is_some())
                .collect()
        }
    };
    lost.sort();
    let Some(user) = lost.first().and_then(|path| owner(path)) else {
        return error.to_string();
    };
    let quoted = |path: &PathBuf| format!("'{}'", path.display().to_string().replace('\'', r"'\''"));
    let paths: Vec<_> = lost.iter().map(quoted).collect();
    format!(
        "{error}. This belongs to root, probably since a client ran with sudo. To get it back, run: sudo chown -R {user} {}",
        paths.join(" ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_swapped_directory_leads_root_nowhere_else_in_the_home_of_a_user() {
        let Some((home, user)) = crate::home_of_a_user() else {
            return;
        };
        let (path, away, outside) = (home.path().join("dir"), home.path().join("away"), crate::test_dir());
        for name in ["old", "gone"] {
            fs::write(outside.path().join(name), "root").unwrap();
        }
        let before = crate::owner_and_mode(outside.path());
        let dir = Dir::create(&path).unwrap();
        drop(dir.lasting_file("gone").unwrap());
        let mut temp = dir.temp_file().unwrap();
        temp.write_all(b"new").unwrap();
        fs::rename(&path, &away).unwrap();
        symlink(outside.path(), &path).unwrap();

        dir.set_permissions(Permissions::from_mode(0o711)).unwrap();
        dir.publish(temp, "old", true).unwrap();
        dir.remove("gone").unwrap();
        drop(dir.lasting_file("lock").unwrap());
        assert!(Dir::open(&path).is_err() && Dir::create(&path.join("new")).is_err());

        assert_eq!(crate::owner_and_mode(outside.path()), before);
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 2);
        for name in ["old", "gone"] {
            assert_eq!(fs::read(outside.path().join(name)).unwrap(), b"root");
        }
        assert_eq!(crate::owner_and_mode(&away), (user, 0o711));
        assert_eq!(fs::read(away.join("old")).unwrap(), b"new");
        assert_eq!(crate::owner_and_mode(&away.join("lock")), (user, 0o600));
        assert!(!away.join("gone").exists());
    }

    #[test]
    fn a_first_file_replaces_no_other_in_the_home_of_a_user() {
        let Some((home, _)) = crate::home_of_a_user() else {
            return;
        };
        let dir = Dir::open(home.path()).unwrap();
        for text in ["one", "two"] {
            let mut temp = dir.temp_file().unwrap();
            temp.write_all(text.as_bytes()).unwrap();
            assert_eq!(dir.publish(temp, "file", false).is_ok(), text == "one");
        }
        assert_eq!(fs::read(home.path().join("file")).unwrap(), b"one");
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1);
    }

    #[test]
    fn what_root_has_in_the_home_of_a_user_is_explained() {
        let Some((home, _)) = crate::home_of_a_user() else {
            return;
        };
        let (dir, denied) = (
            home.path().join("it's"),
            io::Error::from(io::ErrorKind::PermissionDenied),
        );
        drop(Dir::create(&dir).unwrap().lasting_file("a").unwrap());
        assert_eq!(explain(&denied, &dir), "permission denied");
        for name in ["c", "b"] {
            fs::write(dir.join(name), "").unwrap();
        }
        // These are elsewhere, too.
        let outside = crate::test_dir();
        fs::write(outside.path().join("other"), "").unwrap();
        fs::hard_link(outside.path().join("other"), dir.join("hard")).unwrap();
        symlink(outside.path(), dir.join("link")).unwrap();
        let quoted = format!("{}/it'\\''s", home.path().display());
        let command = |error: &io::Error, dir: &Path| {
            let text = explain(error, dir);
            text.split_once("run: ").map(|(_, command)| command.to_owned())
        };
        assert_eq!(
            command(&denied, &dir).unwrap(),
            format!("sudo chown -R 54321:54322 '{quoted}/b' '{quoted}/c'")
        );
        assert_eq!(command(&io::Error::from(io::ErrorKind::NotFound), &dir), None);
        assert_eq!(command(&denied, &dir.join("link")), None, "it is root's for a reason");
        // All that is in a directory of root, as its user cannot look inside.
        std::os::unix::fs::chown(&dir, Some(0), Some(0)).unwrap();
        for dir in [&dir, &dir.join("new/reality-ktls")] {
            assert_eq!(
                command(&denied, dir).unwrap(),
                format!("sudo chown -R 54321:54322 '{quoted}'")
            );
        }
    }
}
