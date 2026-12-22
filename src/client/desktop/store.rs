use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

use super::super::profile::{Security, ShareLink};
use super::super::{DEFAULT_LISTEN, MAX_LINK_SIZE};
use super::settings::validate_listen;

const MAX_PROFILES: usize = 128;
const MAX_BOOK_SIZE: u64 = 4 * 1024 * 1024;
const MAX_RESULT_CHARS: usize = 48;

/// Only the deserializer uses Book<()>. Once validated, each record has
/// immutable parsed details shared by the UI, editor and core worker.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, bound(serialize = "", deserialize = "D: Default"))]
pub struct Book<D = Arc<Details>> {
    pub listen: SocketAddr,
    pub profiles: Vec<SavedProfile<D>>,
    pub(super) settings: super::settings::Settings,
}

impl<D> Default for Book<D> {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN,
            settings: Default::default(),
            profiles: Vec::new(),
        }
    }
}

impl Book {
    pub fn insert(&mut self, mut profile: SavedProfile, replace: Option<usize>) -> Result<(), String> {
        let previous = replace
            .map(|i| self.profiles.get(i).ok_or("Profile no longer exists."))
            .transpose()?;
        if let Some(existing) = previous.filter(|p| p.same_link(&profile)) {
            // Renaming a profile keeps its results even if another row
            // in an older book names the same endpoint and credentials.
            profile.results.clone_from(&existing.results);
        } else if self.profiles.iter().any(|p| p.same_link(&profile)) {
            return Err("This link is already saved.".into());
        }
        if let Some(i) = replace {
            self.profiles[i] = profile;
        } else {
            if self.profiles.len() >= MAX_PROFILES {
                return Err(format!("You can save up to {MAX_PROFILES} profiles."));
            }
            self.profiles.push(profile);
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SavedProfile<D = Arc<Details>> {
    pub label: String,
    pub link: String,
    pub pin: Option<String>,
    #[serde(default)]
    pub results: [String; 4],
    #[serde(skip)]
    pub details: D,
}

pub struct Details {
    pub endpoint: String,
    pub parsed: ShareLink,
    pub security: &'static str,
}

impl SavedProfile {
    /// Labels and query order are presentation details. Compare the decoded
    /// map itself so separators inside values never become extra fields.
    fn same_link(&self, other: &Self) -> bool {
        let a = &self.details.parsed;
        let b = &other.details.parsed;
        a.uuid == b.uuid
            && self.details.endpoint.eq_ignore_ascii_case(&other.details.endpoint)
            && self.effective_pin() == other.effective_pin()
            && a.query.len() == b.query.len()
            && a.query
                .iter()
                .zip(&b.query)
                .all(|((key, x), (k, y))| key == k && (x == y || key == "sni" && x.eq_ignore_ascii_case(y)))
    }

    pub fn effective_pin(&self) -> Option<[u8; 32]> {
        match self.details.parsed.security {
            Security::Tls { pin, .. } => pin,
            Security::Reality { .. } => None,
        }
    }

    pub fn new(label: &str, link: &str, pin: &str) -> Result<Self, String> {
        let link = link.trim();
        if link.len() as u64 > MAX_LINK_SIZE {
            return Err("VLESS link is too long.".into());
        }
        let pin = pin.trim();
        let pin = (!pin.is_empty()).then(|| pin.to_owned());
        let profile = ShareLink::parse(link, pin.as_deref())?;
        let host = &profile.host;
        let endpoint = if let Ok(ip) = host.parse::<Ipv6Addr>() {
            format!("[{ip}]:{}", profile.port)
        } else {
            format!("{host}:{}", profile.port)
        };
        let security = match profile.security {
            Security::Reality { vision: true, .. } => "REALITY + Vision",
            Security::Reality { .. } => "REALITY",
            Security::Tls { .. } => "TLS",
        };
        let label = match label.trim() {
            "" => percent_decode_str(&profile.fragment).decode_utf8_lossy().into_owned(),
            name => name.to_owned(),
        };
        let label: String = label.trim().chars().filter(|c| !c.is_control()).take(64).collect();
        Ok(Self {
            label: if label.is_empty() { endpoint.clone() } else { label },
            link: link.to_owned(),
            pin,
            results: Default::default(),
            details: Arc::new(Details {
                endpoint,
                parsed: profile,
                security,
            }),
        })
    }
}

pub struct Store {
    path: PathBuf,
    lock: File,
    // Detect edits by tools that do not participate in the window lock.
    // Keep a digest instead of retaining another copy of the credentials.
    saved: Option<Vec<u8>>,
}

fn fingerprint(text: &str) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes())
        .as_ref()
        .to_vec()
}

fn sanitize_result(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_RESULT_CHARS)
        .collect()
}

impl Store {
    pub fn open() -> Result<(Self, Book), String> {
        // An empty or relative HOME would load profiles from the launch directory.
        let absolute = |key: &str| {
            std::env::var_os(key)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        let root = absolute("XDG_CONFIG_HOME")
            .or_else(|| absolute("HOME").map(|home| home.join(".config")))
            .ok_or("Set HOME or XDG_CONFIG_HOME to an absolute path to store desktop profiles.")?;
        Self::open_at(root.join("reality-ktls"))
    }

    fn open_at(dir: PathBuf) -> Result<(Self, Book), String> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("Could not create the profile directory: {e}"))?;
        // A linked directory can be managed by a separate dotfile tool.
        // Tighten our own directory, leaving the link's target permissions alone.
        if !dir.is_symlink() {
            std::fs::set_permissions(&dir, Permissions::from_mode(0o700))
                .map_err(|e| format!("Could not make the profile directory private: {e}"))?;
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(dir.join("client.lock"))
            .map_err(|e| format!("Could not open the profile lock: {e}"))?;
        let meta = lock
            .metadata()
            .map_err(|e| format!("Could not inspect the profile lock: {e}"))?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err("The profile lock must be a regular file with a single link.".into());
        }
        lock.set_permissions(Permissions::from_mode(0o600))
            .map_err(|e| format!("Could not make the profile lock private: {e}"))?;
        lock.try_lock()
            .map_err(|e| format!("Could not lock the profile store. Check for another open client window. {e}"))?;
        let mut store = Self {
            path: dir.join("client.toml"),
            lock,
            saved: None,
        };
        let error = |e| format!("{}: {e}", store.path.display());
        let source = Self::read(&store.path).map_err(|e| error(e.to_string()))?;
        let book = match source {
            Some(text) => {
                store.saved = Some(fingerprint(&text));
                Self::decode(&text).map_err(error)?
            }
            None => Book::default(),
        };
        Ok((store, book))
    }

    fn read(path: &std::path::Path) -> io::Result<Option<String>> {
        let file = match File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !path.is_symlink() => return Ok(None),
            Err(e) => return Err(e),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("expected a regular profile file"));
        }
        let text = io::read_to_string(file.take(MAX_BOOK_SIZE + 1))?;
        if text.len() as u64 > MAX_BOOK_SIZE {
            return Err(io::Error::other("profile file is too large"));
        }
        Ok(Some(text))
    }

    fn decode(text: &str) -> Result<Book, String> {
        let book: Book<()> = toml::from_str(text).map_err(|mut e| {
            // Never echo raw source lines (may contain UUIDs/keys).
            e.set_input(None);
            match e.span() {
                Some(span) => {
                    let (line, col) = crate::config::line_column(text, span.start);
                    format!("invalid desktop profile file at line {line}, column {col}")
                }
                None => "invalid desktop profile file".into(),
            }
        })?;
        if book.profiles.len() > MAX_PROFILES {
            return Err(format!("You can save up to {MAX_PROFILES} profiles."));
        }
        book.settings.validate()?;
        let mut checked = Book {
            listen: validate_listen(book.listen)?,
            settings: book.settings,
            profiles: Vec::new(),
        };
        for (i, profile) in book.profiles.into_iter().enumerate() {
            let mut validated = SavedProfile::new(
                &profile.label,
                &profile.link,
                profile.pin.as_deref().unwrap_or_default(),
            )
            .map_err(|e| format!("profile {}: {e}", i + 1))?;
            validated.results = profile.results.map(|s| sanitize_result(&s));
            // Preserve all existing rows, including equivalent spellings
            // accepted as distinct by previous versions.
            checked.profiles.push(validated);
        }
        Ok(checked)
    }

    pub fn save(&mut self, book: &Book) -> Result<(), String> {
        let encoded = toml::to_string(book).map_err(|_| "Could not encode the profile store.")?;
        if encoded.len() as u64 > MAX_BOOK_SIZE {
            return Err("The profile store is too large.".into());
        }
        let result = (|| {
            let dir = self.path.parent().expect("profile file has a parent directory");
            let mut temp = tempfile::NamedTempFile::new_in(dir)?;
            temp.as_file().set_permissions(Permissions::from_mode(0o600))?;
            temp.write_all(encoded.as_bytes())?;
            temp.as_file().sync_all()?;
            let directory = File::open(dir)?;
            let held = self.lock.metadata()?;
            let current = dir.join("client.lock").symlink_metadata()?;
            let changed = || io::Error::other("Profile files changed outside the app. Reopen the app before saving.");
            if current.nlink() != 1 || (held.dev(), held.ino()) != (current.dev(), current.ino()) {
                return Err(changed());
            }
            if self.saved.is_some() {
                if Self::read(&self.path)?.as_deref().map(fingerprint) != self.saved {
                    return Err(changed());
                }
                // A rename would silently separate this name from a managed file.
                let file = self.path.symlink_metadata()?;
                if !file.is_file() || file.nlink() != 1 {
                    return Err(io::Error::other(
                        "Cannot replace a linked client.toml. Link the whole profile directory to enable edits.",
                    ));
                }
                temp.persist(&self.path).map_err(|e| e.error)?;
            } else {
                // Protect a first save even if another tool creates the file
                // between our last check and publication.
                temp.persist_noclobber(&self.path).map_err(|e| match e.error.kind() {
                    io::ErrorKind::AlreadyExists => changed(),
                    _ => e.error,
                })?;
            }
            self.saved = Some(fingerprint(&encoded));
            // The rename already committed. Report a durability warning while
            // keeping the in-memory book consistent with the visible file.
            if let Err(e) = directory.sync_all() {
                crate::util::diagnostic(format_args!(
                    "Profiles saved, but syncing the profile directory failed: {e}"
                ));
            }
            Ok::<_, io::Error>(())
        })();
        result.map_err(|e| format!("Could not save desktop profiles: {e}"))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // A concurrent fork can briefly retain the file descriptor before
        // exec closes it. Release the lock independently of that reference.
        let _ = self.lock.unlock();
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn the_lock_never_changes_the_permissions_of_another_file() {
        for symlink in [true, false] {
            let dir = crate::test_dir();
            let target = dir.path().join("other");
            let lock = dir.path().join("client.lock");
            std::fs::write(&target, b"unrelated").unwrap();
            std::fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
            if symlink {
                std::os::unix::fs::symlink(&target, &lock).unwrap();
            } else {
                std::fs::hard_link(&target, &lock).unwrap();
            }
            assert!(Store::open_at(dir.path().into()).is_err());
            assert_eq!(target.metadata().unwrap().permissions().mode() & 0o777, 0o644);
        }
    }

    #[test]
    fn saved_settings_obey_the_same_listener_and_routing_rules_as_the_form() {
        for invalid in [
            "listen = '0.0.0.0:1080'",
            "listen = '[::]:1080'",
            "[settings]\ntimeout = 0",
            "[settings]\ntimeout = 121",
            "[settings]\ndirect_domains = 'good.test bad/name'",
            "[settings]\ndns = 'resolver.test'",
        ] {
            assert!(Store::decode(invalid).is_err(), "{invalid}");
        }
        let book = Store::decode("listen = '[::1]:0'\n[settings]\ntimeout = 120\ndns = '::1'").unwrap();
        assert_eq!(book.listen, "[::1]:0".parse().unwrap());
        assert_eq!(book.settings.timeout, 120);
    }

    #[test]
    fn the_profile_store_only_reads_regular_files() {
        let dir = crate::test_dir();
        std::os::unix::fs::symlink("/dev/null", dir.path().join("client.toml")).unwrap();
        assert!(Store::open_at(dir.path().into()).is_err());
    }

    #[test]
    fn saving_does_not_break_a_link_to_a_profile_file() {
        for symlink in [true, false] {
            let dir = crate::test_dir();
            let original = dir.path().join("managed.toml");
            let path = dir.path().join("client.toml");
            std::fs::write(&original, "# managed\n").unwrap();
            if symlink {
                std::os::unix::fs::symlink(&original, &path).unwrap();
            } else {
                std::fs::hard_link(&original, &path).unwrap();
            }
            let (mut store, mut book) = Store::open_at(dir.path().into()).unwrap();
            book.listen.set_port(9090);
            assert!(store.save(&book).is_err());
            assert_eq!(path.metadata().unwrap().ino(), original.metadata().unwrap().ino());
            assert_eq!(std::fs::read_to_string(path).unwrap(), "# managed\n");
        }
    }

    #[test]
    fn a_link_to_the_directory_keeps_the_lock_and_updates_the_real_store() {
        let root = crate::test_dir();
        let dir = root.path().join("managed");
        let link = root.path().join("linked");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o750)).unwrap();
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let (mut store, mut book) = Store::open_at(link).unwrap();
        assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o750);
        assert!(Store::open_at(dir.clone()).is_err());
        book.listen.set_port(9090);
        store.save(&book).unwrap();
        drop(store);
        assert_eq!(Store::open_at(dir).unwrap().1.listen, book.listen);
    }

    #[test]
    fn an_extra_link_to_the_open_lock_prevents_a_save() {
        let dir = crate::test_dir();
        let (mut store, book) = Store::open_at(dir.path().into()).unwrap();
        std::fs::hard_link(dir.path().join("client.lock"), dir.path().join("other")).unwrap();
        assert!(store.save(&book).is_err());
        assert!(!store.path.exists());
    }

    #[test]
    fn saving_preserves_external_profile_edits_creations_and_deletions() {
        let dir = crate::test_dir();
        let (mut store, book) = Store::open_at(dir.path().into()).unwrap();
        std::fs::write(&store.path, "# external\n").unwrap();
        assert!(store.save(&book).is_err());
        assert_eq!(std::fs::read_to_string(&store.path).unwrap(), "# external\n");
        drop(store);

        let (mut store, book) = Store::open_at(dir.path().into()).unwrap();
        store.save(&book).unwrap();
        // The same instance can save repeatedly.
        store.save(&book).unwrap();
        std::fs::write(&store.path, "# replaced\n").unwrap();
        assert!(store.save(&book).is_err());
        assert_eq!(std::fs::read_to_string(&store.path).unwrap(), "# replaced\n");
        std::fs::remove_file(&store.path).unwrap();
        assert!(store.save(&book).is_err());
        assert!(!store.path.exists());
    }

    #[test]
    fn replacing_the_lock_cannot_create_two_writers() {
        let dir = crate::test_dir();
        let (mut old, book) = Store::open_at(dir.path().into()).unwrap();
        std::fs::remove_file(dir.path().join("client.lock")).unwrap();
        let (mut new, _) = Store::open_at(dir.path().into()).unwrap();
        assert!(old.save(&book).is_err());
        assert!(!old.path.exists());
        new.save(&book).unwrap();
    }

    #[test]
    fn profiles_round_trip_privately_and_exclude_other_writers() {
        let dir = crate::test_dir();
        let (mut store, mut book) = Store::open_at(dir.path().into()).unwrap();
        assert!(Store::open_at(dir.path().into()).is_err());
        let uri = "vless://11111111-1111-4111-8111-111111111111@[::1]:443?security=tls&sni=server.test#Test%20server";
        let pin = "ab".repeat(32);
        let profile = SavedProfile::new("", uri, &pin).unwrap();
        book.insert(profile.clone(), None).unwrap();
        assert!(book.insert(profile, None).is_err());
        book.listen = "[::1]:0".parse().unwrap();
        store.save(&book).unwrap();
        let path = store.path.clone();
        drop(store);
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);

        let (_, restored) = Store::open_at(dir.path().into()).unwrap();
        assert_eq!(restored.listen, book.listen);
        let profile = &restored.profiles[0];
        assert_eq!(profile.link, uri);
        assert_eq!(profile.label, "Test server");
        assert_eq!(profile.details.endpoint, "[::1]:443");
        assert_eq!(profile.details.parsed.name.to_str(), "server.test");
        assert_eq!(profile.pin.as_deref(), Some(pin.as_str()));
    }

    const LINK: &str = "vless://aaaaaaaa-1111-4111-8111-111111111111@server.test:443";

    #[test]
    fn duplicate_identity_ignores_order_fragment_and_external_pin_spelling() {
        let pin = "ab".repeat(32);
        let link = format!("{LINK}?security=tls&alpn=h2&pinnedPeerCertSha256={pin}#first");
        let other = format!("{LINK}/?alpn=h2&security=tls#second");
        let mut book = Book::default();
        book.insert(SavedProfile::new("", &link, "").unwrap(), None).unwrap();
        let duplicate = SavedProfile::new("", &other, &pin.to_uppercase()).unwrap();
        assert!(book.insert(duplicate.clone(), None).is_err());
        book.insert(duplicate, Some(0)).unwrap();
        assert_eq!(book.profiles.len(), 1);
        assert!(
            book.insert(SavedProfile::new("", &other, &"cd".repeat(32)).unwrap(), None)
                .is_ok()
        );
    }

    #[test]
    fn duplicate_checks_use_decoded_ids_and_hosts_but_preserve_extensions() {
        let first = format!("{LINK}?security=tls&mode=Case");
        let compact = first.replace('-', "").replace("server.test", "SERVER.TEST");
        let mut book = Book::default();
        let pin = "ab".repeat(32);
        for (original, alternative) in [
            (first.clone(), compact),
            (
                first.replace("server.test", "[::1]") + "&sni=server.test",
                first.replace("server.test", "[0:0:0:0:0:0:0:1]") + "&sni=Server.Test",
            ),
        ] {
            let profile = SavedProfile::new("one", &original, &pin).unwrap();
            let duplicate = SavedProfile::new("two", &alternative, &pin).unwrap();
            book.insert(profile, None).unwrap();
            assert!(book.insert(duplicate, None).is_err());
        }
        let different = SavedProfile::new("other", &first.replace("Case", "case"), &pin).unwrap();
        book.insert(different, None).unwrap();
        assert_eq!(book.profiles.len(), 3);
    }

    #[test]
    fn existing_equivalent_profiles_can_be_loaded_renamed_and_saved() {
        let uri = format!("{LINK}?security=tls");
        let mut book = Book::default();
        for (link, result) in [(&uri, "12 ms"), (&uri.replace('-', ""), "20 ms")] {
            let mut row = SavedProfile::new("", link, "").unwrap();
            row.results[0] = result.into();
            book.profiles.push(row);
        }
        let mut restored = Store::decode(&toml::to_string(&book).unwrap()).unwrap();
        let renamed = SavedProfile::new("renamed", &uri, "").unwrap();
        restored.insert(renamed.clone(), Some(1)).unwrap();
        let mut restored = Store::decode(&toml::to_string(&restored).unwrap()).unwrap();
        assert_eq!(restored.profiles.len(), 2);
        assert_eq!(restored.profiles[0].results[0], "12 ms");
        assert_eq!(restored.profiles[1].label, "renamed");
        assert_eq!(restored.profiles[1].results[0], "20 ms");
        assert!(restored.insert(renamed, None).is_err());
        let changed = SavedProfile::new("", &uri.replace(":443", ":8443"), "").unwrap();
        restored.insert(changed.clone(), Some(1)).unwrap();
        assert!(restored.profiles[1].results[0].is_empty());
        assert!(restored.insert(changed, Some(0)).is_err());
    }

    #[test]
    fn query_values_with_separators_do_not_collide_with_extra_parameters() {
        let mut book = Book::default();
        for query in ["x=one%7Cy%3Dtwo", "x=one&y=two"] {
            let uri = format!("{LINK}?security=tls&{query}");
            book.insert(SavedProfile::new("", &uri, &"ab".repeat(32)).unwrap(), None)
                .unwrap();
        }
    }

    #[test]
    fn importing_a_full_book_and_rejecting_overflow() {
        let mut book = Book::default();
        let started = std::time::Instant::now();
        for i in 0..=MAX_PROFILES {
            let link = format!("{LINK}?security=tls&alpn=h2%2Chttp%2F1.1&node={i}#Test%20server");
            let profile = SavedProfile::new("", &link, &"ab".repeat(32)).unwrap();
            assert_eq!(book.insert(profile, None).is_ok(), i < MAX_PROFILES);
        }
        assert_eq!(book.profiles.len(), MAX_PROFILES);
        eprintln!(
            "Importing {MAX_PROFILES} profiles and rejecting overflow took {:?}",
            started.elapsed()
        );
    }
}
