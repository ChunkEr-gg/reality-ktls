//! Saved profiles and settings, in a file only the user can read.

use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::super::profile::{Security, ShareLink};
use super::super::route::Routing;
use super::super::{DEFAULT_LISTEN, MAX_CONNECTIONS_CAP, MAX_LINK_SIZE, MAX_SPARE_TUNNELS};

const MAX_PROFILES: usize = 128;
const MAX_BOOK_SIZE: u64 = 4 * 1024 * 1024;

/// Only the deserializer uses Book<()>. Once validated, each record has
/// immutable parsed details.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, bound(serialize = "", deserialize = "D: Default"))]
pub struct Book<D = Arc<Details>> {
    pub listen: SocketAddr,
    pub profiles: Vec<SavedProfile<D>>,
    pub settings: Settings,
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

/// Files of the former desktop client have other settings here, and test
/// results in their profiles. Those are ignored.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct Settings {
    /// Whether to offer an HTTP proxy next to the SOCKS5 one.
    pub http: bool,
    pub http_listen: SocketAddr,
    pub xudp: bool,
    pub spare_tunnels: usize,
    pub max_connections: usize,
    /// Whether to ask GitHub for a newer version at each start.
    pub check_updates: bool,
    /// Takes the traffic of the whole system with each connection.
    pub tun: bool,
    /// Points the system at the proxy with each connection (macOS).
    pub system_proxy: bool,
    /// Checked when it is saved here and with each connection, so a mistake
    /// in the file can still be corrected on the screen.
    pub routing: Routing,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            http: true,
            http_listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            xudp: true,
            spare_tunnels: 16,
            max_connections: 1024,
            check_updates: true,
            tun: false,
            system_proxy: false,
            routing: Routing::default(),
        }
    }
}

impl<D> Book<D> {
    pub fn check_settings(listen: SocketAddr, settings: &Settings) -> Result<(), String> {
        if !listen.ip().is_loopback() || !settings.http_listen.ip().is_loopback() {
            return Err("Use a loopback address, such as 127.0.0.1:1080.".into());
        }
        if settings.http && listen == settings.http_listen && listen.port() != 0 {
            return Err("SOCKS5 and HTTP need different ports.".into());
        }
        if settings.spare_tunnels > MAX_SPARE_TUNNELS {
            return Err(format!("Spare tunnels must be 0 to {MAX_SPARE_TUNNELS}."));
        }
        if !(1..=MAX_CONNECTIONS_CAP).contains(&settings.max_connections) {
            return Err(format!("Connections must be 1 to {MAX_CONNECTIONS_CAP}."));
        }
        Ok(())
    }
}

impl Book {
    pub fn insert(&mut self, profile: SavedProfile, replace: Option<usize>) -> Result<(), String> {
        let previous = replace
            .map(|i| self.profiles.get(i).ok_or("Profile no longer exists."))
            .transpose()?;
        // An older book may have the same link twice. Renaming one is fine.
        if !previous.is_some_and(|p| p.same_link(&profile)) && self.has(&profile) {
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

    pub fn has(&self, profile: &SavedProfile) -> bool {
        self.profiles.iter().any(|p| p.same_link(profile))
    }
}

/// Finds every link in `text`: one per line as `share` prints them, or inside
/// other text. A name after `#` may contain spaces and lasts to the line end.
pub fn find_links(text: &str) -> Vec<String> {
    const SCHEME: &str = "vless://";
    let mut links = Vec::new();
    // Terminals paste a line end as a carriage return.
    for mut line in text.split(['\r', '\n']) {
        while let Some(at) = line.find(SCHEME) {
            let quote = line[..at].chars().next_back().filter(|c| "\"'`".contains(*c));
            let rest = &line[at + SCHEME.len()..];
            let end = rest.find(SCHEME).unwrap_or(rest.len());
            let end = quote.and_then(|quote| rest[..end].find(quote)).unwrap_or(end);
            let (found, rest) = rest.split_at(end);
            line = rest;
            links.push(match found.split_once('#') {
                Some((link, name)) if !link.contains(char::is_whitespace) => {
                    let name = name.trim().replace(char::is_whitespace, "%20");
                    format!("{SCHEME}{link}#{name}")
                }
                _ => format!("{SCHEME}{}", found.split_whitespace().next().unwrap_or_default()),
            });
        }
    }
    links
}

/// Reads all links in `text`. The pin is for those that use TLS.
pub fn import(text: &str, pin: &str) -> Result<Vec<Result<SavedProfile, String>>, String> {
    let mut unused = !pin.trim().is_empty();
    let read = find_links(text)
        .iter()
        .map(|link| {
            let profile = SavedProfile::new("", link, "")?;
            match profile.details.parsed.security {
                Security::Reality { .. } => Ok(profile),
                Security::Tls { .. } => {
                    unused = false;
                    SavedProfile::new("", link, pin)
                }
            }
        })
        .collect::<Vec<_>>();
    if read.is_empty() {
        return Err("Paste one or more vless:// links.".into());
    }
    if unused && read.iter().any(Result::is_ok) {
        return Err("The certificate pin is only for TLS links.".into());
    }
    Ok(read)
}

/// What is not an escape stays as it is.
fn percent_decode(text: &str) -> String {
    let digit = |b: Option<&u8>| char::from(*b?).to_digit(16);
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        match (byte, digit(bytes.get(i + 1)), digit(bytes.get(i + 2))) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
            }
            _ => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Clone, Deserialize, Serialize)]
pub struct SavedProfile<D = Arc<Details>> {
    pub label: String,
    pub link: String,
    pub pin: Option<String>,
    #[serde(skip)]
    pub details: D,
}

pub struct Details {
    pub endpoint: String,
    pub parsed: ShareLink,
    pub security: String,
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
            Security::Reality { browser, vision, .. } => format!(
                "REALITY{}, as {}",
                if vision { " + Vision" } else { "" },
                browser.map_or("any browser".into(), |browser| format!("{browser:?}")),
            ),
            Security::Tls { .. } => "TLS 1.3".into(),
        };
        let label = match label.trim() {
            "" => percent_decode(&profile.fragment),
            name => name.to_owned(),
        };
        let label: String = label.trim().chars().filter(|c| !c.is_control()).take(64).collect();
        Ok(Self {
            label: if label.is_empty() { endpoint.clone() } else { label },
            link: link.to_owned(),
            pin,
            details: Arc::new(Details {
                endpoint,
                parsed: profile,
                security,
            }),
        })
    }
}

/// The open file of profiles. No other client can open it meanwhile.
pub struct Store {
    path: PathBuf,
    lock: File,
    // Detect edits by tools that do not participate in the lock.
    // Keep a digest instead of retaining another copy of the credentials.
    saved: Option<Vec<u8>>,
}

fn fingerprint(text: &str) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes())
        .as_ref()
        .to_vec()
}

impl Store {
    pub fn open() -> Result<(Self, Book), String> {
        Self::open_at(super::super::config_dir()?)
    }

    pub fn dir(&self) -> &Path {
        self.path.parent().expect("profile file has a parent directory")
    }

    pub(super) fn open_at(dir: PathBuf) -> Result<(Self, Book), String> {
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
            .map_err(|e| format!("Could not lock the profile store. Is another client open? {e}"))?;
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

    fn read(path: &Path) -> io::Result<Option<String>> {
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
                    format!("invalid profile file at line {line}, column {col}")
                }
                None => "invalid profile file".into(),
            }
        })?;
        if book.profiles.len() > MAX_PROFILES {
            return Err(format!("You can save up to {MAX_PROFILES} profiles."));
        }
        Book::<()>::check_settings(book.listen, &book.settings)?;
        let mut checked = Book {
            listen: book.listen,
            settings: book.settings,
            profiles: Vec::new(),
        };
        for (i, profile) in book.profiles.into_iter().enumerate() {
            let validated = SavedProfile::new(
                &profile.label,
                &profile.link,
                profile.pin.as_deref().unwrap_or_default(),
            )
            .map_err(|e| format!("profile {}: {e}", i + 1))?;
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
            let dir = self.dir();
            let mut temp = tempfile::NamedTempFile::new_in(dir)?;
            temp.as_file().set_permissions(Permissions::from_mode(0o600))?;
            temp.write_all(encoded.as_bytes())?;
            temp.as_file().sync_all()?;
            let directory = File::open(dir)?;
            let held = self.lock.metadata()?;
            let current = dir.join("client.lock").symlink_metadata()?;
            let changed =
                || io::Error::other("Profile files changed outside the app. Restart the client before saving.");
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
            // The new file is in place whatever this says. At worst a power
            // failure brings the old one back.
            let _ = directory.sync_all();
            Ok::<_, io::Error>(())
        })();
        result.map_err(|e| format!("Could not save profiles: {e}"))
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
mod tests;
