use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

use super::super::profile::{Profile, Transport};
use super::super::{DEFAULT_LISTEN, MAX_LINK_SIZE};
use super::params::Params;
use super::settings::parse_gui_listen;

const MAX_PROFILES: usize = 128;
const MAX_BOOK_SIZE: u64 = 4 * 1024 * 1024;
const MAX_RESULT_CHARS: usize = 48;

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Book {
    pub listen: SocketAddr,
    pub profiles: Vec<SavedProfile>,
    pub(super) settings: super::settings::Settings,
}

impl Default for Book {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN,
            settings: Default::default(),
            profiles: Vec::new(),
        }
    }
}

/// Canonical identity of a saved profile so query parameter ordering, trailing
/// slashes, or fragment renames do not create duplicate entries.
fn canonical_key(profile: &SavedProfile) -> String {
    let params = Params::from_profile(profile);
    let mut key = format!(
        "{}|{}|{}|{}",
        params.uuid.to_ascii_lowercase(),
        params.host.to_ascii_lowercase(),
        params.port,
        params.pin.to_ascii_lowercase()
    );
    for (k, v) in &params.query {
        key.push('|');
        key.push_str(k);
        key.push('=');
        key.push_str(v);
    }
    key
}

impl Book {
    pub fn insert(&mut self, profile: SavedProfile, replace: Option<usize>) -> Result<(), String> {
        let key = canonical_key(&profile);
        if self
            .profiles
            .iter()
            .enumerate()
            .any(|(index, existing)| Some(index) != replace && canonical_key(existing) == key)
        {
            return Err("This link is already saved.".into());
        }
        if let Some(i) = replace {
            if i >= self.profiles.len() {
                return Err("Profile no longer exists.".into());
            }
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
pub struct SavedProfile {
    pub label: String,
    pub link: String,
    pub pin: Option<String>,
    #[serde(default)]
    pub results: [String; 4],
    #[serde(skip)]
    pub details: Details,
}

#[derive(Clone, Default)]
pub struct Details {
    pub endpoint: String,
    pub sni: String,
    pub security: &'static str,
}

impl SavedProfile {
    pub fn new(label: &str, link: &str, pin: &str) -> Result<Self, String> {
        let link = link.trim();
        if link.len() as u64 > MAX_LINK_SIZE {
            return Err("VLESS link is too long.".into());
        }
        let pin = pin.trim();
        let pin = (!pin.is_empty()).then(|| pin.to_owned());
        let profile = Profile::parse(link, pin.as_deref())?;
        let host = &profile.host;
        let endpoint = if host.parse::<Ipv6Addr>().is_ok() {
            format!("[{host}]:{}", profile.port)
        } else {
            format!("{host}:{}", profile.port)
        };
        let (sni, security) = match profile.transport {
            Transport::Reality { sni, vision, .. } => (sni, if vision { "REALITY + Vision" } else { "REALITY" }),
            Transport::Tls { name, .. } => (name.to_str().into_owned(), "TLS"),
        };
        let label = match label.trim() {
            "" => link.split_once('#').map_or_else(String::new, |(_, fragment)| {
                percent_decode_str(fragment).decode_utf8_lossy().into_owned()
            }),
            name => name.to_owned(),
        };
        let label: String = label.trim().chars().filter(|c| !c.is_control()).take(64).collect();
        Ok(Self {
            label: if label.is_empty() { endpoint.clone() } else { label },
            link: link.to_owned(),
            pin,
            results: Default::default(),
            details: Details {
                endpoint,
                sni,
                security,
            },
        })
    }
}

pub struct Store {
    path: PathBuf,
    lock: File,
}

fn sanitize_result(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_RESULT_CHARS)
        .collect()
}

fn line_col(text: &str, at: usize) -> (usize, usize) {
    let before = &text[..text.floor_char_boundary(at.min(text.len()))];
    let start = before.rfind('\n').map_or(0, |i| i + 1);
    (before.matches('\n').count() + 1, before[start..].chars().count() + 1)
}

impl Store {
    pub fn open() -> Result<(Self, Book), String> {
        let root = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .ok_or("Set HOME or XDG_CONFIG_HOME to store desktop profiles.")?;
        Self::open_at(root.join("reality-ktls"))
    }

    fn open_at(dir: PathBuf) -> Result<(Self, Book), String> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("Could not create the profile directory: {e}"))?;
        // Tighten permissions even if the directory pre-existed with wider mode.
        let _ = std::fs::set_permissions(&dir, Permissions::from_mode(0o700));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(dir.join("client.lock"))
            .map_err(|e| format!("Could not open the profile lock: {e}"))?;
        let _ = lock.set_permissions(Permissions::from_mode(0o600));
        lock.try_lock()
            .map_err(|e| format!("Could not lock the profile store. Check for another open client window. {e}"))?;
        let store = Self {
            path: dir.join("client.toml"),
            lock,
        };
        let book = Self::load(&store.path).map_err(|e| format!("{}: {e}", store.path.display()))?;
        Ok((store, book))
    }

    fn load(path: &std::path::Path) -> Result<Book, String> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Book::default()),
            Err(e) => return Err(e.to_string()),
        };
        let text = io::read_to_string(file.take(MAX_BOOK_SIZE + 1)).map_err(|e| e.to_string())?;
        if text.len() as u64 > MAX_BOOK_SIZE {
            return Err("profile file is too large".into());
        }
        let book: Book = toml::from_str(&text).map_err(|mut e| {
            // Never echo raw source lines (may contain UUIDs/keys).
            e.set_input(None);
            match e.span() {
                Some(span) => {
                    let (line, col) = line_col(&text, span.start);
                    format!("invalid desktop profile file at line {line}, column {col}")
                }
                None => "invalid desktop profile file".into(),
            }
        })?;
        book.settings.validate()?;
        let mut checked = Book {
            listen: parse_gui_listen(&book.listen.to_string())?,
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
            checked.insert(validated, None)?;
        }
        Ok(checked)
    }

    pub fn save(&self, book: &Book) -> Result<(), String> {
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
            temp.persist(&self.path).map_err(|e| e.error)?;
            if let Ok(d) = File::open(dir) {
                let _ = d.sync_all();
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
    fn profiles_round_trip_privately_and_exclude_other_writers() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut book) = Store::open_at(dir.path().into()).unwrap();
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
        assert_eq!(profile.details.sni, "server.test");
        assert_eq!(profile.pin.as_deref(), Some(pin.as_str()));
    }
}
