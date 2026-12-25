//! Replaces the program with a newer release from GitHub, when asked to.
//!
//! What is trusted is GitHub, as the system's root certificates vouch for it:
//! the SHA-256 of the archive comes from there too. `scripts/install.sh` also
//! checks the provenance of a release, where `gh` is there to do it.

pub mod https;
mod json;

use std::cmp::Ordering;
use std::fmt;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};

pub use https::{Dial, direct};
use json::Json;

use crate::util::{SYSTEM_PATH, private_dir};

const API: &str = "https://api.github.com";
const RELEASES: &str = "/repos/ChunkEr-gg/reality-ktls/releases";
/// The only file in an archive.
const PROGRAM: &str = "reality-ktls";
const RUNNING: &str = env!("CARGO_PKG_VERSION");

const LIST_SIZE: usize = 8 << 20;
const LIST_TIME: Duration = Duration::from_secs(15);
const ARCHIVE_SIZE: usize = 128 << 20;
const ARCHIVE_TIME: Duration = Duration::from_secs(600);
/// For the new program to say its version.
const START_TIME: Duration = Duration::from_secs(10);

const USAGE: &str = "reality-ktls update [--check] [--version TAG]\n\
Replaces this program with the newest release from GitHub and keeps the old\n\
one next to it, with .bak at the end of its name. Nothing is restarted.\n\
\n\
OPTIONS:\n\
  --check        only say whether there is a newer release\n\
  --version TAG  take this release, such as v2.0.0, even if it is older";

/// What GitHub calls the archive with a program like this one.
const ARCHIVE: Option<&str> = if cfg!(all(target_os = "macos", target_arch = "aarch64", feature = "client")) {
    Some("reality-ktls-client-macos-arm64.tar.gz")
} else if cfg!(all(target_os = "linux", target_arch = "x86_64", feature = "client")) {
    Some("reality-ktls-client-linux-x86_64.tar.gz")
} else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    Some("reality-ktls-linux-x86_64.tar.gz")
} else {
    None
};

/// Ordered as SemVer says, which is why the order of the fields matters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    core: [u64; 3],
    pre: Pre,
}

/// The identifiers of an unfinished version. A finished one has none.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pre(Vec<Identifier>);

/// A number is less than any word.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Identifier {
    Number(u64),
    Word(String),
}

impl Ord for Pre {
    fn cmp(&self, other: &Self) -> Ordering {
        // A version comes after everything that led to it.
        (self.0.is_empty(), &self.0).cmp(&(other.0.is_empty(), &other.0))
    }
}

impl PartialOrd for Pre {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Version {
    /// Reads a version or the tag of one, which starts with a v.
    pub fn parse(text: &str) -> Option<Version> {
        let number = |text: &str| {
            let plain = text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
            plain.then(|| text.parse::<u64>().ok())?
        };
        let text = text.strip_prefix('v').unwrap_or(text);
        let is_word = |text: &str| text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        // What was built from the same version is the same version.
        let text = match text.split_once('+') {
            Some((version, build)) => {
                let is_fine = build.split('.').all(|word| !word.is_empty() && is_word(word));
                is_fine.then_some(version)?
            }
            None => text,
        };
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let core: Vec<u64> = core.split('.').map(number).collect::<Option<_>>()?;
        let identifier = |text: &str| {
            if text.bytes().all(|b| b.is_ascii_digit()) {
                return number(text).map(Identifier::Number);
            }
            is_word(text).then(|| Identifier::Word(text.into()))
        };
        let pre = pre.map(|pre| pre.split('.').map(identifier).collect::<Option<_>>());
        Some(Version {
            core: core.try_into().ok()?,
            pre: Pre(pre.unwrap_or(Some(Vec::new()))?),
        })
    }

    fn running() -> Version {
        Self::parse(RUNNING).expect("cargo checks it")
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.core;
        write!(f, "{major}.{minor}.{patch}")?;
        for (i, identifier) in self.pre.0.iter().enumerate() {
            f.write_str(if i == 0 { "-" } else { "." })?;
            match identifier {
                Identifier::Number(number) => write!(f, "{number}")?,
                Identifier::Word(word) => f.write_str(word)?,
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct Release {
    pub version: Version,
    url: String,
    /// Without one it cannot be installed.
    sha256: Option<Vec<u8>>,
}

/// The release if it has the archive.
fn read(release: &Json, archive: &str) -> Option<Release> {
    let mut assets = release.get("assets").list().iter();
    let asset = assets.find(|asset| asset.get("name").text() == Some(archive))?;
    let sha256 = asset.get("digest").text().and_then(|text| text.strip_prefix("sha256:"));
    Some(Release {
        version: Version::parse(release.get("tag_name").text()?)?,
        url: asset.get("browser_download_url").text()?.into(),
        sha256: sha256.and_then(crate::util::unhex),
    })
}

/// The newest release after `running`. Unfinished ones are only for those
/// who run one already.
fn pick(releases: &Json, archive: &str, running: &Version) -> Option<Release> {
    let releases = releases.list().iter();
    releases
        .filter(|release| release.get("draft") != &Json::Bool(true))
        .filter_map(|release| read(release, archive))
        .filter(|release| release.version > *running)
        .filter(|release| release.version.pre.0.is_empty() || !running.pre.0.is_empty())
        .max_by(|a, b| a.version.cmp(&b.version))
}

/// Where releases come from.
pub struct Source {
    web: https::Client,
    api: &'static str,
    archive: Option<&'static str>,
}

impl Source {
    pub fn new(dial: Dial) -> Result<Self, String> {
        let native = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(native.certs);
        if roots.is_empty() {
            return Err(format!("no trusted TLS roots found: {:?}", native.errors));
        }
        Ok(Source {
            web: https::Client::new(roots, dial),
            api: API,
            archive: ARCHIVE,
        })
    }

    fn archive(&self) -> Result<&'static str, String> {
        self.archive.ok_or_else(|| {
            let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
            format!("there are no releases for {os} on {arch}; build the new version from source")
        })
    }

    /// Asks GitHub's API. `None` stands for something that is not there.
    fn ask(&self, path: &str) -> Result<Option<Json>, String> {
        let url = format!("{}{path}", self.api);
        let answer = self
            .web
            .get(&url, "application/vnd.github+json", LIST_SIZE, LIST_TIME)?;
        match answer.status {
            200 => {
                let json = std::str::from_utf8(&answer.body).ok().and_then(Json::parse);
                json.map(Some).ok_or_else(|| "GitHub's answer makes no sense".into())
            }
            404 => Ok(None),
            403 | 429 => Err("GitHub takes no more requests from this address for now; try again in an hour".into()),
            status => Err(format!("GitHub answers with status {status}")),
        }
    }

    /// The newest release, if it is newer than this program.
    pub fn newest(&self) -> Result<Option<Release>, String> {
        let archive = self.archive()?;
        let releases = self.ask(&format!("{RELEASES}?per_page=30"))?;
        let releases = releases.ok_or("GitHub does not know the project")?;
        Ok(pick(&releases, archive, &Version::running()))
    }

    fn tagged(&self, tag: &str) -> Result<Release, String> {
        let archive = self.archive()?;
        // It becomes a part of the address, so there must be nothing else in it.
        if Version::parse(tag).is_none_or(|version| tag != format!("v{version}")) {
            return Err(format!("{tag:?} is not the tag of a release, such as v2.0.0"));
        }
        let release = self.ask(&format!("{RELEASES}/tags/{tag}"))?;
        let release = release.ok_or_else(|| format!("there is no release {tag}"))?;
        read(&release, archive).ok_or_else(|| format!("release {tag} has no {archive}"))
    }

    fn download(&self, release: &Release) -> Result<Vec<u8>, String> {
        let expected = release.sha256.as_ref();
        let expected = expected.ok_or("GitHub gives no digest for the archive, so it cannot be checked")?;
        let answer = self
            .web
            .get(&release.url, "application/octet-stream", ARCHIVE_SIZE, ARCHIVE_TIME)?;
        if answer.status != 200 {
            return Err(format!("the download failed with status {}", answer.status));
        }
        if digest(&SHA256, &answer.body).as_ref() != expected.as_slice() {
            return Err("the archive does not have the digest GitHub gives for it".into());
        }
        Ok(answer.body)
    }

    /// Downloads and checks a release, and puts it next to the program `exe`.
    pub fn stage(&self, release: &Release, exe: &Path) -> Result<Staged, String> {
        // It must be on the same file system to replace the program at once.
        let folder = exe.parent().unwrap_or(Path::new("/"));
        let room = || {
            private_dir(folder, ".reality-ktls-update.").map_err(|e| {
                let hint = match e.kind() {
                    io::ErrorKind::PermissionDenied => "; run the update command with sudo",
                    _ => "",
                };
                format!("cannot write to {}: {}{hint}", folder.display(), e.kind())
            })
        };
        // Nobody should wait for the download to hear that.
        drop(room()?);
        let archive = self.download(release)?;
        let staged = Staged {
            dir: room()?,
            exe: exe.to_owned(),
            version: release.version.clone(),
        };
        staged
            .unpack(&archive)
            .map_err(|e| format!("the archive cannot be unpacked: {e}"))?;
        staged.check()?;
        Ok(staged)
    }
}

/// A new program next to the old one. Dropping it leaves nothing behind.
pub struct Staged {
    dir: tempfile::TempDir,
    exe: PathBuf,
    pub version: Version,
}

impl Staged {
    fn new_exe(&self) -> PathBuf {
        self.dir.path().join(PROGRAM)
    }

    fn unpack(&self, data: &[u8]) -> io::Result<()> {
        let archive = self.dir.path().join("archive.tar.gz");
        fs::write(&archive, data)?;
        let tar = |options: &str| {
            let mut tar = Command::new("tar");
            // With sudo this may run as root, but with the PATH of the user.
            // Some tar look for gzip there as well.
            tar.env_clear().env("PATH", SYSTEM_PATH);
            tar.arg(options).arg(&archive);
            tar.stdin(Stdio::null()).stderr(Stdio::null());
            tar
        };
        let listed = tar("-tzf").output()?;
        if !listed.status.success() || listed.stdout != format!("{PROGRAM}\n").as_bytes() {
            return Err(io::Error::other(format!("it does not hold {PROGRAM} alone")));
        }
        // The content alone: no links, owners or permissions from elsewhere.
        let new = File::create(self.new_exe())?;
        let unpacked = tar("-xzOf").arg(PROGRAM).stdout(new.try_clone()?).status()?;
        if !unpacked.success() {
            return Err(io::Error::other("tar failed"));
        }
        let old = fs::metadata(&self.exe)?;
        // Only root can keep the owner, and only root would change it.
        let _ = chown(self.new_exe(), Some(old.uid()), Some(old.gid()));
        new.set_permissions(Permissions::from_mode(old.mode() & 0o777 | 0o500))?;
        new.sync_all()?;
        if cfg!(target_os = "macos") {
            // Usually there is none, which is an error for xattr.
            let mut xattr = Command::new("/usr/bin/xattr");
            xattr.args(["-d", "com.apple.quarantine"]).arg(self.new_exe());
            let _ = xattr.stdin(Stdio::null()).stderr(Stdio::null()).status();
        }
        Ok(())
    }

    /// Whether it runs here and is what it should be.
    fn check(&self) -> Result<(), String> {
        let version = &self.version;
        let failed = |e: io::Error| format!("the new program does not start: {e}");
        let said = first_line(&self.new_exe()).map_err(failed)?;
        if said.trim_end() != format!("{PROGRAM} {version}") {
            return Err(format!("the new program does not say that it is version {version}"));
        }
        Ok(())
    }

    /// Puts the new program in the place of the old one, which running
    /// clients and servers keep using. Returns where the old one is now.
    pub fn swap(self) -> Result<PathBuf, String> {
        let mut backup = self.exe.clone().into_os_string();
        backup.push(".bak");
        let backup = PathBuf::from(backup);
        let old = self.dir.path().join("old");
        fs::hard_link(&self.exe, &old)
            .or_else(|_| fs::copy(&self.exe, &old).map(drop))
            .and_then(|()| fs::rename(&old, &backup))
            .map_err(|e| format!("cannot keep the old version as {}: {e}", backup.display()))?;
        fs::rename(self.new_exe(), &self.exe).map_err(|e| format!("cannot replace {}: {e}", self.exe.display()))?;
        Ok(backup)
    }
}

/// What a program says to `version`.
fn first_line(program: &Path) -> io::Result<String> {
    let deadline = Instant::now() + START_TIME;
    let mut command = Command::new(program);
    command
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = loop {
        match command.spawn() {
            // Another thread may be starting a program of its own, which
            // holds the file open until it runs.
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            child => break child?,
        }
    };
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "it hangs"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output()?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The file this program was started from.
pub fn running_program() -> Result<PathBuf, String> {
    std::env::current_exe()
        .and_then(|exe| exe.canonicalize())
        .map_err(|e| format!("cannot find the file of this program: {e}"))
}

#[derive(Debug, Default, PartialEq)]
struct Options {
    check: bool,
    tag: Option<String>,
}

/// `None` asks for help.
fn options(args: &[String]) -> Result<Option<Options>, String> {
    let mut options = Options::default();
    let mut args = crate::cli::Arguments::new(args);
    while let Some((option, inline)) = args.next() {
        match option {
            "--check" if inline.is_none() => options.check = true,
            "--version" => options.tag = Some(args.value(option, inline)?.into()),
            "--help" | "-h" if inline.is_none() => return Ok(None),
            other => return Err(format!("update does not take `{other}`\n\n{USAGE}")),
        }
    }
    Ok(Some(options))
}

pub fn run(args: &[String]) -> Result<(), String> {
    let mut say = |line: String| crate::cli::print_line(line);
    match options(args)? {
        Some(options) => command(&Source::new(Box::new(direct))?, &running_program()?, &options, &mut say),
        None => say(USAGE.into()),
    }
}

fn command(
    source: &Source,
    exe: &Path,
    options: &Options,
    say: &mut dyn FnMut(String) -> Result<(), String>,
) -> Result<(), String> {
    let release = match &options.tag {
        Some(tag) => source.tagged(tag)?,
        None => match source.newest()? {
            Some(release) => release,
            None => return say(format!("{PROGRAM} {RUNNING} is up to date.")),
        },
    };
    let version = &release.version;
    if options.check {
        return say(format!("{PROGRAM} {version} is available. This is {RUNNING}."));
    }
    say(format!("Downloading {PROGRAM} {version}."))?;
    let backup = source.stage(&release, exe)?.swap()?;
    let service = if cfg!(target_os = "linux") {
        " The service: sudo systemctl restart reality-ktls"
    } else {
        ""
    };
    say(format!(
        "{} is version {version} now. The old one is {}.\n\
         Clients and servers that are running keep the old version until you restart them.{service}",
        exe.display(),
        backup.display()
    ))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::sync::OnceLock;

    const ARCHIVE: &str = "test-program.tar.gz";
    pub const NEW: &str = "999.0.0";

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap_or_else(|| panic!("{text}"))
    }

    fn program(version: &str) -> String {
        format!("#!/bin/sh\n[ \"$1\" = version ] && echo reality-ktls {version}\n")
    }

    /// Packs files the way a release does.
    fn pack(files: &[(&str, &str)]) -> Vec<u8> {
        let dir = crate::test_dir();
        for (name, text) in files {
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        let names = files.iter().map(|(name, _)| name);
        let packed = Command::new("tar")
            .env("PATH", SYSTEM_PATH)
            .arg("-czf-")
            .arg("-C")
            .arg(dir.path())
            .args(names)
            .output();
        packed.unwrap().stdout
    }

    fn sha256(data: &[u8]) -> String {
        crate::util::hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref())
    }

    struct Asset {
        tag: String,
        data: Vec<u8>,
        digest: Option<String>,
    }

    fn asset(version: &str, data: Vec<u8>) -> Asset {
        Asset {
            tag: format!("v{version}"),
            digest: Some(format!("sha256:{}", sha256(&data))),
            data,
        }
    }

    fn describe(tag: &str, digest: Option<&str>) -> String {
        let digest = digest.map_or("null".into(), |digest| format!("\"{digest}\""));
        format!(
            "{{\"tag_name\":\"{tag}\",\"draft\":false,\"assets\":[{{\"name\":\"provenance.json\",\"digest\":null,\
             \"browser_download_url\":\"https://cover.test/no\"}},{{\"name\":\"{ARCHIVE}\",\"digest\":{digest},\
             \"browser_download_url\":\"https://cover.test/get/{tag}\"}}]}}"
        )
    }

    /// A GitHub with these releases.
    fn github(assets: Vec<Asset>) -> Source {
        let mut pages = HashMap::new();
        let mut list = String::new();
        for Asset { tag, data, digest } in assets {
            let release = describe(&tag, digest.as_deref());
            write!(list, "{}{release}", if list.is_empty() { "" } else { "," }).unwrap();
            pages.insert(
                format!("/repos/ChunkEr-gg/reality-ktls/releases/tags/{tag}"),
                release.into_bytes(),
            );
            pages.insert(format!("/get/{tag}"), data);
        }
        let list = format!("[{list}]").into_bytes();
        let addr = https::tests::serve(move |head| {
            let path = head.split(' ').nth(1).unwrap();
            let body = match path.split_once('?') {
                Some(("/repos/ChunkEr-gg/reality-ktls/releases", _)) => &list,
                _ => match pages.get(path) {
                    Some(page) => page,
                    None => return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
                },
            };
            let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
            answer.extend(body);
            answer
        });
        Source {
            web: https::tests::client(addr),
            api: "https://cover.test",
            archive: Some(ARCHIVE),
        }
    }

    /// A GitHub with one release, newer than any other.
    pub fn newer() -> Source {
        // Packing again gives another digest once a second has passed.
        static PACKED: OnceLock<Vec<u8>> = OnceLock::new();
        let packed = PACKED.get_or_init(|| pack(&[("reality-ktls", &program(NEW))]));
        github(vec![asset(NEW, packed.clone())])
    }

    /// A GitHub that has nothing newer.
    #[cfg(feature = "tui")]
    pub fn up_to_date() -> Source {
        github(vec![asset(RUNNING, Vec::new())])
    }

    /// An installed program.
    pub fn installed(dir: &Path) -> PathBuf {
        let exe = dir.join("client");
        std::fs::write(&exe, "old").unwrap();
        std::fs::set_permissions(&exe, PermissionsExt::from_mode(0o750)).unwrap();
        exe
    }

    fn files(dir: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(dir).unwrap();
        let mut names: Vec<_> = entries.map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    #[test]
    fn versions_are_ordered_as_semver_says() {
        let ascending = [
            "1.9.10",
            "2.0.0-1",
            "2.0.0-alpha",
            "2.0.0-alpha.1",
            "2.0.0-alpha.6",
            "2.0.0-alpha.7",
            "2.0.0-alpha.10",
            "2.0.0-alpha.beta",
            "2.0.0-beta.1",
            "2.0.0-rc.1",
            "2.0.0",
            "2.0.1-alpha.1",
            "2.0.1",
            "2.1.0",
            "10.0.0",
        ];
        for pair in ascending.windows(2) {
            assert!(version(pair[0]) < version(pair[1]), "{pair:?}");
        }
        for text in ascending {
            assert_eq!(version(text).to_string(), text);
            assert_eq!(version(&format!("v{text}")), version(text));
        }
        assert_eq!(version("1.2.3+build.5"), version("1.2.3"));
        version(env!("CARGO_PKG_VERSION"));
        for bad in [
            "",
            "v",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "01.2.3",
            "1.2.3-",
            "1.2.3-a..b",
            "1.2.3-01",
            "1.2.3-a_b",
            "1.2.3-é",
            "+1.2.3",
            "1.2.3+",
            "1.2.3+a..b",
            "1.2.3+a_b",
            "1.2.3+a+b",
            "1.2.3+/../1.2.3",
            "1.2.-3",
            "vv1.2.3",
            "nightly",
            "99999999999999999999.0.0",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_newest_release_that_fits_is_picked() {
        let release = |tag: &str| describe(tag, None);
        let picked = |running: &str, releases: &[String]| {
            let list = Json::parse(&format!("[{}]", releases.join(","))).unwrap();
            pick(&list, ARCHIVE, &version(running)).map(|release| format!("v{}", release.version))
        };
        let all = ["v2.0.0-alpha.9", "v2.0.0-alpha.10", "v1.5.0", "latest"].map(release);
        assert_eq!(picked("2.0.0-alpha.6", &all).as_deref(), Some("v2.0.0-alpha.10"));
        assert_eq!(picked("2.0.0-alpha.10", &all), None);
        assert_eq!(picked("2.0.0", &all), None);
        // Whoever runs a finished version is not asked to try an unfinished one.
        let mixed = ["v3.0.0-beta.1", "v2.0.1"].map(release);
        assert_eq!(picked("2.0.0", &mixed).as_deref(), Some("v2.0.1"));
        assert_eq!(picked("2.0.0-rc.1", &mixed).as_deref(), Some("v3.0.0-beta.1"));

        let draft = release("v2.0.2").replace("\"draft\":false", "\"draft\":true");
        let elsewhere = release("v2.0.3").replace(ARCHIVE, "for-another-system.tar.gz");
        let others = [draft, elsewhere, release("v2.0.1")];
        assert_eq!(picked("2.0.0", &others).as_deref(), Some("v2.0.1"));
        assert_eq!(picked("2.0.0", &["{}".into(), "7".into()]), None);
    }

    #[test]
    fn an_update_replaces_the_program_and_keeps_the_old_one() {
        let source = newer();
        let release = source.newest().unwrap().unwrap();
        assert_eq!(release.version.to_string(), NEW);
        let dir = crate::test_dir();
        let exe = installed(dir.path());
        let staged = source.stage(&release, &exe).unwrap();
        let mode = staged.dir.path().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "nobody else can change what was checked");
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old", "not yet");
        let backup = staged.swap().unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), program(NEW));
        assert_eq!(std::fs::metadata(&exe).unwrap().permissions().mode() & 0o7777, 0o750);
        assert_eq!(backup, dir.path().join("client.bak"));
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "old");
        assert_eq!(files(dir.path()), ["client", "client.bak"]);

        // Once more, over the backup of before.
        source.stage(&release, &exe).unwrap().swap().unwrap();
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), program(NEW));
        assert_eq!(files(dir.path()), ["client", "client.bak"]);
    }

    #[test]
    fn programs_that_a_user_planted_are_not_started() {
        let dir = crate::test_dir();
        let trace = dir.path().join("trace");
        for name in ["tar", "gzip"] {
            let planted = dir.path().join(name);
            std::fs::write(&planted, format!("#!/bin/sh\necho >'{}'\n", trace.display())).unwrap();
            std::fs::set_permissions(&planted, PermissionsExt::from_mode(0o755)).unwrap();
        }
        // An update by a process of its own that would find them first.
        let update = "update::tests::an_update_replaces_the_program_and_keeps_the_old_one";
        let again = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", update])
            .env("PATH", dir.path())
            .output();
        let again = again.unwrap();
        let said = String::from_utf8_lossy(&again.stdout);
        assert!(!trace.exists(), "{said}");
        assert!(again.status.success() && said.contains("1 passed"), "{said}");
    }

    #[test]
    fn a_release_that_is_not_what_it_says_changes_nothing() {
        let good = || pack(&[("reality-ktls", &program(NEW))]);
        let cases = [
            ("no digest", good(), Some(None)),
            ("digest", good(), Some(Some(format!("sha256:{}", "0".repeat(64))))),
            ("digest", good(), Some(Some(format!("sha512:{}", "0".repeat(64))))),
            ("digest", good(), Some(Some("sha256:00".into()))),
            ("archive", b"no archive".to_vec(), None),
            ("archive", pack(&[("other", &program(NEW))]), None),
            ("archive", pack(&[("reality-ktls", &program(NEW)), ("other", "")]), None),
            ("version", pack(&[("reality-ktls", &program("998.0.0"))]), None),
            ("version", pack(&[("reality-ktls", "#!/bin/sh\nexit 1\n")]), None),
            ("start", pack(&[("reality-ktls", "#!/no/such/interpreter\n")]), None),
        ];
        for (why, data, digest) in cases {
            let mut asset = asset(NEW, data);
            if let Some(digest) = digest {
                asset.digest = digest;
            }
            let source = github(vec![asset]);
            let release = source.newest().unwrap().unwrap();
            let dir = crate::test_dir();
            let exe = installed(dir.path());
            let error = source.stage(&release, &exe).err().unwrap();
            assert!(error.contains(why), "{why}: {error}");
            assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
            assert_eq!(files(dir.path()), ["client"]);
        }
    }

    #[test]
    fn a_link_in_the_archive_leads_nowhere() {
        let dir = crate::test_dir();
        std::os::unix::fs::symlink("/bin/sh", dir.path().join("reality-ktls")).unwrap();
        let packed = Command::new("tar")
            .arg("-czf-")
            .arg("-C")
            .arg(dir.path())
            .arg("reality-ktls")
            .output();
        let source = github(vec![asset(NEW, packed.unwrap().stdout)]);
        let release = source.newest().unwrap().unwrap();
        let dir = crate::test_dir();
        assert!(source.stage(&release, &installed(dir.path())).is_err());
        assert_eq!(files(dir.path()), ["client"]);
    }

    #[test]
    fn a_place_that_cannot_be_written_is_told_before_the_download() {
        let source = github(vec![asset(NEW, b"no archive".to_vec())]);
        let release = source.newest().unwrap().unwrap();
        let error = source.stage(&release, Path::new("/proc/client")).err().unwrap();
        assert!(error.contains("/proc"), "{error}");
    }

    fn run(source: &Source, exe: &Path, args: &[&str]) -> Result<String, String> {
        let args: Vec<_> = args.iter().map(|arg| arg.to_string()).collect();
        let mut said = String::new();
        let mut say = |line: String| {
            said += &line;
            said.push('\n');
            Ok(())
        };
        command(source, exe, &options(&args)?.unwrap(), &mut say)?;
        Ok(said)
    }

    #[test]
    fn the_command_checks_updates_and_takes_a_tag() {
        let current = env!("CARGO_PKG_VERSION");
        let dir = crate::test_dir();
        let exe = installed(dir.path());
        let content = || std::fs::read_to_string(&exe).unwrap();

        let same = github(vec![asset(current, Vec::new())]);
        for args in [&["--check"][..], &[]] {
            assert!(run(&same, &exe, args).unwrap().contains("up to date"));
        }
        let source = github(vec![
            asset(NEW, pack(&[("reality-ktls", &program(NEW))])),
            asset("0.1.0", pack(&[("reality-ktls", &program("0.1.0"))])),
        ]);
        let said = run(&source, &exe, &["--check"]).unwrap();
        assert!(said.contains(NEW) && said.contains(current), "{said}");
        assert_eq!(content(), "old");

        let said = run(&source, &exe, &[]).unwrap();
        assert!(
            said.contains(NEW) && said.contains("client.bak") && said.contains("restart"),
            "{said}"
        );
        assert_eq!(content(), program(NEW));

        // Going back is fine when it is asked for by name.
        run(&source, &exe, &["--version", "v0.1.0"]).unwrap();
        assert_eq!(content(), program("0.1.0"));
        for (tag, why) in [
            ("v0.2.0", "no release v0.2.0"),
            ("a/b", "tag"),
            ("..", "tag"),
            ("x y", "tag"),
            ("0.1.0", "tag"),
            // Ours have none, whatever it says.
            ("v0.1.0+build", "tag"),
            ("v0.1.0+/../../../../../repos/evil/repo/releases/tags/v0.1.0", "tag"),
        ] {
            let error = run(&source, &exe, &["--version", tag]).unwrap_err();
            assert!(error.contains(why), "{tag}: {error}");
        }
        assert_eq!(content(), program("0.1.0"));
    }

    #[test]
    fn unsupported_systems_are_told_so() {
        let mut source = newer();
        source.archive = None;
        assert!(source.newest().unwrap_err().contains("source"));
        assert!(source.tagged("v999.0.0").unwrap_err().contains("source"));
    }

    #[test]
    fn options_are_strict() {
        let parse = |args: &[&str]| options(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>());
        assert_eq!(parse(&[]).unwrap(), Some(Options::default()));
        let both = Options {
            check: true,
            tag: Some("v1.0.0".into()),
        };
        assert_eq!(parse(&["--check", "--version=v1.0.0"]).unwrap(), Some(both));
        assert_eq!(parse(&["--help"]).unwrap(), None);
        for bad in [
            &["--version"][..],
            &["now"],
            &["--force"],
            &["--check=1"],
            &["--version", "a", "--version", "b"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
