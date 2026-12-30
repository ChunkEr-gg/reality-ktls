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
#[cfg(feature = "client")]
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

#[test]
fn a_new_program_that_exits_nonzero_after_printing_version_is_rejected() {
    let crashing = format!("#!/bin/sh\necho 'reality-ktls {NEW}'\nexit 1\n");
    let source = github(vec![asset(NEW, pack(&[("reality-ktls", &crashing)]))]);
    let release = source.newest().unwrap().unwrap();
    let dir = crate::test_dir();
    let err = source.stage(&release, &installed(dir.path())).err().unwrap();
    assert!(err.contains("failed its version check"), "{err}");
    assert_eq!(files(dir.path()), ["client"]);
}
