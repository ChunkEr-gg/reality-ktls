//! Durable file updates shared by setup, service installation and the menu.
use std::fs::{self, File, Metadata, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use tempfile::{NamedTempFile, TempPath};

use super::system::{self, ACCOUNT};
use super::term::Res;

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub fn backup_path(path: &Path) -> PathBuf {
    path.with_added_extension("bak")
}

/// Read the named file itself. Validate the opened descriptor so a
/// replacement between checking the name and opening it cannot block us.
pub(super) fn open_regular(path: &Path) -> std::io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("expected a regular file"));
    }
    Ok(file)
}

/// Compare a snapshot or an original file to the already open descriptor.
/// Positional reads leave the descriptor usable for repeated checks under
/// the same lock. In particular, never re-open the name to check its bytes.
fn matches_bytes(file: &File, mut expected: impl BufRead) -> std::io::Result<bool> {
    let mut buf = [0; 16 * 1024];
    let mut offset = 0;
    loop {
        let bytes = expected.fill_buf()?;
        if bytes.is_empty() {
            return Ok(file.read_at(&mut buf[..1], offset)? == 0);
        }
        let len = bytes.len().min(buf.len());
        let n = file.read_at(&mut buf[..len], offset)?;
        if n == 0 || buf[..n] != bytes[..n] {
            return Ok(false);
        }
        expected.consume(n);
        offset += n as u64;
    }
}

/// An original may be a link (a certbot lineage or /proc/self/exe). The
/// installed copy must be a file in its own right.
pub(super) fn same_copy(original: &Path, installed: &Path) -> std::io::Result<bool> {
    let copy = open_regular(installed)?;
    let source = crate::config::open_file(original)?;
    let (a, b) = (source.metadata()?, copy.metadata()?);
    if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
        return Ok(true);
    }
    if a.len() != b.len() {
        return Ok(false);
    }
    matches_bytes(&copy, BufReader::new(source))
}

pub(super) fn read_draft(path: &Path) -> Res<String> {
    open_regular(path)
        .and_then(crate::config::config_text)
        .map_err(|e| format!("reading edited draft {}: {e}", path.display()))
}

/// fsyncs `path`'s directory, so a rename into it survives a crash. Best
/// effort where it cannot be done: a directory this user may write but not
/// read (no fd to sync), or a filesystem that cannot sync one (EINVAL). A
/// sync that is attempted and fails (EIO) is an error.
fn sync_dir(path: &Path) -> std::io::Result<()> {
    let dir = parent(path);
    let Ok(d) = std::fs::File::open(dir) else {
        return Ok(());
    };
    match d.sync_all() {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        r => r,
    }
}

/// Finish the replacement on the destination filesystem before publishing
/// it. Set the final permissions after writing, then close the file so even
/// an executable is immediately usable after the rename.
pub(super) fn stage_file(
    path: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Res<TempPath> {
    let show = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut tmp = NamedTempFile::new_in(parent(path)).map_err(show)?;
    let file = tmp.as_file_mut();
    write(file).map_err(show)?;
    file.set_permissions(Permissions::from_mode(mode)).map_err(show)?;
    file.sync_all().map_err(show)?;
    Ok(tmp.into_temp_path())
}

fn stage(path: &Path, bytes: &[u8], original: Option<&Metadata>, mode: u32) -> Res<TempPath> {
    stage_file(path, mode, |file| {
        file.write_all(bytes)?;
        if let Some(meta) = original {
            let current = file.metadata()?;
            if (meta.uid(), meta.gid()) != (current.uid(), current.gid()) {
                fchown(file, Some(meta.uid()), Some(meta.gid()))?;
            }
        } else if system::is_root()
            && let Some(gid) = system::group_id(ACCOUNT)
        {
            fchown(file, None, Some(gid))?;
        }
        Ok(())
    })
}

pub(super) fn publish(tmp: TempPath, dest: &Path) -> Res<()> {
    tmp.persist(dest)
        .map_err(|e| format!("{}: {}", dest.display(), e.error))?;
    sync_dir(dest).map_err(|e| format!("{} was replaced but syncing its directory failed: {e}", dest.display()))
}

fn write_snapshot(meta: &Metadata, bytes: &[u8], backup: &Path) -> Res<()> {
    // A backup name can itself be a symlink. Always replace its directory entry.
    publish(stage(backup, bytes, Some(meta), meta.mode() & 0o640)?, backup)
}

pub fn install(path: &Path, previous: Option<&[u8]>, text: &str) -> Res<()> {
    crate::config::check_config_size(text)?;
    if let Some(before) = previous {
        return replace(path, Previous::Setup(before), text).map(drop);
    }
    let dir = parent(path);
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        system::give_group(dir, ACCOUNT)?;
        fs::set_permissions(dir, Permissions::from_mode(0o750)).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    // Another setup may have finished while this wizard was asking questions.
    stage(path, text.as_bytes(), None, 0o640)?
        .persist_noclobber(path)
        .map_err(|e| format!("{}: {}", path.display(), e.error))?;
    sync_dir(path).map_err(|e| format!("{} was created but syncing its directory failed: {e}", path.display()))
}

pub fn edit(path: &Path, before: &str, text: &str) -> Res<PathBuf> {
    crate::config::check_config_size(text)?;
    replace(path, Previous::Edit(before), text)
}

enum Previous<'a> {
    // Setup replaces the directory entry even for linked or non-UTF8 configs.
    Setup(&'a [u8]),
    // Edits follow the symlink, keep ownership and mode, and protect stronger backups.
    Edit(&'a str),
}

/// The descriptor can be inherited between fork and exec. Explicitly unlock
/// the shared file description even if a child still holds a duplicate.
struct ConfigLock(File);

impl ConfigLock {
    fn acquire(path: &Path, writable: bool) -> Res<Self> {
        let file = File::options()
            .read(true)
            .write(writable)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|e| format!("not saved: {}: {e}", path.display()))?;
        file.try_lock()
            .map_err(|e| format!("not saved: cannot lock {}: {e}", path.display()))?;
        Ok(Self(file))
    }
}

impl Drop for ConfigLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// A repair may start or end with a config that fails validation. Read just
/// the file references from each TOML document so even a missing credential
/// or a bad user entry cannot make an existing key look like a stale backup.
fn referenced_files(path: &Path, text: &str) -> Vec<PathBuf> {
    // Most inline-key configurations reference no files. Quoted TOML
    // keys can use escapes, so skip the parse only in the unambiguous case.
    if !text.contains('\\')
        && !["private_key_file", "ktls", "log_file"]
            .iter()
            .any(|k| text.contains(k))
    {
        return Vec::new();
    }
    let Ok(doc) = toml::de::DeTable::parse(text) else {
        return Vec::new();
    };
    let field = |section: &str, key: &str| doc.get_ref().get(section)?.get_ref().get(key);
    [
        doc.get_ref().get("log_file"),
        field("reality", "private_key_file"),
        field("ktls", "cert"),
        field("ktls", "key"),
    ]
    .into_iter()
    .flatten()
    .filter_map(|entry| entry.get_ref().as_str())
    .map(|name| parent(path).join(name))
    .collect()
}

fn replace(path: &Path, previous: Previous<'_>, text: &str) -> Res<PathBuf> {
    let conflict = || {
        format!(
            "not saved: {} changed since it was read; read it again and redo the change",
            path.display()
        )
    };
    let show = |e: std::io::Error| format!("not saved: {}: {e}", path.display());
    // Hold the old inode through rename and directory sync. A delayed writer
    // may have opened that inode before a rename, so check the path as well.
    let lock = ConfigLock::acquire(path, matches!(previous, Previous::Edit(_)))?;
    let meta = lock.0.metadata().map_err(show)?;
    if !meta.is_file() {
        return Err(format!("{}: expected a regular config file", path.display()));
    }
    let expected = match previous {
        Previous::Setup(b) => b,
        Previous::Edit(s) => s.as_bytes(),
    };
    let target = fs::canonicalize(path).map_err(show)?;
    let version = |m: &Metadata| {
        (
            m.dev(),
            m.ino(),
            m.uid(),
            m.gid(),
            m.mode(),
            m.len(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    let verify = || {
        // Check the name last. A different writer may have replaced it or
        // changed a block already read during a long comparison.
        if meta.len() != expected.len() as u64
            || !matches_bytes(&lock.0, expected).map_err(show)?
            || fs::canonicalize(path).map_err(show)? != target
            || version(&fs::metadata(path).map_err(show)?) != version(&meta)
        {
            return Err(conflict());
        }
        Ok(())
    };
    verify()?;
    let mut protected = referenced_files(path, text);
    if let Ok(old) = std::str::from_utf8(expected) {
        protected.extend(referenced_files(path, old));
    }
    let (dest, backup, owner, mode) = match previous {
        Previous::Setup(_) => (path, backup_path(path), None, 0o640),
        Previous::Edit(before) => (
            target.as_path(),
            editor_backup(path, before, &meta, &protected)?,
            Some(&meta),
            meta.mode() & 0o777,
        ),
    };
    let tmp = stage(dest, text.as_bytes(), owner, mode).map_err(|e| format!("{e}; nothing was changed"))?;
    verify()?;
    if protected_backup(&backup, &meta, &protected)? {
        return Err(format!(
            "not saved: {} points to the live configuration or a file it uses",
            backup.display()
        ));
    }
    write_snapshot(&meta, expected, &backup)?;
    verify()?;
    publish(tmp, dest)?;
    Ok(backup)
}

/// A config link can reach the active file through the backup name itself.
/// Comparing the resolved file identities catches intermediate links too.
fn protected_backup(backup: &Path, config: &Metadata, files: &[PathBuf]) -> Res<bool> {
    // A proposed log or credential might not exist yet. Compare directory
    // entries too, including relative names and linked parent directories.
    if files.iter().any(|path| {
        path == backup
            || (path.file_name() == backup.file_name()
                && parent(path)
                    .canonicalize()
                    .is_ok_and(|dir| parent(backup).canonicalize().is_ok_and(|other| other == dir)))
    }) {
        return Ok(true);
    }
    match fs::metadata(backup) {
        Ok(other) if other.is_file() => {
            let same = |m: &Metadata| (m.dev(), m.ino()) == (other.dev(), other.ino());
            Ok(same(config) || files.iter().any(|path| path.metadata().as_ref().is_ok_and(same)))
        }
        Ok(_) => Err(format!("{}: expected a regular backup file", backup.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", backup.display())),
    }
}

/// Prefer the usual recovery files, but never evict a stronger configuration
/// from either one. Overflow snapshots are separate for each weaker tier.
fn editor_backup(path: &Path, previous: &str, meta: &Metadata, files: &[PathBuf]) -> Res<PathBuf> {
    let tier = config_tier(path, previous);
    let available = |candidate: &Path| -> Res<bool> {
        Ok(!protected_backup(candidate, meta, files)?
            && snapshot_tier(path, candidate)?.is_none_or(|saved| saved <= tier))
    };
    for backup in [backup_path(path), path.with_added_extension("previous")] {
        if available(&backup)? {
            return Ok(backup);
        }
    }
    let suffix = match tier {
        0 => "draft",
        1 => "incomplete",
        2 => "activated",
        _ => "bak",
    };
    let overflow = path.with_added_extension(suffix);
    // The standalone tier already tried .bak above.
    if tier < 3 && available(&overflow)? {
        return Ok(overflow);
    }
    for index in 1_u64.. {
        let candidate = overflow.with_added_extension(index.to_string());
        // Installing a certificate can make an old snapshot usable without
        // changing its bytes. Recheck every destination, including numbered ones.
        if available(&candidate)? {
            return Ok(candidate);
        }
    }
    Err(format!("no available recovery path for {}", path.display()))
}

fn snapshot_tier(config_path: &Path, backup: &Path) -> Res<Option<u8>> {
    let error = |e: std::io::Error| format!("{}: {e}", backup.display());
    let bytes = match crate::config::open_file(backup).and_then(crate::config::config_bytes) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(e)),
    };
    Ok(Some(
        std::str::from_utf8(&bytes).map_or(0, |text| config_tier(config_path, text)),
    ))
}

pub(super) fn config_tier(path: &Path, text: &str) -> u8 {
    let Ok(c) = crate::config::parse_at(text, path, None) else {
        return 0;
    };
    let standalone = crate::config::check_monitor_bind(&c).is_ok();
    if crate::server::preflight(&c).is_err() {
        return 1;
    }
    if standalone { 3 } else { 2 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_oversized_draft_or_backup_cannot_replace_the_live_config() {
        let dir = crate::test_dir();
        let path = dir.path().join("config.toml");
        fs::write(&path, "old").unwrap();
        let backup = backup_path(&path);
        let size = (64 << 20) + 1;
        File::create(&backup).unwrap().set_len(size).unwrap();
        assert!(read_draft(&backup).unwrap_err().contains("64 MiB"));
        assert!(edit(&path, "old", "new").unwrap_err().contains("64 MiB"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        assert_eq!(fs::metadata(&backup).unwrap().len(), size);
    }

    #[test]
    fn a_snapshot_cannot_replace_an_existing_or_proposed_credential() {
        let dir = crate::test_dir();
        let path = dir.path().join("config.toml");
        let key = backup_path(&path);
        let cert = path.with_added_extension("previous");
        fs::write(&key, "first credential").unwrap();
        fs::write(&cert, "second credential").unwrap();
        std::os::unix::fs::symlink("config.toml.bak", dir.path().join("key")).unwrap();
        let old = "[reality]\nprivate_key_file = 'key'\n";
        let new = "[ktls]\ncert = 'config.toml.previous'\nkey = 'secret'\n";
        fs::write(&path, old).unwrap();
        assert!(install(&path, Some(old.as_bytes()), new).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), old);
        let snapshot = edit(&path, old, new).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), new);
        assert_eq!(fs::read_to_string(snapshot).unwrap(), old);
        assert_eq!(fs::read_to_string(&key).unwrap(), "first credential");
        assert_eq!(fs::read_to_string(&cert).unwrap(), "second credential");
    }

    #[test]
    fn a_proposed_log_keeps_its_name_even_before_the_first_start() {
        let dir = crate::test_dir();
        let path = dir.path().join("config.toml");
        std::os::unix::fs::symlink(".", dir.path().join("alias")).unwrap();
        fs::write(&path, "old").unwrap();
        let proposed = r#""log\u005ffile" = "alias/config.toml.bak""#;
        let backup = edit(&path, "old", proposed).unwrap();
        assert_eq!(backup, path.with_added_extension("previous"));
        assert_eq!(fs::read_to_string(backup).unwrap(), "old");
        assert!(!backup_path(&path).exists());
    }

    #[test]
    fn a_partial_staging_failure_leaves_the_installed_file_alone() {
        let dir = crate::test_dir();
        let path = dir.path().join("installed");
        fs::write(&path, "previous").unwrap();
        let error = stage_file(&path, 0o755, |file| {
            file.write_all(b"incomplete")?;
            assert_eq!(file.metadata()?.mode() & 0o077, 0);
            Err(std::io::Error::other("interrupted copy"))
        })
        .unwrap_err();
        assert!(error.contains("interrupted copy"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "previous");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn setup_cannot_overwrite_an_intervening_change_or_creation() {
        let dir = crate::test_dir();
        let path = dir.path().join("config.toml");
        fs::write(&path, "new").unwrap();
        assert!(install(&path, None, "other").is_err());
        assert!(
            install(&path, Some(b"old"), "other")
                .unwrap_err()
                .contains("changed since it was read")
        );
        assert!(
            edit(&path, "old", "other")
                .unwrap_err()
                .contains("changed since it was read")
        );
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn setup_replaces_a_link_and_preserves_non_utf8_bytes() {
        let dir = crate::test_dir();
        let path = dir.path().join("config.toml");
        let original = dir.path().join("original.toml");
        fs::write(&original, [0xff, 0]).unwrap();
        std::os::unix::fs::symlink(&original, &path).unwrap();
        install(&path, Some(&[0xff, 0]), "new").unwrap();
        assert!(!path.is_symlink());
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), [0xff, 0]);
        assert_eq!(fs::read(original).unwrap(), [0xff, 0]);
    }

    #[test]
    fn recovery_files_cannot_replace_a_link_in_the_config_path() {
        use std::os::unix::fs::symlink;
        let dir = crate::test_dir();
        let path = dir.path().join("config.toml");
        let live = dir.path().join("active.toml");
        let backup = backup_path(&path);
        fs::write(&live, "old").unwrap();
        symlink("active.toml", &backup).unwrap();
        symlink("config.toml.bak", &path).unwrap();

        // Setup promises a specific backup name. A conflict must fail
        // before publishing anything, preserving both links.
        assert!(install(&path, Some(b"old"), "new").is_err());
        assert_eq!(fs::read_link(&backup).unwrap(), Path::new("active.toml"));
        assert_eq!(fs::read_link(&path).unwrap(), Path::new("config.toml.bak"));
        assert_eq!(fs::read(&live).unwrap(), b"old");

        // An edit can use a different recovery name and follow both links.
        let saved = edit(&path, "old", "updated").unwrap();
        assert_eq!(saved, path.with_added_extension("previous"));
        assert_eq!(fs::read(&saved).unwrap(), b"old");
        assert_eq!(fs::read(&live).unwrap(), b"updated");
        assert_eq!(fs::canonicalize(&path).unwrap(), live);
        assert!(backup.is_symlink());
    }

    #[test]
    fn repeated_comparisons_keep_the_locked_file_and_its_position() {
        use std::io::{Seek, SeekFrom};
        let dir = crate::test_dir();
        let path = dir.path().join("config.toml");
        let mut expected = vec![42; 32_769];
        fs::write(&path, &expected).unwrap();
        let mut lock = ConfigLock::acquire(&path, true).unwrap();
        lock.0.seek(SeekFrom::Start(17)).unwrap();
        fs::rename(&path, dir.path().join("old")).unwrap();
        fs::write(&path, "replacement").unwrap();
        for _ in 0..2 {
            assert!(matches_bytes(&lock.0, &expected[..]).unwrap());
            assert!(!matches_bytes(&lock.0, &expected[..32_768]).unwrap());
            assert!(!matches_bytes(&lock.0, &b"replacement"[..]).unwrap());
            assert_eq!(lock.0.stream_position().unwrap(), 17);
        }
        expected.push(0);
        assert!(!matches_bytes(&lock.0, &expected[..]).unwrap());
        expected.pop();
        *expected.last_mut().unwrap() += 1;
        assert!(!matches_bytes(&lock.0, &expected[..]).unwrap());
    }

    #[test]
    fn comparisons_follow_only_the_original_link() {
        use std::os::unix::fs::symlink;
        let dir = crate::test_dir();
        let path = dir.path().join("current");
        let link = dir.path().join("link");
        let copy = dir.path().join("copy");
        fs::write(&path, "pair").unwrap();
        fs::write(&copy, "pair").unwrap();
        symlink(&path, &link).unwrap();
        assert!(same_copy(&link, &copy).unwrap());
        assert!(same_copy(&copy, &link).is_err());
        fs::remove_file(&path).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        assert!(same_copy(&link, &copy).is_err());
        assert!(same_copy(&copy, &path).is_err());
    }

    #[test]
    fn locks_cover_both_setup_and_scripted_edits() {
        let dir = crate::test_dir();
        let path = dir.path().join("config.toml");
        fs::write(&path, "old").unwrap();
        let lock = ConfigLock::acquire(&path, false).unwrap();
        assert!(edit(&path, "old", "updated").is_err());
        assert!(install(&path, Some(b"old"), "new").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(!backup_path(&path).exists());
        // As with a concurrent fork, a duplicate can outlive the lock holder.
        let inherited = lock.0.try_clone().unwrap();
        drop(lock);
        edit(&path, "old", "updated").unwrap();
        drop(inherited);
    }

    #[test]
    fn a_backup_keeps_the_configs_mode() {
        let temp = crate::test_dir();
        let dir = temp.path();
        let path = dir.join("c.toml");
        std::fs::write(&path, "new").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(backup_path(&path), "stale").unwrap();
        std::fs::set_permissions(backup_path(&path), std::fs::Permissions::from_mode(0o644)).unwrap();
        write_snapshot(&path.metadata().unwrap(), b"old", &backup_path(&path)).unwrap();
        let bak = backup_path(&path);
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "old");
        assert_eq!(std::fs::metadata(&bak).unwrap().permissions().mode() & 0o777, 0o640);

        // Replace a symlink at the backup name without modifying its target.
        let original = dir.join("original.toml");
        std::fs::write(&original, "keep me").unwrap();
        std::fs::remove_file(&bak).unwrap();
        std::os::unix::fs::symlink(&original, &bak).unwrap();
        write_snapshot(&path.metadata().unwrap(), b"older", &backup_path(&path)).unwrap();
        assert_eq!(std::fs::read_to_string(&original).unwrap(), "keep me");
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "older");
        assert!(!std::fs::symlink_metadata(&bak).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 3, "no temporary file left");

        // A directory we cannot add to: nothing is saved without a backup,
        // and the old `.bak` is left alone. (Root ignores the mode.)
        if !system::is_root() {
            let before = std::fs::read_to_string(&path).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let r = edit(&path, &before, "saved");
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(r.unwrap_err().contains("nothing was changed"));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
            assert_eq!(std::fs::read_to_string(&bak).unwrap(), "older");
            assert_eq!(std::fs::read_to_string(&original).unwrap(), "keep me");
        }
    }

    #[test]
    fn a_new_config_is_private_and_an_old_one_is_backed_up() {
        let temp = crate::test_dir();
        let dir = temp.path();
        let path = dir.join("sub/config.toml");
        install(&path, None, "a = 1\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        edit(&path, "a = 1\n", "a = 2\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a = 2\n");
        assert_eq!(std::fs::read_to_string(backup_path(&path)).unwrap(), "a = 1\n");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode kept");
    }
}
