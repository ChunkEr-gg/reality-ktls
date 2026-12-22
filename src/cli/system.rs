//! The host side of setup and the menu: systemd, files and permissions.

use std::ffi::CString;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::term::Res;

pub const SERVICE: &str = "reality-ktls";
pub const ACCOUNT: &str = "reality-ktls";
pub const UNIT_PATH: &str = "/etc/systemd/system/reality-ktls.service";
pub const BIN_PATH: &str = "/usr/local/bin/reality-ktls";
pub const DEFAULT_CONFIG: &str = "/etc/reality-ktls/config.toml";
const UNIT: &str = include_str!("../../deploy/reality-ktls.service");
const MODULES_LOAD: &str = "/etc/modules-load.d/reality-ktls.conf";
pub const SYSCTL_PATH: &str = "/etc/sysctl.d/90-reality-ktls.conf";
const SYSCTL: &str = include_str!("../../deploy/sysctl.conf");

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Whether `cmd` is an executable file on PATH.
pub fn have(cmd: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p).any(|d| {
            let full = d.join(cmd);
            full.is_file()
                && cstr(&full).is_ok_and(|c| {
                    // SAFETY: `c` is a valid NUL-terminated path string.
                    unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 }
                })
        })
    })
}

/// Runs a command to completion and returns its stdout; stderr becomes the
/// error.
pub fn run(cmd: &str, args: &[&str]) -> Res<String> {
    let out = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        Err(if err.is_empty() {
            format!("{cmd} {}: {}", args.join(" "), out.status)
        } else {
            err
        })
    }
}

/// Runs a command on this terminal. Ctrl+C stops the command and returns to
/// the caller instead of ending it too.
pub fn run_foreground(cmd: &str, args: &[&str]) -> Res<()> {
    foreground_status(cmd, args).map(drop)
}

pub fn run_foreground_checked(cmd: &str, args: &[&str]) -> Res<()> {
    let status = foreground_status(cmd, args)?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{cmd}: {status}"))
    }
}

fn foreground_status(cmd: &str, args: &[&str]) -> Res<std::process::ExitStatus> {
    // SAFETY: changing a signal disposition; restored below.
    let old = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    let mut c = Command::new(cmd);
    c.args(args);
    // SAFETY: only async-signal-safe calls between fork and exec. An ignored
    // signal stays ignored across exec, so the child gets the default back.
    unsafe {
        c.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
    let r = c.status();
    // SAFETY: restores the disposition saved above.
    unsafe { libc::signal(libc::SIGINT, old) };
    r.map_err(|e| format!("{cmd}: {e}"))
}

pub struct Status {
    /// active, inactive, failed, activating, ...
    pub active: String,
    /// enabled, disabled, or empty when the unit is not installed.
    pub enabled: String,
    pub since: String,
}

/// The service's state, or `None` without systemd.
pub fn status() -> Option<Status> {
    if !have("systemctl") || !Path::new("/run/systemd/system").exists() {
        return None;
    }
    let out = Command::new("systemctl")
        .args(["show", SERVICE, "-p", "ActiveState,UnitFileState,ActiveEnterTimestamp"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix('=')))
            .unwrap_or_default()
            .to_owned()
    };
    Some(Status {
        active: get("ActiveState"),
        enabled: get("UnitFileState"),
        since: get("ActiveEnterTimestamp"),
    })
}

pub fn systemctl(args: &[&str]) -> Res<()> {
    run("systemctl", args).map(drop)
}

/// The shipped unit, pointed at `bin` and `config`.
pub fn unit_text(bin: &Path, config: &Path) -> String {
    UNIT.replace(BIN_PATH, &unit_word(bin))
        .replace(DEFAULT_CONFIG, &unit_word(config))
}

/// `p` as one word of a systemd command line: `%` and `$` would expand as
/// specifiers and variables, and whitespace or quotes would split the word,
/// so those are escaped, and the word quoted when it needs to be.
fn unit_word(p: &Path) -> String {
    let s = p.display().to_string().replace('%', "%%").replace('$', "$$");
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@:,=%$".contains(c);
    if s.chars().all(plain) {
        return s;
    }
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[derive(Default)]
pub struct ServicePathMask {
    home: bool,
    tmp: bool,
    bind_destinations: Vec<std::path::PathBuf>,
}

impl ServicePathMask {
    pub fn effective() -> Self {
        let properties = run(
            "systemctl",
            &[
                "show",
                SERVICE,
                "--property=ProtectHome,PrivateTmp,BindPaths,BindReadOnlyPaths",
            ],
        )
        .unwrap_or_default();
        Self::from_properties(&properties)
    }

    fn from_properties(properties: &str) -> Self {
        let bind_destinations = properties
            .lines()
            .filter_map(|line| {
                line.strip_prefix("BindPaths=")
                    .or_else(|| line.strip_prefix("BindReadOnlyPaths="))
            })
            .flat_map(str::split_whitespace)
            .filter_map(|entry| {
                let entry = entry.trim_start_matches('-');
                let entry = entry
                    .strip_suffix(":rbind")
                    .or_else(|| entry.strip_suffix(":norbind"))
                    .unwrap_or(entry);
                let destination = entry.split_once(':').map_or(entry, |(_, destination)| destination);
                let path = Path::new(destination);
                path.is_absolute().then(|| path.to_path_buf())
            })
            .collect();
        Self {
            bind_destinations,
            home: properties
                .lines()
                .any(|line| line == "ProtectHome=yes" || line == "ProtectHome=tmpfs"),
            tmp: properties
                .lines()
                .any(|line| line == "PrivateTmp=yes" || line == "PrivateTmp=disconnected"),
        }
    }

    pub fn hides(&self, path: &Path) -> bool {
        if !self.home && !self.tmp {
            return false;
        }
        let exposed = |path: &Path| {
            self.bind_destinations
                .iter()
                .any(|destination| path.starts_with(destination))
        };
        let hidden = |path: &Path| {
            (self.home && ["/home", "/root", "/run/user"].iter().any(|p| path.starts_with(p)))
                || (self.tmp && ["/tmp", "/var/tmp"].iter().any(|p| path.starts_with(p)))
        };
        // Check symlink target before trusting an exposed prefix so a link
        // inside a bind-mounted directory pointing into a hidden path is caught.
        if let Ok(resolved) = std::fs::canonicalize(path)
            && hidden(&resolved)
            && !exposed(&resolved)
        {
            return true;
        }
        if exposed(path) {
            return false;
        }
        path.ancestors().any(|p| {
            (hidden(p) && !exposed(p))
                || std::fs::canonicalize(p).is_ok_and(|resolved| hidden(&resolved) && !exposed(&resolved))
        })
    }
}

fn cstr(p: &Path) -> Res<CString> {
    CString::new(p.as_os_str().as_encoded_bytes()).map_err(|_| format!("{}: bad path", p.display()))
}

/// The uid and primary gid of the user `name` (thread-safe via `getpwnam_r`).
pub fn user_ids(name: &str) -> Option<(libc::uid_t, libc::gid_t)> {
    let n = CString::new(name).ok()?;
    let mut size = 1024usize;
    for _ in 0..8 {
        let mut buf = vec![0u8; size];
        // SAFETY: `passwd` is plain C data zero-initialized before `getpwnam_r`.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `n`, `pwd`, `buf`, and `result` are valid pointers for `getpwnam_r`.
        let rc = unsafe {
            libc::getpwnam_r(
                n.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 {
            return (!result.is_null()).then_some((pwd.pw_uid, pwd.pw_gid));
        }
        if rc != libc::ERANGE {
            return None;
        }
        size = size.saturating_mul(2);
    }
    None
}

/// Whether the user `name` can read every one of `files`, as the kernel
/// decides it (directory search, ACLs and modes included): `test -r` run as
/// that user with its supplementary groups, as systemd's `User=` runs it.
/// As anyone but root it can only check its own user; false otherwise, or if
/// the check cannot run.
pub fn readable_by(name: &str, files: &[&Path]) -> bool {
    let Some((uid, gid)) = user_ids(name) else { return false };
    let groups = if is_root() {
        let Some(g) = CString::new(name).ok().and_then(|n| group_list(&n, gid)) else {
            return false;
        };
        Some(g)
    } else {
        // SAFETY: getuid has no preconditions.
        if uid != unsafe { libc::getuid() } {
            return false;
        }
        None
    };
    let test_bin = ["/usr/bin/test", "/bin/test"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("test");
    for f in files {
        let mut c = Command::new(test_bin);
        c.arg("-r").arg(f);
        if let Some(groups) = groups.clone() {
            // SAFETY: only async-signal-safe syscalls between fork and exec; the
            // group list was built before the fork.
            unsafe {
                c.pre_exec(move || {
                    if libc::setgroups(groups.len(), groups.as_ptr()) != 0
                        || libc::setgid(gid) != 0
                        || libc::setuid(uid) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let ok = c
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return false;
        }
    }
    true
}

/// The groups `name` belongs to (primary `gid` included), as initgroups
/// would set them.
fn group_list(name: &CString, gid: libc::gid_t) -> Option<Vec<libc::gid_t>> {
    let mut n: libc::c_int = 32;
    for _ in 0..8 {
        let mut v: Vec<libc::gid_t> = vec![0; n as usize];
        let mut m = n;
        // SAFETY: `v` has room for `m` entries; getgrouplist writes at most
        // that many and sets `m` to the count (or the size it needs).
        if unsafe { libc::getgrouplist(name.as_ptr(), gid, v.as_mut_ptr(), &mut m) } >= 0 {
            v.truncate(m as usize);
            return Some(v);
        }
        n = m.max(n * 2);
    }
    None
}

pub fn group_id(name: &str) -> Option<libc::gid_t> {
    let n = CString::new(name).ok()?;
    let mut size = 1024usize;
    for _ in 0..8 {
        let mut buf = vec![0u8; size];
        // SAFETY: `group` is plain C data zero-initialized before `getgrnam_r`.
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: `n`, `grp`, `buf`, and `result` are valid pointers for `getgrnam_r`.
        let rc = unsafe {
            libc::getgrnam_r(
                n.as_ptr(),
                &mut grp,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 {
            return (!result.is_null()).then_some(grp.gr_gid);
        }
        if rc != libc::ERANGE {
            return None;
        }
        size = size.saturating_mul(2);
    }
    None
}

/// `chgrp group path`, the owner unchanged (only as root; a no-op otherwise).
pub fn give_group(path: &Path, group: &str) -> Res<()> {
    let (true, Some(gid)) = (is_root(), group_id(group)) else {
        return Ok(());
    };
    let p = cstr(path)?;
    // SAFETY: a valid C string; chown does not keep the pointer.
    if unsafe { libc::chown(p.as_ptr(), libc::uid_t::MAX, gid) } != 0 {
        return Err(format!("chown {}: {}", path.display(), std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Writes the config: a new file is created 0640 (directory 0750); an
/// existing one is backed up to `.bak` first and rewritten in place, so its
/// owner and mode stay as they were. Nothing is changed unless the backup
/// was made: it is a new file renamed into place, so the directory must let
/// us add one.
pub fn write_config(path: &Path, text: &str) -> Res<()> {
    write_config_with_backup(path, text, &backup_path(path))
}

pub fn write_config_with_backup(path: &Path, text: &str, backup: &Path) -> Res<()> {
    let show = |e: std::io::Error| format!("{}: {e}", path.display());
    if path.exists() {
        if !dir_writable(path) {
            return Err(format!(
                "{}: its directory does not let this user add the backup; nothing was changed",
                path.display()
            ));
        }
        // Rewritten in place, which keeps the file's owner, group and mode,
        // after a backup that is on disk first. A write that fails part-way
        // (ENOSPC) puts the old contents back rather than leave a cut-off
        // config, and so the private key, behind.
        let old = std::fs::read_to_string(path).map_err(show)?;
        write_snapshot(path, &old, backup)?;
        let mut f = std::fs::OpenOptions::new().write(true).open(path).map_err(show)?;
        return match rewrite(&mut f, text) {
            Ok(()) => Ok(()),
            Err(e) => {
                let back = rewrite(&mut f, &old).is_ok();
                Err(format!(
                    "{}: {e}; {}",
                    path.display(),
                    if back {
                        "the previous contents were put back".to_owned()
                    } else {
                        format!("the previous version is in {}", backup.display())
                    }
                ))
            }
        };
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty() && !d.exists()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750));
        give_group(dir, ACCOUNT)?;
    }
    // Create 0600 first so group-read is never exposed to root's default group
    // before `give_group` assigns the service group.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(show)?;
    f.write_all(text.as_bytes()).map_err(show)?;
    f.sync_all().map_err(show)?;
    give_group(path, ACCOUNT)?;
    // The umask may have taken the group bit; the service group must read it.
    f.set_permissions(std::fs::Permissions::from_mode(0o640))
        .map_err(show)?;
    sync_dir(path).map_err(show)
}

/// Replaces `f`'s contents with `text` and waits for the disk.
fn rewrite(f: &mut std::fs::File, text: &str) -> std::io::Result<()> {
    use std::io::Seek;
    f.set_len(0)?;
    f.rewind()?;
    f.write_all(text.as_bytes())?;
    f.sync_all()
}

/// fsyncs `path`'s directory, so a rename into it survives a crash. Best
/// effort where it cannot be done: a directory this user may write but not
/// read (no fd to sync), or a filesystem that cannot sync one (EINVAL). A
/// sync that is attempted and fails (EIO) is an error.
fn sync_dir(path: &Path) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let Ok(d) = std::fs::File::open(dir) else {
        return Ok(());
    };
    match d.sync_all() {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        r => r,
    }
}

/// Whether we may add files next to `path`.
fn dir_writable(path: &Path) -> bool {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // SAFETY: a valid C string; access does not keep the pointer.
    cstr(dir).is_ok_and(|d| unsafe { libc::access(d.as_ptr(), libc::W_OK | libc::X_OK) } == 0)
}

/// Writes `text` to `path`'s backup with `path`'s permissions (a config may
/// hold a private key). The backup is a new file renamed into place, so
/// whatever `.bak` was (a symlink setup's Replace moved there, a hard link)
/// is replaced, never written through.
pub fn write_snapshot(path: &Path, text: &str, bak: &Path) -> Res<()> {
    let mut tmp = bak.as_os_str().to_owned();
    tmp.push(format!(
        ".tmp-{}-{}",
        std::process::id(),
        crate::util::hex(&crate::util::random_bytes::<4>())
    ));
    let tmp = PathBuf::from(tmp);
    let show = |e: std::io::Error| format!("{}: {e}", bak.display());
    // Never make a config backup world-readable or executable even if the
    // original config had looser permissions.
    let mode = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .permissions()
        .mode()
        & 0o640;
    let created = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode & 0o600)
        .open(&tmp);
    let mut f = created.map_err(show)?;
    let written = (|| {
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, bak)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(show)?;
    // The live file is rewritten next; the backup must be durable first.
    sync_dir(bak).map_err(show)
}

pub fn backup_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".bak");
    PathBuf::from(s)
}

/// Creates the service account when it is missing; true when created.
pub fn ensure_account() -> Res<bool> {
    let has_user = user_ids(ACCOUNT).is_some();
    let has_group = group_id(ACCOUNT).is_some();
    if has_user && has_group {
        return Ok(false);
    }
    if !has_group && has_user {
        run("groupadd", &["--system", ACCOUNT])?;
        return Ok(true);
    }
    let nologin = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/bin/false");
    let mut args = vec!["--system", "--no-create-home", "--shell", nologin];
    if has_group {
        args.extend(["--gid", ACCOUNT]);
    } else {
        args.push("--user-group");
    }
    args.push(ACCOUNT);
    run("useradd", &args)?;
    Ok(true)
}

/// Copies this executable to `BIN_PATH` unless it already is that file.
/// Returns where the service will run it from. A dedicated copy kept for the
/// certbot hook is updated too, so renewals check with the same build. Both
/// copies are staged before either is put in place, so a hook copy that
/// cannot be written leaves the service binary untouched.
pub fn install_binary() -> Res<PathBuf> {
    let me = std::env::current_exe().map_err(|e| format!("current executable: {e}"))?;
    let target = PathBuf::from(BIN_PATH);
    // Replace a symlink at BIN_PATH rather than leaving the service pointing into
    // a transient or user-owned build directory.
    let target_is_link = std::fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink());
    let same = !target_is_link
        && std::fs::canonicalize(&target).is_ok_and(|t| std::fs::canonicalize(&me).is_ok_and(|m| m == t));
    let hook_copy = Path::new(HOOK_BIN_PATH);
    let mut staged = Vec::new();
    let mut stage_all = || -> Res<()> {
        if hook_copy.exists() {
            staged.push((stage_binary(&me, hook_copy, &root_only)?, hook_copy.to_path_buf()));
        }
        if !same {
            staged.push((stage_binary(&me, &target, &|_| true)?, target.clone()));
        }
        Ok(())
    };
    if let Err(e) = stage_all() {
        for (tmp, _) in &staged {
            let _ = std::fs::remove_file(tmp);
        }
        return Err(e);
    }
    // The service binary last: if it cannot move, the hook already checks
    // with the new build, which is harmless.
    for (i, (tmp, to)) in staged.iter().enumerate() {
        if let Err(e) = std::fs::rename(tmp, to) {
            for (left, _) in &staged[i..] {
                let _ = std::fs::remove_file(left);
            }
            return Err(format!("{}: {e}", to.display()));
        }
        let _ = sync_dir(to);
    }
    Ok(target)
}

/// Where the certbot hook gets its own copy when `BIN_PATH` will not do.
pub const HOOK_BIN_PATH: &str = "/usr/local/libexec/reality-ktls/reality-ktls";

/// The binary the certbot hook (run as root) should use. It is always an
/// executable copy that only root can replace: `BIN_PATH` when it is free in
/// a root-controlled directory, or already this build and safe; otherwise a
/// dedicated copy at `HOOK_BIN_PATH`, so another install at `BIN_PATH` (a v1
/// unit runs it with its own config) is never replaced, and a user's
/// checkout is never run.
pub fn binary_for_hook() -> Res<PathBuf> {
    let me = std::env::current_exe().map_err(|e| format!("current executable: {e}"))?;
    match hook_binary(&me, Path::new(BIN_PATH), Path::new(HOOK_BIN_PATH), &root_only) {
        HookBinary::Use(p) => Ok(p),
        HookBinary::Copy(p) => {
            let tmp = stage_binary(&me, &p, &root_only)?;
            if let Err(e) = std::fs::rename(&tmp, &p) {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("{}: {e}", p.display()));
            }
            let _ = sync_dir(&p);
            Ok(p)
        }
    }
}

/// Owned by root and writable by no one else.
fn root_only(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// Every existing directory from `dir` up passes `ok`. Missing ones are
/// created by root, 0755.
fn dirs_ok(dir: &Path, ok: &dyn Fn(&Path) -> bool) -> bool {
    dir.ancestors().filter(|d| d.exists()).all(ok)
}

#[derive(Debug, PartialEq)]
enum HookBinary {
    Use(PathBuf),
    Copy(PathBuf),
}

/// `ok` says whether only root controls a file or directory.
fn hook_binary(me: &Path, target: &Path, own: &Path, ok: &dyn Fn(&Path) -> bool) -> HookBinary {
    let in_safe_dir = |p: &Path| p.parent().is_none_or(|d| dirs_ok(d, ok));
    // Anything at `target`, a dangling symlink included, belongs to someone.
    let Ok(meta) = std::fs::symlink_metadata(target) else {
        return HookBinary::Copy(if in_safe_dir(target) { target } else { own }.to_path_buf());
    };
    // A symlinked install points at a file updates do not maintain (a
    // versioned copy, removed after an upgrade): the hook gets its own copy,
    // which `install_binary` keeps current.
    if meta.file_type().is_symlink() {
        return HookBinary::Copy(own.to_path_buf());
    }
    let me = std::fs::canonicalize(me).unwrap_or_else(|_| me.to_path_buf());
    // The same build: this file, or a copy of it (setup installed the
    // service from a download a moment ago).
    let same_build = |t: &Path| t == me || std::fs::read(t).is_ok_and(|a| std::fs::read(&me).is_ok_and(|b| a == b));
    let runnable = |t: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(t).is_ok_and(|m| m.is_file() && m.mode() & 0o100 != 0)
    };
    match std::fs::canonicalize(target) {
        // The resolved path (a directory above may be a link) is what was
        // checked, so it is what the hook records and runs.
        Ok(t) if same_build(&t) && runnable(&t) && ok(&t) && in_safe_dir(&t) => HookBinary::Use(t),
        _ => HookBinary::Copy(own.to_path_buf()),
    }
}

/// Copies `from` next to `to` under a temporary name (0755, parent
/// directories created 0755) and returns that name, for a rename into place:
/// replacing a running binary in place fails with ETXTBSY. Every directory
/// above `to` must pass `dir_ok`, so a copy a root hook will run cannot sit
/// where someone else could swap it.
fn stage_binary(from: &Path, to: &Path, dir_ok: &dyn Fn(&Path) -> bool) -> Res<PathBuf> {
    if let Some(dir) = to.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        if let Some(bad) = dir.ancestors().find(|d| !dir_ok(d)) {
            return Err(format!(
                "{}: must be owned by root and writable by no one else",
                bad.display()
            ));
        }
    }
    let mut tmp = to.as_os_str().to_owned();
    tmp.push(format!(
        ".new-{}-{}",
        std::process::id(),
        crate::util::hex(&crate::util::random_bytes::<6>())
    ));
    let tmp = PathBuf::from(tmp);
    let mut src = std::fs::File::open(from).map_err(|e| format!("{}: {e}", from.display()))?;
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let copy_res = (|| -> std::io::Result<()> {
        std::io::copy(&mut src, &mut dst)?;
        dst.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        dst.sync_all()
    })();
    if let Err(e) = copy_res {
        drop(dst);
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", tmp.display()));
    }
    Ok(tmp)
}

fn write_system_file(path: &str, contents: &str, mode: u32) -> Res<()> {
    let p = Path::new(path);
    let mut tmp = p.as_os_str().to_owned();
    tmp.push(format!(
        ".tmp-{}-{}",
        std::process::id(),
        crate::util::hex(&crate::util::random_bytes::<4>())
    ));
    let tmp = PathBuf::from(tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("{path}: {e}"))?;
    let res = (|| -> std::io::Result<()> {
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)?;
        sync_dir(p)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{path}: {e}"));
    }
    Ok(())
}

pub fn write_unit(bin: &Path, config: &Path) -> Res<()> {
    for p in [bin, config] {
        if p.as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|&b| matches!(b, b'\n' | b'\r' | 0))
        {
            return Err(format!("{}: path cannot contain newlines or NUL bytes", p.display()));
        }
    }
    write_system_file(UNIT_PATH, &unit_text(bin, config), 0o644)?;
    systemctl(&["daemon-reload"])
}

pub fn unit_installed() -> bool {
    Path::new(UNIT_PATH).exists()
}

/// Whether the kernel TLS module is loaded.
pub fn tls_module_loaded() -> bool {
    Path::new("/proc/net/tls_stat").exists() || Path::new("/sys/module/tls").exists()
}

/// Loads the tls module now and at every boot.
pub fn load_tls_module() -> Res<()> {
    run("modprobe", &["tls"])?;
    write_system_file(MODULES_LOAD, "tls\n", 0o644)
}

/// Whether the network tuning is installed.
pub fn tuning_installed() -> bool {
    Path::new(SYSCTL_PATH).exists()
}

/// Installs the network tuning and applies it now. The file stays even when
/// some key cannot be applied (a kernel without BBR, say): the error says
/// which, and the rest is in effect.
pub fn install_tuning() -> Res<()> {
    write_system_file(SYSCTL_PATH, SYSCTL, 0o644)?;
    run("sysctl", &["-p", SYSCTL_PATH]).map(drop)
}

/// Whether `certbot --version` output names a release that has `--key-type`
/// (1.10 and later).
pub fn certbot_has_key_type(version: &str) -> bool {
    let v = version.split_whitespace().last().unwrap_or("");
    let mut parts = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let (major, minor) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    (major, minor) >= (1, 10)
}

pub fn remove_unit() -> Res<()> {
    let _ = systemctl(&["disable", "--now", SERVICE]);
    if unit_installed() {
        std::fs::remove_file(UNIT_PATH).map_err(|e| format!("{UNIT_PATH}: {e}"))?;
    }
    let _ = std::fs::remove_file(MODULES_LOAD);
    let _ = std::fs::remove_file(SYSCTL_PATH);
    systemctl(&["daemon-reload"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_unit_masks_certificate_paths_by_component() {
        let mask = ServicePathMask::from_properties("ProtectHome=yes\nPrivateTmp=yes\n");
        for path in [
            "/home/service/cert.pem",
            "/root/cert.pem",
            "/run/user/1000/key.pem",
            "/tmp/cert.pem",
            "/var/tmp/key.pem",
        ] {
            assert!(mask.hides(Path::new(path)), "{path}");
        }
        assert!(!mask.hides(Path::new("/etc/reality-ktls/cert.pem")));
        assert!(!mask.hides(Path::new("/home-certs/cert.pem")));
        let override_mask = ServicePathMask::from_properties("ProtectHome=no\nPrivateTmp=yes\n");
        assert!(!override_mask.hides(Path::new("/home/service/cert.pem")));
        assert!(override_mask.hides(Path::new("/tmp/cert.pem")));
        let bind_mask = ServicePathMask::from_properties(
            "ProtectHome=tmpfs\nPrivateTmp=yes\nBindReadOnlyPaths=/opt/keys:/home/service:rbind /opt/unrelated:/opt/other\n",
        );
        assert!(!bind_mask.hides(Path::new("/home/service/cert.pem")));
        assert!(bind_mask.hides(Path::new("/home/service-other/cert.pem")));
        assert!(bind_mask.hides(Path::new("/tmp/cert.pem")));
    }

    #[test]
    fn checked_foreground_command_reports_failed_exit() {
        assert!(run_foreground_checked("/bin/true", &[]).is_ok());
        assert!(run_foreground_checked("/bin/false", &[]).is_err());
    }

    /// A fresh directory as root: `create_dir` refuses an existing path
    /// (a symlink included), and the random name is not guessable ahead.
    fn private_dir(tag: &str) -> std::path::PathBuf {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!(
            "rk-{tag}-{}",
            crate::util::hex(&crate::util::random_bytes::<8>())
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    /// A user with a supplementary group that is not its primary one, from
    /// /etc/group.
    fn user_with_supplementary_group() -> Option<(String, libc::gid_t)> {
        let groups = std::fs::read_to_string("/etc/group").ok()?;
        groups.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let gid: libc::gid_t = f.get(2)?.parse().ok()?;
            f.get(3)?.split(',').find_map(|u| {
                let (_, primary) = user_ids(u)?;
                (primary != gid).then(|| (u.to_owned(), gid))
            })
        })
    }

    /// As root the check switches to the user with its supplementary
    /// groups: a directory only such a group may search lets it in, as
    /// systemd's `User=` would (run with sudo to exercise).
    #[test]
    fn readable_by_as_root_keeps_supplementary_groups() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if !is_root() {
            return;
        }
        // Without such a user the switch is still checked through a primary
        // group, and the gap is said out loud.
        let (user, gid) = match user_with_supplementary_group() {
            Some(found) => found,
            None => {
                eprintln!("note: no user with a supplementary group; checking a primary group only");
                // Its own primary gid: the group's name differs by distro.
                let (_, g) = user_ids("nobody").expect("no user to check readable_by with as root");
                ("nobody".to_owned(), g)
            }
        };
        let dir = private_dir("readable-root");
        let f = dir.join("f.pem");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&f)
            .unwrap();
        // The creation mode is masked by the umask (077 would hide the file).
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let c = cstr(&dir).unwrap();
        // SAFETY: a valid C string; lchown does not keep the pointer, and
        // does not follow a symlink.
        assert_eq!(unsafe { libc::lchown(c.as_ptr(), 0, gid) }, 0);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o710)).unwrap();
        assert!(readable_by(&user, &[&f]), "{user} through group {gid}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!readable_by(&user, &[&f]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The check runs as the named user, so a directory it cannot search
    /// hides a file whose own mode allows reading (not meaningful as root).
    #[test]
    fn readable_by_honours_directory_search() {
        use std::os::unix::fs::PermissionsExt;
        if is_root() {
            return;
        }
        // SAFETY: getpwuid returns static storage or null; read at once.
        let me = unsafe {
            let p = libc::getpwuid(libc::getuid());
            assert!(!p.is_null());
            std::ffi::CStr::from_ptr((*p).pw_name).to_string_lossy().into_owned()
        };
        let dir = std::env::temp_dir().join(format!("rk-readable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("f.pem");
        std::fs::write(&f, "x").unwrap();
        assert!(readable_by(&me, &[&f, &f]));
        assert!(!readable_by(&me, &[&f, &dir.join("missing")]));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!readable_by(&me, &[&f]));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!readable_by("no-such-user-rk", &[&f]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_hook_only_runs_a_copy_no_one_else_controls() {
        let dir = std::env::temp_dir().join(format!("rk-hookbin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (me, target, own) = (dir.join("checkout"), dir.join("installed"), dir.join("own"));
        std::fs::write(&me, "v2").unwrap();
        let yes = |_: &Path| true;
        let copy_own = HookBinary::Copy(own.clone());
        let exec = |p: &Path, on: bool| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(if on { 0o755 } else { 0o644 })).unwrap()
        };

        assert_eq!(
            hook_binary(&me, &target, &own, &yes),
            HookBinary::Copy(target.clone()),
            "a free path is taken"
        );
        // ... but not in a directory others control.
        let shared = |p: &Path| p != dir.as_path();
        assert_eq!(
            hook_binary(&me, &target, &own, &shared),
            copy_own,
            "a free path in a shared directory"
        );
        std::os::unix::fs::symlink(dir.join("gone"), &target).unwrap();
        assert_eq!(
            hook_binary(&me, &target, &own, &yes),
            copy_own,
            "a dangling symlink is someone's"
        );
        std::fs::remove_file(&target).unwrap();
        std::fs::write(&target, "v1").unwrap();
        exec(&target, true);
        assert_eq!(hook_binary(&me, &target, &own, &yes), copy_own, "another binary stays");
        std::fs::remove_file(&target).unwrap();
        exec(&me, true);
        std::os::unix::fs::symlink(&me, &target).unwrap();
        assert_eq!(
            hook_binary(&me, &target, &own, &yes),
            copy_own,
            "a symlinked install, even to this build"
        );
        std::fs::remove_file(&target).unwrap();
        std::fs::write(&target, "v2").unwrap();
        exec(&target, false);
        assert_eq!(
            hook_binary(&me, &target, &own, &yes),
            copy_own,
            "the same build, not executable"
        );
        exec(&target, true);
        assert_eq!(
            hook_binary(&me, &target, &own, &yes),
            HookBinary::Use(std::fs::canonicalize(&target).unwrap()),
            "a copy of this build"
        );
        assert_eq!(
            hook_binary(&me, &target, &own, &shared),
            copy_own,
            "but not in a shared directory"
        );

        let tmp = stage_binary(&me, &dir.join("sub/dir/bin"), &yes).unwrap();
        assert_eq!(std::fs::read(&tmp).unwrap(), b"v2");
        assert!(!dir.join("sub/dir/bin").exists(), "only staged");
        let e = stage_binary(&me, &dir.join("other/bin"), &|d| !d.ends_with("other")).unwrap_err();
        assert!(e.contains("other: must be owned by root"), "{e}");
        assert!(
            std::fs::read_dir(dir.join("other")).unwrap().next().is_none(),
            "nothing is copied there"
        );

        // A group-writable directory is never root-controlled, whoever owns it.
        let group = dir.join("group");
        std::fs::create_dir(&group).unwrap();
        std::fs::set_permissions(&group, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!root_only(&group) && !dirs_ok(&group, &root_only));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ecdsa_is_asked_for_only_where_certbot_knows_the_flag() {
        assert!(certbot_has_key_type("certbot 2.9.0"));
        assert!(certbot_has_key_type("certbot 1.21.0"));
        assert!(certbot_has_key_type("certbot 1.10.1"));
        assert!(!certbot_has_key_type("certbot 1.9.0"));
        assert!(!certbot_has_key_type("certbot 0.40.0"));
        assert!(!certbot_has_key_type(""));
    }

    #[test]
    fn the_tuning_file_only_sets_known_keys() {
        for line in SYSCTL
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let (key, value) = line.split_once(" = ").unwrap_or_else(|| panic!("`{line}`"));
            assert!(key.starts_with("net.core.") || key.starts_with("net.ipv4."), "{key}");
            assert!(!value.is_empty(), "{key}");
        }
        assert!(SYSCTL.contains("net.ipv4.tcp_congestion_control = bbr"));
    }

    #[test]
    fn the_unit_follows_the_paths() {
        let u = unit_text(Path::new("/opt/rk/bin"), Path::new("/srv/rk.toml"));
        assert!(u.contains("ExecStart=/opt/rk/bin run -c /srv/rk.toml"), "{u}");
        assert!(!u.contains(DEFAULT_CONFIG));
        assert_eq!(unit_text(Path::new(BIN_PATH), Path::new(DEFAULT_CONFIG)), UNIT);

        // One word each, with nothing systemd would expand.
        let u = unit_text(Path::new("/opt/my rk/bin"), Path::new("/srv/a\"b%i$X.toml"));
        assert!(
            u.contains(r#"ExecStart="/opt/my rk/bin" run -c "/srv/a\"b%%i$$X.toml""#),
            "{u}"
        );
        assert_eq!(unit_word(Path::new("/a\\b")), r#""/a\\b""#);
    }

    #[test]
    fn a_backup_keeps_the_configs_mode() {
        let dir = std::env::temp_dir().join(format!("rk-bak-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.toml");
        std::fs::write(&path, "new").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(backup_path(&path), "stale").unwrap();
        std::fs::set_permissions(backup_path(&path), std::fs::Permissions::from_mode(0o644)).unwrap();
        write_snapshot(&path, "old", &backup_path(&path)).unwrap();
        let bak = backup_path(&path);
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "old");
        assert_eq!(std::fs::metadata(&bak).unwrap().permissions().mode() & 0o777, 0o640);

        // A `.bak` that is a symlink (setup's Replace of a linked config) is
        // replaced, not written through.
        let original = dir.join("original.toml");
        std::fs::write(&original, "keep me").unwrap();
        std::fs::remove_file(&bak).unwrap();
        std::os::unix::fs::symlink(&original, &bak).unwrap();
        write_snapshot(&path, "older", &backup_path(&path)).unwrap();
        assert_eq!(std::fs::read_to_string(&original).unwrap(), "keep me");
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "older");
        assert!(!std::fs::symlink_metadata(&bak).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3, "no temporary file left");

        // A directory we cannot add to: nothing is saved without a backup,
        // and the old `.bak` is left alone. (Root ignores the mode.)
        if !is_root() {
            let before = std::fs::read_to_string(&path).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let r = write_config(&path, "saved");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(r.unwrap_err().contains("nothing was changed"));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
            assert_eq!(std::fs::read_to_string(&bak).unwrap(), "older");
            assert_eq!(std::fs::read_to_string(&original).unwrap(), "keep me");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_config_is_private_and_an_old_one_is_backed_up() {
        let dir = std::env::temp_dir().join(format!("rk-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("sub/config.toml");
        write_config(&path, "a = 1\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_config(&path, "a = 2\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a = 2\n");
        assert_eq!(std::fs::read_to_string(backup_path(&path)).unwrap(), "a = 1\n");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "rewritten in place, mode kept");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
