//! The host side of setup and the menu: systemd, files and permissions.

use std::ffi::CString;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::files;
use super::term::Res;
use crate::net::Reload;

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
pub fn run_foreground(command: &mut Command) -> Res<()> {
    foreground_status(command).map(drop)
}

pub fn run_foreground_checked(command: &mut Command) -> Res<()> {
    let status = foreground_status(command)?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{}: {status}", command.get_program().to_string_lossy()))
    }
}

fn foreground_status(command: &mut Command) -> Res<std::process::ExitStatus> {
    // The signal disposition is shared by every thread. Overlapping calls
    // could otherwise restore SIG_IGN after the last child exits.
    static FOREGROUND: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = FOREGROUND.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: changing a signal disposition; restored below.
    let old = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    // SAFETY: only async-signal-safe calls between fork and exec. An ignored
    // signal stays ignored across exec, so the child gets the default back.
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
    let r = command.status();
    // SAFETY: restores the disposition saved above.
    unsafe { libc::signal(libc::SIGINT, old) };
    r.map_err(|e| format!("{}: {e}", command.get_program().to_string_lossy()))
}

pub struct Status {
    /// active, inactive, failed, activating, ...
    pub active: String,
    /// enabled, disabled, or empty when the unit is not installed.
    pub enabled: String,
    pub since: String,
    main_pid: u32,
    reload: Option<(u64, Reload)>,
}

/// The service's state, or `None` without systemd.
pub fn status() -> Option<Status> {
    if !have("systemctl") || !Path::new("/run/systemd/system").exists() {
        return None;
    }
    let out = Command::new("systemctl")
        .args([
            "show",
            SERVICE,
            "-p",
            "ActiveState,UnitFileState,ActiveEnterTimestamp,MainPID,StatusText",
        ])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| Status::from_properties(&String::from_utf8_lossy(&out.stdout)))
}

fn run_config(cmdline: &[u8]) -> Option<PathBuf> {
    // /proc uses NUL-separated arguments, after systemd expands and unquotes
    // ExecStart (including drop-ins). Avoid re-implementing the unit syntax.
    let mut argv = std::str::from_utf8(cmdline.strip_suffix(&[0])?).ok()?.split('\0');
    argv.next()?;
    if argv.next()? != "run" {
        return None;
    }
    let opts = crate::parse_opts(&argv.map(String::from).collect::<Vec<_>>()).ok()?;
    crate::check_server_options("run", &opts).ok()?;
    (!opts.help).then_some(opts.config)
}

fn same_config(proc: &Path, config: &Path, path: &Path) -> bool {
    // Absolute names are relative to the service root, which need not be
    // the caller's root. Joining an absolute path directly drops the prefix.
    let live = match config.strip_prefix("/") {
        Ok(relative) => proc.join("root").join(relative),
        Err(_) => proc.join("cwd").join(config),
    };
    // Two hard links diverge on an atomic edit. Conversely, a private mount
    // can expose different files at the same canonical name.
    matches!((live.canonicalize(), path.canonicalize()), (Ok(a), Ok(b)) if a == b)
        && matches!((live.metadata(), path.metadata()), (Ok(a), Ok(b))
            if (a.dev(), a.ino()) == (b.dev(), b.ino()))
}

impl Status {
    fn from_properties(text: &str) -> Self {
        let get = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                .unwrap_or_default()
        };
        Self {
            active: get("ActiveState").into(),
            enabled: get("UnitFileState").into(),
            since: get("ActiveEnterTimestamp").into(),
            main_pid: get("MainPID").parse().unwrap_or(0),
            reload: Reload::parse(get("StatusText")),
        }
    }

    pub fn uses_config(&self, path: &Path) -> bool {
        let proc = PathBuf::from(format!("/proc/{}", self.main_pid));
        let Some(config) = std::fs::read(proc.join("cmdline"))
            .ok()
            .and_then(|args| run_config(&args))
        else {
            return false;
        };
        same_config(&proc, &config, path)
    }

    fn confirmation(&self, next: &Self) -> Option<Reload> {
        let (previous, _) = self.reload?;
        let (sequence, outcome) = next.reload?;
        (self.main_pid != 0 && self.main_pid == next.main_pid && sequence == previous.checked_add(1)?)
            .then_some(outcome)
    }

    /// ExecReload only sends HUP. Older servers don't publish StatusText,
    /// and an unobservable or ambiguous result remains unconfirmed.
    pub fn request_reload(&self) -> Res<Option<Reload>> {
        systemctl(&["reload", SERVICE])?;
        if self.reload.is_some() {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < until {
                let Some(next) = status() else { break };
                if next.main_pid != self.main_pid || next.reload != self.reload {
                    return Ok(self.confirmation(&next));
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        Ok(None)
    }
}

pub fn systemctl(args: &[&str]) -> Res<()> {
    run("systemctl", args).map(drop)
}

/// The shipped unit, pointed at `bin` and `config`.
fn unit_text(bin: &Path, config: &Path) -> Res<String> {
    // Fill both fields together so a literal template path inside an
    // argument is never rewritten by a second pass.
    let template = format!("ExecStart={BIN_PATH} run -c {DEFAULT_CONFIG}");
    let command = format!("ExecStart={} run -c {}", unit_word(bin)?, unit_word(config)?);
    Ok(UNIT.replacen(&template, &command, 1))
}

/// `p` as one word of a systemd command line: `%` and `$` would expand as
/// specifiers and variables, and whitespace or quotes would split the word,
/// so those are escaped, and the word quoted when it needs to be.
fn unit_word(p: &Path) -> Res<String> {
    let s = p
        .to_str()
        .ok_or_else(|| format!("{}: expected a UTF-8 path", p.display()))?;
    if s.contains(['\n', '\r', '\0']) {
        return Err(format!("{}: path cannot contain newlines or NUL bytes", p.display()));
    }
    let s = s.replace('%', "%%").replace('$', "$$");
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@:,=%$".contains(c);
    if s.chars().all(plain) {
        return Ok(s);
    }
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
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
                    if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0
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
        #[cfg(target_os = "macos")]
        let mut v: Vec<libc::c_int> = vec![0; n as usize];
        #[cfg(not(target_os = "macos"))]
        let mut v: Vec<libc::gid_t> = vec![0; n as usize];
        let mut m = n;
        #[cfg(target_os = "macos")]
        // SAFETY: `v` has room for `m` entries; getgrouplist writes at most
        // that many and sets `m` to the count (or the size it needs).
        let rc = unsafe { libc::getgrouplist(name.as_ptr(), gid as libc::c_int, v.as_mut_ptr(), &mut m) };
        #[cfg(not(target_os = "macos"))]
        // SAFETY: `v` has room for `m` entries; getgrouplist writes at most
        // that many and sets `m` to the count (or the size it needs).
        let rc = unsafe { libc::getgrouplist(name.as_ptr(), gid, v.as_mut_ptr(), &mut m) };
        if rc >= 0 {
            v.truncate(m as usize);
            #[cfg(target_os = "macos")]
            return Some(v.into_iter().map(|g| g as libc::gid_t).collect());
            #[cfg(not(target_os = "macos"))]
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

// Use the running image even if the original download was moved or
// replaced while the wizard was open.
const RUNNING_IMAGE: &str = "/proc/self/exe";

/// Copies this executable to `BIN_PATH` unless it already is that file.
/// Returns where the service will run it from. A dedicated copy kept for the
/// certbot hook is updated too, so renewals check with the same build. Both
/// copies are staged before either is put in place, so a hook copy that
/// cannot be written leaves the service binary untouched.
pub fn install_binary() -> Res<PathBuf> {
    let me = Path::new(RUNNING_IMAGE);
    let target = PathBuf::from(BIN_PATH);
    // A symlink must be replaced even if it currently points to this build.
    let image = me.metadata().map_err(|e| format!("current executable: {e}"))?;
    let same = target
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && (m.dev(), m.ino()) == (image.dev(), image.ino()) && root_only(&target));
    let hook_copy = Path::new(HOOK_BIN_PATH);
    let mut staged = Vec::new();
    if hook_copy
        .try_exists()
        .map_err(|e| format!("{}: {e}", hook_copy.display()))?
    {
        staged.push((stage_binary(me, hook_copy, &root_only)?, hook_copy));
    }
    if !same {
        staged.push((stage_binary(me, &target, &|_| true)?, target.as_path()));
    }
    // Install the service binary last. Dropping an uncommitted TempPath
    // removes its staging file on either a copy or a rename failure.
    for (tmp, to) in staged {
        files::publish(tmp, to)?;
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
    let me = Path::new(RUNNING_IMAGE);
    match hook_binary(me, Path::new(BIN_PATH), Path::new(HOOK_BIN_PATH), &root_only) {
        HookBinary::Use(p) => Ok(p),
        HookBinary::Copy(p) => {
            let tmp = stage_binary(me, &p, &root_only)?;
            files::publish(tmp, &p)?;
            Ok(p)
        }
    }
}

/// Owned by root and writable by no one else.
fn root_only(p: &Path) -> bool {
    p.symlink_metadata()
        .is_ok_and(|m| !m.is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// Check both the path used for installation and the directories behind
/// any symlink in it. Validate existing parents before creating missing ones.
fn check_bin_dir(dir: &Path, ok: &dyn Fn(&Path) -> bool) -> Res<()> {
    let check = |path: &Path| {
        if ok(path) {
            Ok(())
        } else {
            Err(format!(
                "{}: must be owned by root and writable by no one else",
                path.display()
            ))
        }
    };
    for path in dir.ancestors() {
        let show = |e: std::io::Error| format!("{}: {e}", path.display());
        let meta = match path.symlink_metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(show(e)),
        };
        check(path)?;
        if meta.is_symlink() {
            let resolved = path.canonicalize().map_err(show)?;
            resolved.ancestors().try_for_each(check)?;
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq)]
enum HookBinary {
    Use(PathBuf),
    Copy(PathBuf),
}

/// `ok` says whether only root controls a file or directory.
fn hook_binary(me: &Path, target: &Path, own: &Path, ok: &dyn Fn(&Path) -> bool) -> HookBinary {
    let in_safe_dir = |p: &Path| p.parent().is_none_or(|d| check_bin_dir(d, ok).is_ok());
    // Even a dangling symlink belongs to an existing installation. Only
    // claim a path when we know it is free and its parents are trusted.
    let own_copy = || HookBinary::Copy(own.to_path_buf());
    match target.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && in_safe_dir(target) => {
            return HookBinary::Copy(target.to_path_buf());
        }
        Ok(m) if m.is_file() && m.mode() & 0o100 != 0 => {}
        _ => return own_copy(),
    }
    // The resolved path is what the hook will actually run.
    match target.canonicalize() {
        Ok(t) if in_safe_dir(&t) && ok(&t) && files::same_copy(me, &t).unwrap_or(false) => HookBinary::Use(t),
        _ => own_copy(),
    }
}

/// Copies `from` next to `to` under a temporary name (0755, parent
/// directories created 0755) and returns that name, for a rename into place:
/// replacing a running binary in place fails with ETXTBSY. Every directory
/// above `to` must pass `dir_ok`, so a copy a root hook will run cannot sit
/// where someone else could swap it.
fn stage_binary(from: &Path, to: &Path, dir_ok: &dyn Fn(&Path) -> bool) -> Res<tempfile::TempPath> {
    if let Some(dir) = to.parent() {
        check_bin_dir(dir, dir_ok)?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        check_bin_dir(dir, dir_ok)?;
    }
    let mut src = crate::config::open_file(from).map_err(|e| format!("{}: {e}", from.display()))?;
    files::stage_file(to, 0o755, |dst| std::io::copy(&mut src, dst).map(drop))
}

pub(super) fn write_system_file(path: &str, contents: &str, mode: u32) -> Res<()> {
    let path = Path::new(path);
    let staged = files::stage_file(path, mode, |file| file.write_all(contents.as_bytes()))?;
    files::publish(staged, path)
}

pub fn write_unit(bin: &Path, config: &Path) -> Res<()> {
    write_system_file(UNIT_PATH, &unit_text(bin, config)?, 0o644)?;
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
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn service_target_uses_actual_arguments_including_spaces_and_specifiers() {
        let command = b"/opt/my proxy\0run\0--no-kernel-tls\0-c\0/srv/a \"b%i$X.toml\0";
        assert_eq!(run_config(command), Some(PathBuf::from("/srv/a \"b%i$X.toml")));
        assert_eq!(
            run_config(b"rk\0run\0--config=one path.toml\0"),
            Some(PathBuf::from("one path.toml"))
        );
        assert_eq!(run_config(b"rk\0run\0"), Some(PathBuf::from(DEFAULT_CONFIG)));
        for bad in [
            b"".as_slice(),
            b"rk\0check\0",
            b"rk\0run\0-c\0",
            b"rk\0run\0--config=\xff\0",
            b"rk\0run\0extra\0",
            b"rk\0run\0--help\0",
            b"rk\0run\0--ignore-bind-overlap\0",
            b"rk\0run\0--config=first\0-c\0second\0",
            b"rk\0run\0-c\0--no-kernel-tls\0",
            b"rk\0run\0--port=9999\0",
        ] {
            assert_eq!(run_config(bad), None);
        }
    }

    #[test]
    fn absolute_config_paths_use_the_service_root() {
        let dir = crate::test_dir();
        let proc = dir.path().join("proc");
        let host = dir.path().join("same-name.toml");
        let service = proc.join("root").join(host.strip_prefix("/").unwrap());
        std::fs::create_dir_all(service.parent().unwrap()).unwrap();
        std::fs::write(&host, "host").unwrap();
        std::fs::write(&service, "private root").unwrap();
        assert!(!same_config(&proc, &host, &host));
        assert!(same_config(&proc, &host, &service));

        // An atomic edit of another hard link would leave the live path unchanged.
        let other = dir.path().join("another.toml");
        std::fs::hard_link(&service, &other).unwrap();
        assert!(!same_config(&proc, &host, &other));
        std::fs::remove_file(&service).unwrap();
        assert!(!same_config(&proc, &host, &host));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_config_uses_the_services_working_directory_and_resolves_links() {
        use std::io::Read;

        let dir = crate::test_dir();
        let config = dir.path().join("active config.toml");
        let other = dir.path().join("another.toml");
        std::fs::write(&config, "same text").unwrap();
        std::fs::write(&other, "same text").unwrap();
        std::os::unix::fs::symlink("active config.toml", dir.path().join("link")).unwrap();

        // A shell script waiting for stdin keeps the service's exact argv and cwd
        // visible via /proc until the test closes the pipe.
        std::fs::write(dir.path().join("run"), "printf .\nread -r done || exit 0\n").unwrap();
        let mut child = Command::new("/bin/sh")
            .current_dir(dir.path())
            .args(["run", "-c", "link"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdout.take().unwrap().read_exact(&mut [0]).unwrap();
        let service = Status::from_properties(&format!("MainPID={}\n", child.id()));
        let matches = service.uses_config(&config);
        let wrong_file = service.uses_config(&other);
        let absolute = same_config(&PathBuf::from(format!("/proc/{}", child.id())), &config, &config);
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert!(matches);
        assert!(absolute);
        assert!(!wrong_file);
        assert!(!service.uses_config(&config));
    }

    #[test]
    fn reload_acknowledgement_must_be_new_and_from_the_same_process() {
        let before = Status::from_properties("ActiveState=active\nMainPID=123\nStatusText=Config reload 2 applied\n");
        let status = |pid, text| Status::from_properties(&format!("MainPID={pid}\nStatusText={text}\n"));
        assert_eq!(before.confirmation(&before), None);
        assert_eq!(before.confirmation(&status(123, "")), None);
        assert_eq!(before.confirmation(&status(123, "Config reload 1 applied")), None);
        assert_eq!(before.confirmation(&status(124, "Config reload 3 applied")), None);
        assert_eq!(before.confirmation(&status(123, "Config reload 4 applied")), None);
        assert_eq!(
            before.confirmation(&status(123, "Config reload 3 applied")),
            Some(Reload::Applied)
        );
        assert_eq!(
            before.confirmation(&status(123, "Config reload 3 rejected")),
            Some(Reload::Rejected)
        );
        assert_eq!(
            before.confirmation(&status(123, "Config reload 3 log-file-failed")),
            Some(Reload::LogFileFailed)
        );
    }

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
        assert!(run_foreground_checked(&mut Command::new("true")).is_ok());
        assert!(run_foreground_checked(&mut Command::new("false")).is_err());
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
        let temp = crate::test_dir();
        let dir = temp.path();
        let f = dir.join("f.pem");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&f)
            .unwrap();
        // The creation mode is masked by the umask (077 would hide the file).
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let c = cstr(dir).unwrap();
        // SAFETY: a valid C string; lchown does not keep the pointer, and
        // does not follow a symlink.
        assert_eq!(unsafe { libc::lchown(c.as_ptr(), 0, gid) }, 0);
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o710)).unwrap();
        assert!(readable_by(&user, &[&f]), "{user} through group {gid}");
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!readable_by(&user, &[&f]));
    }

    /// The check runs as the named user, so a directory it cannot search
    /// hides a file whose own mode allows reading (not meaningful as root).
    #[test]
    fn readable_by_honours_directory_search() {
        use std::os::unix::fs::PermissionsExt;
        if is_root() {
            return;
        }
        let id = Command::new("id").arg("-un").output().unwrap();
        assert!(id.status.success());
        let user = String::from_utf8(id.stdout).unwrap();
        let me = user.trim_end();
        let temp = crate::test_dir();
        let dir = temp.path();
        let f = dir.join("f.pem");
        std::fs::write(&f, "x").unwrap();
        assert!(readable_by(me, &[&f, &f]));
        assert!(!readable_by(me, &[&f, &dir.join("missing")]));
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!readable_by(me, &[&f]));
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!readable_by("no-such-user-rk", &[&f]));
    }

    #[test]
    fn staging_does_not_leave_an_executable_on_an_abandoned_install() {
        let dir = crate::test_dir();
        let src = dir.path().join("source");
        let dest = dir.path().join("installed");
        std::fs::write(&src, b"new").unwrap();
        std::fs::write(&dest, b"old").unwrap();
        let staged = stage_binary(&src, &dest, &|_| true).unwrap();
        let name = staged.to_path_buf();
        assert_eq!(std::fs::read(&name).unwrap(), b"new");
        assert_eq!(name.metadata().unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(std::fs::read(&dest).unwrap(), b"old");
        drop(staged);
        assert!(!name.exists(), "abandoned staged executable remains on disk");
    }

    #[test]
    fn system_files_replace_only_the_named_entry_and_clean_up_after_errors() {
        let dir = crate::test_dir();
        let original = dir.path().join("original");
        let dest = dir.path().join("hook");
        std::fs::write(&original, "untouched").unwrap();
        std::os::unix::fs::symlink(&original, &dest).unwrap();
        write_system_file(dest.to_str().unwrap(), "#!/bin/sh\n", 0o755).unwrap();
        assert_eq!(std::fs::read_to_string(&original).unwrap(), "untouched");
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "#!/bin/sh\n");
        assert_eq!(dest.metadata().unwrap().permissions().mode() & 0o777, 0o755);
        let directory = dir.path().join("directory");
        std::fs::create_dir(&directory).unwrap();
        assert!(write_system_file(directory.to_str().unwrap(), "bad", 0o644).is_err());
        assert!(directory.is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn comparing_binaries_checks_the_partial_final_block() {
        let dir = crate::test_dir();
        let me = dir.path().join("this");
        let target = dir.path().join("installed");
        let mut image = vec![42; 32_769];
        std::fs::write(&me, &image).unwrap();
        std::fs::write(&target, &image).unwrap();
        assert!(files::same_copy(&me, &target).unwrap());
        *image.last_mut().unwrap() += 1;
        std::fs::write(&target, &image).unwrap();
        assert!(!files::same_copy(&me, &target).unwrap());
        std::fs::write(&target, &image[..32_768]).unwrap();
        assert!(!files::same_copy(&me, &target).unwrap());
        #[cfg(target_os = "linux")]
        assert!(files::same_copy(Path::new(RUNNING_IMAGE), &std::env::current_exe().unwrap()).unwrap());
    }

    #[test]
    fn hook_selection_never_waits_on_a_pipe_or_uses_a_non_file() {
        let dir = crate::test_dir();
        let me = dir.path().join("this");
        let target = dir.path().join("installed");
        let own = dir.path().join("own");
        std::fs::write(&me, b"image").unwrap();
        assert!(Command::new("mkfifo").arg(&target).status().unwrap().success());
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(hook_binary(&me, &target, &own, &|_| true), HookBinary::Copy(own));
    }

    #[test]
    fn a_hook_install_cannot_skip_an_untrusted_parent_via_a_symlink() {
        let dir = crate::test_dir();
        let base = dir.path().join("shared");
        let bin = base.join("bin");
        let link = dir.path().join("shortcut");
        let me = dir.path().join("this");
        let own = dir.path().join("own");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(&bin, &link).unwrap();
        std::fs::write(&me, b"image").unwrap();
        let target = link.join("tool");
        let ok = |p: &Path| p != base;
        assert_eq!(hook_binary(&me, &target, &own, &ok), HookBinary::Copy(own));
        assert!(stage_binary(&me, &target, &ok).is_err());
        assert!(std::fs::read_dir(&bin).unwrap().next().is_none());
    }

    #[test]
    fn the_hook_only_runs_a_copy_no_one_else_controls() {
        let temp = crate::test_dir();
        let dir = temp.path();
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
        let shared = |p: &Path| p != dir;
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
        assert!(!root_only(&group) && check_bin_dir(&group, &root_only).is_err());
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
            let network = key.starts_with("net.core.") || key.starts_with("net.ipv4.");
            assert!(network || key == "fs.pipe-user-pages-soft", "{key}");
            assert!(!value.is_empty(), "{key}");
        }
        assert!(SYSCTL.contains("net.ipv4.tcp_congestion_control = bbr"));
    }

    #[test]
    fn unit_rejects_unrepresentable_command_line_paths() {
        use std::os::unix::ffi::OsStrExt;
        for bytes in [b"/a\nb".as_slice(), b"/a\rb", b"/a\0b", b"/a\xffb"] {
            let invalid = Path::new(std::ffi::OsStr::from_bytes(bytes));
            assert!(unit_word(invalid).is_err());
        }
    }

    #[test]
    fn unit_substitution_preserves_literal_template_paths_in_arguments() {
        let bin = format!("/opt{DEFAULT_CONFIG}/bin");
        let config = format!("/srv{BIN_PATH}/config");
        let u = unit_text(Path::new(&bin), Path::new(&config)).unwrap();
        assert!(
            u.lines().any(|line| line == format!("ExecStart={bin} run -c {config}")),
            "{u}"
        );
    }

    #[test]
    fn the_unit_follows_the_paths() {
        let u = unit_text(Path::new("/opt/rk/bin"), Path::new("/srv/rk.toml")).unwrap();
        assert!(u.contains("ExecStart=/opt/rk/bin run -c /srv/rk.toml"), "{u}");
        assert!(!u.contains(DEFAULT_CONFIG));
        assert_eq!(unit_text(Path::new(BIN_PATH), Path::new(DEFAULT_CONFIG)).unwrap(), UNIT);

        // One word each, with nothing systemd would expand.
        let u = unit_text(Path::new("/opt/my rk/bin"), Path::new("/srv/a\"b%i$X.toml")).unwrap();
        assert!(
            u.contains(r#"ExecStart="/opt/my rk/bin" run -c "/srv/a\"b%%i$$X.toml""#),
            "{u}"
        );
        assert_eq!(unit_word(Path::new("/a\\b")).unwrap(), r#""/a\\b""#);
    }
}
