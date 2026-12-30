//! The host side of setup and the menu: systemd, files and permissions.

use std::ffi::CString;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, fchown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::files;
use super::term::Res;
use crate::net::Reload;
pub use crate::util::is_root;
use crate::util::{SYSTEM_PATH, lock};

pub const SERVICE: &str = "reality-ktls";
pub const ACCOUNT: &str = "reality-ktls";
pub const UNIT_PATH: &str = "/etc/systemd/system/reality-ktls.service";
pub const BIN_PATH: &str = "/usr/local/bin/reality-ktls";
pub const DEFAULT_CONFIG: &str = "/etc/reality-ktls/config.toml";
const UNIT: &str = include_str!("../../deploy/reality-ktls.service");
const MODULES_LOAD: &str = "/etc/modules-load.d/reality-ktls.conf";
pub const SYSCTL_PATH: &str = "/etc/sysctl.d/90-reality-ktls.conf";
const SYSCTL: &str = include_str!("../../deploy/sysctl.conf");

/// Where only root puts programs. certbot is often a snap.
fn program_path() -> String {
    format!("{SYSTEM_PATH}:/usr/local/sbin:/usr/local/bin:/snap/bin")
}

/// A program of the system. The shell that started this one may look in other
/// places first, where anybody can put something with that name.
pub fn command(name: &str) -> Command {
    let mut command = Command::new(name);
    command.env("PATH", program_path());
    command
}

/// Whether the system has the program `cmd`.
pub fn have(cmd: &str) -> bool {
    std::env::split_paths(&program_path()).any(|d| {
        let full = d.join(cmd);
        full.is_file()
            && cstr(&full).is_ok_and(|c| {
                // SAFETY: `c` is a valid NUL-terminated path string.
                unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 }
            })
    })
}

/// Runs a command to completion and returns its stdout; stderr becomes the
/// error.
pub fn run(cmd: &str, args: &[&str]) -> Res<String> {
    let out = command(cmd)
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
    let _guard = lock(&FOREGROUND);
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
    let out = command("systemctl")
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

/// Asks one of the `_r` functions of the user database, with more and more
/// room for its answer.
fn look_up<T>(mut ask: impl FnMut(&mut [libc::c_char]) -> (libc::c_int, Option<T>)) -> Option<T> {
    let mut answers = (10..18).map(|bits| ask(&mut vec![0; 1 << bits]));
    let (rc, found) = answers.find(|(rc, _)| *rc != libc::ERANGE)?;
    found.filter(|_| rc == 0)
}

/// The uid and primary gid of the user `name`.
pub fn user_ids(name: &str) -> Option<(libc::uid_t, libc::gid_t)> {
    let name = CString::new(name).ok()?;
    look_up(|buf| {
        // SAFETY: `passwd` is plain C data, for which all zeros are valid.
        let mut user: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found = std::ptr::null_mut();
        // SAFETY: all pointers are valid for the call, and `buf` has the length it says.
        let rc = unsafe { libc::getpwnam_r(name.as_ptr(), &mut user, buf.as_mut_ptr(), buf.len(), &mut found) };
        (rc, (!found.is_null()).then_some((user.pw_uid, user.pw_gid)))
    })
}

pub fn group_id(name: &str) -> Option<libc::gid_t> {
    let name = CString::new(name).ok()?;
    look_up(|buf| {
        // SAFETY: `group` is plain C data, for which all zeros are valid.
        let mut group: libc::group = unsafe { std::mem::zeroed() };
        let mut found = std::ptr::null_mut();
        // SAFETY: all pointers are valid for the call, and `buf` has the length it says.
        let rc = unsafe { libc::getgrnam_r(name.as_ptr(), &mut group, buf.as_mut_ptr(), buf.len(), &mut found) };
        (rc, (!found.is_null()).then_some(group.gr_gid))
    })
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
        let mut c = command(test_bin);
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
        // macOS has another integer for a group here than everywhere else.
        let mut groups = vec![0; n as usize];
        let mut m = n;
        // SAFETY: there is room for `m` entries; getgrouplist writes at most
        // that many and sets `m` to the count (or the size it needs).
        if unsafe { libc::getgrouplist(name.as_ptr(), gid as _, groups.as_mut_ptr(), &mut m) } >= 0 {
            groups.truncate(m as usize);
            return Some(groups.into_iter().map(|group| group as libc::gid_t).collect());
        }
        n = m.max(n * 2);
    }
    None
}

/// Lets the service into a directory of its own, and nobody else but the
/// owner. As anyone but root the group stays.
pub fn share_dir(path: &Path) -> Res<()> {
    let share = || {
        let dir = std::fs::File::open(path)?;
        if is_root()
            && let Some(gid) = group_id(ACCOUNT)
        {
            fchown(&dir, None, Some(gid))?;
        }
        dir.set_permissions(std::fs::Permissions::from_mode(0o750))
    };
    share().map_err(|e: std::io::Error| format!("{}: {e}", path.display()))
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
/// dedicated copy at `HOOK_BIN_PATH`, so another install at `BIN_PATH` (a unit
/// with its own config may run it) is never replaced, and a user's checkout
/// is never run.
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
mod tests;
