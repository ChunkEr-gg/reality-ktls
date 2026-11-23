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

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Whether `cmd` is on PATH.
pub fn have(cmd: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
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
    match r {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("{cmd}: {e}")),
    }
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
    UNIT.replace(BIN_PATH, &bin.display().to_string())
        .replace(DEFAULT_CONFIG, &config.display().to_string())
}

fn cstr(p: &Path) -> Res<CString> {
    CString::new(p.as_os_str().as_encoded_bytes()).map_err(|_| format!("{}: bad path", p.display()))
}

pub fn group_id(name: &str) -> Option<libc::gid_t> {
    let n = CString::new(name).ok()?;
    // SAFETY: getgrnam returns a pointer into static storage or null; it is
    // read immediately.
    let g = unsafe { libc::getgrnam(n.as_ptr()) };
    // SAFETY: non-null pointers from getgrnam point to a valid group.
    (!g.is_null()).then(|| unsafe { (*g).gr_gid })
}

/// `chown root:group path` (only as root; a no-op otherwise).
pub fn give_group(path: &Path, group: &str) -> Res<()> {
    let (true, Some(gid)) = (is_root(), group_id(group)) else {
        return Ok(());
    };
    let p = cstr(path)?;
    // SAFETY: a valid C string; chown does not keep the pointer.
    if unsafe { libc::chown(p.as_ptr(), 0, gid) } != 0 {
        return Err(format!("chown {}: {}", path.display(), std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Writes the config: a new file is created 0640 (directory 0750); an
/// existing one is copied to `.bak` first and rewritten in place, so its
/// owner and mode stay as they were.
pub fn write_config(path: &Path, text: &str) -> Res<()> {
    let show = |e: std::io::Error| format!("{}: {e}", path.display());
    if path.exists() {
        let bak = backup_path(path);
        std::fs::copy(path, &bak).map_err(|e| format!("{}: {e}", bak.display()))?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(show)?;
        return f.write_all(text.as_bytes()).map_err(show);
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty() && !d.exists()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750));
        give_group(dir, ACCOUNT)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(path)
        .map_err(show)?;
    // The umask may have taken the group bit; the service group must read it.
    f.set_permissions(std::fs::Permissions::from_mode(0o640))
        .map_err(show)?;
    f.write_all(text.as_bytes()).map_err(show)?;
    give_group(path, ACCOUNT)
}

pub fn backup_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".bak");
    PathBuf::from(s)
}

/// Creates the service account when it is missing; true when created.
pub fn ensure_account() -> Res<bool> {
    if group_id(ACCOUNT).is_some() && run("id", &["-u", ACCOUNT]).is_ok() {
        return Ok(false);
    }
    let nologin = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/bin/false");
    run(
        "useradd",
        &[
            "--system",
            "--no-create-home",
            "--user-group",
            "--shell",
            nologin,
            ACCOUNT,
        ],
    )?;
    Ok(true)
}

/// Copies this executable to `BIN_PATH` unless it already is that file.
/// Returns where the service will run it from. A dedicated copy kept for the
/// certbot hook is updated too, so renewals check with the same build.
pub fn install_binary() -> Res<PathBuf> {
    let me = std::env::current_exe().map_err(|e| format!("current executable: {e}"))?;
    let target = PathBuf::from(BIN_PATH);
    let same = std::fs::canonicalize(&target).is_ok_and(|t| std::fs::canonicalize(&me).is_ok_and(|m| m == t));
    if !same {
        copy_binary(&me, &target, &|_| true)?;
    }
    if Path::new(HOOK_BIN_PATH).exists() {
        copy_binary(&me, Path::new(HOOK_BIN_PATH), &root_only)?;
    }
    Ok(target)
}

/// Where the certbot hook gets its own copy when `BIN_PATH` is taken.
pub const HOOK_BIN_PATH: &str = "/usr/local/libexec/reality-ktls/reality-ktls";

/// The binary the certbot hook (run as root) should use. It is always a
/// root-owned copy no one else can replace: `BIN_PATH` when it is free, or
/// already this build and safe; otherwise a dedicated copy at
/// `HOOK_BIN_PATH`, so another install at `BIN_PATH` (a v1 unit runs it with
/// its own config) is never replaced, and a user's checkout is never run.
pub fn binary_for_hook() -> Res<PathBuf> {
    let me = std::env::current_exe().map_err(|e| format!("current executable: {e}"))?;
    let trusted = |p: &Path| root_only(p) && p.parent().is_none_or(root_controlled);
    match hook_binary(&me, Path::new(BIN_PATH), Path::new(HOOK_BIN_PATH), &trusted) {
        HookBinary::Use(p) => Ok(p),
        HookBinary::Copy(p) => {
            copy_binary(&me, &p, &root_only)?;
            Ok(p)
        }
    }
}

/// Owned by root and writable by no one else.
fn root_only(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// `dir` and every directory above it are `root_only`: nothing in it can be
/// replaced by anyone but root.
fn root_controlled(dir: &Path) -> bool {
    dir.ancestors().all(root_only)
}

#[derive(Debug, PartialEq)]
enum HookBinary {
    Use(PathBuf),
    Copy(PathBuf),
}

fn hook_binary(me: &Path, target: &Path, own: &Path, trusted: &dyn Fn(&Path) -> bool) -> HookBinary {
    // Anything at `target`, a dangling symlink included, belongs to someone.
    if std::fs::symlink_metadata(target).is_err() {
        return HookBinary::Copy(target.to_path_buf());
    }
    let me = std::fs::canonicalize(me).unwrap_or_else(|_| me.to_path_buf());
    // The same build: this file, or a copy of it (setup installed the
    // service from a download a moment ago).
    let same_build = |t: &Path| t == me || std::fs::read(t).is_ok_and(|a| std::fs::read(&me).is_ok_and(|b| a == b));
    match std::fs::canonicalize(target) {
        Ok(t) if same_build(&t) && trusted(&t) => HookBinary::Use(target.to_path_buf()),
        _ => HookBinary::Copy(own.to_path_buf()),
    }
}

/// Copies `from` to `to` (0755, parent directories created 0755) through a
/// temporary name and a rename: replacing a running binary in place fails
/// with ETXTBSY. Every directory above `to` must pass `dir_ok`, so a copy a
/// root hook will run cannot sit where someone else could swap it.
fn copy_binary(from: &Path, to: &Path, dir_ok: &dyn Fn(&Path) -> bool) -> Res<()> {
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
    let tmp = to.with_extension("new");
    std::fs::copy(from, &tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, to).map_err(|e| format!("{}: {e}", to.display()))
}

pub fn write_unit(bin: &Path, config: &Path) -> Res<()> {
    std::fs::write(UNIT_PATH, unit_text(bin, config)).map_err(|e| format!("{UNIT_PATH}: {e}"))?;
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
    std::fs::write(MODULES_LOAD, "tls\n").map_err(|e| format!("{MODULES_LOAD}: {e}"))
}

pub fn remove_unit() -> Res<()> {
    let _ = systemctl(&["disable", "--now", SERVICE]);
    if unit_installed() {
        std::fs::remove_file(UNIT_PATH).map_err(|e| format!("{UNIT_PATH}: {e}"))?;
    }
    let _ = std::fs::remove_file(MODULES_LOAD);
    systemctl(&["daemon-reload"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hook_only_runs_a_copy_no_one_else_controls() {
        let dir = std::env::temp_dir().join(format!("rk-hookbin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (me, target, own) = (dir.join("checkout"), dir.join("installed"), dir.join("own"));
        std::fs::write(&me, "v2").unwrap();
        let yes = |_: &Path| true;
        let no = |_: &Path| false;
        let copy_own = HookBinary::Copy(own.clone());

        assert_eq!(
            hook_binary(&me, &target, &own, &yes),
            HookBinary::Copy(target.clone()),
            "a free path is taken"
        );
        std::os::unix::fs::symlink(dir.join("gone"), &target).unwrap();
        assert_eq!(
            hook_binary(&me, &target, &own, &yes),
            copy_own,
            "a dangling symlink is someone's"
        );
        std::fs::remove_file(&target).unwrap();
        std::fs::write(&target, "v1").unwrap();
        assert_eq!(hook_binary(&me, &target, &own, &yes), copy_own, "another binary stays");
        std::fs::remove_file(&target).unwrap();
        std::os::unix::fs::symlink(&me, &target).unwrap();
        assert_eq!(
            hook_binary(&me, &target, &own, &no),
            copy_own,
            "a link to a replaceable file is not run"
        );
        assert_eq!(
            hook_binary(&me, &target, &own, &yes),
            HookBinary::Use(target.clone()),
            "installed and safe"
        );
        std::fs::remove_file(&target).unwrap();
        std::fs::write(&target, "v2").unwrap();
        assert_eq!(
            hook_binary(&me, &target, &own, &yes),
            HookBinary::Use(target.clone()),
            "a copy of this build"
        );
        assert_eq!(
            hook_binary(&me, &target, &own, &no),
            copy_own,
            "but not a replaceable one"
        );

        copy_binary(&me, &dir.join("sub/dir/bin"), &|_| true).unwrap();
        assert_eq!(std::fs::read(dir.join("sub/dir/bin")).unwrap(), b"v2");
        let e = copy_binary(&me, &dir.join("other/bin"), &|d| !d.ends_with("other")).unwrap_err();
        assert!(e.contains("other: must be owned by root"), "{e}");
        assert!(
            !dir.join("other/bin").exists(),
            "nothing is copied into a directory others control"
        );
        // /tmp (sticky, writable by all) can never hold the hook's binary.
        assert!(!root_controlled(&std::env::temp_dir()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_unit_follows_the_paths() {
        let u = unit_text(Path::new("/opt/rk/bin"), Path::new("/srv/rk.toml"));
        assert!(u.contains("ExecStart=/opt/rk/bin run -c /srv/rk.toml"), "{u}");
        assert!(u.contains("ExecStartPre=/opt/rk/bin check -c /srv/rk.toml"), "{u}");
        assert!(!u.contains(DEFAULT_CONFIG));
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
