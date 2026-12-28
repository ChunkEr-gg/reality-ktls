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
