use super::*;
use crate::cli::term::tests::{output, scripted};

/// A throwaway menu configuration. The directory is removed on drop, so a
/// failing assertion (which unwinds before any explicit cleanup) leaves
/// nothing behind in the temp directory.
struct TempConfig {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

impl std::ops::Deref for TempConfig {
    type Target = std::path::Path;
    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl AsRef<std::path::Path> for TempConfig {
    fn as_ref(&self) -> &std::path::Path {
        &self.path
    }
}

fn temp_config(name: &str) -> TempConfig {
    let dir = tempfile::Builder::new()
        .prefix(&format!("rk-menu {name} "))
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let (private, _) = crate::crypto::generate_x25519();
    let text = format!(
        "listen = [\"[::]:443\"]\npublic_address = \"203.0.113.7\"\n\n[reality]\nprivate_key = \"{}\"\ncovers = [\"127.0.0.1:1\"]\nserver_names = [\"cover.test\"]\n\n[[users]]\nname = \"alice\"\nuuid = \"{}\"\n",
        util::base64url_encode(&private),
        util::format_uuid(&util::random_uuid())
    );
    let path = dir.path().join("config.toml");
    std::fs::write(&path, text).unwrap();
    TempConfig { _dir: dir, path }
}

#[test]
fn saving_an_address_cannot_overwrite_a_change_during_the_prompt() {
    let path = temp_config("link-conflict");
    let (mut doc, _) = load(&path).unwrap();
    doc.unset(None, "public_address");
    let original = doc.text();
    std::fs::write(&path, &original).unwrap();
    let config = crate::config::load(&path).unwrap();
    doc.set(None, "public_address", "other.example.org").unwrap();
    std::fs::write(&path, doc.text()).unwrap();
    let mut t = scripted("new.example.org\ny\n");
    let error = link_address(&mut t, &path, &original, &config).unwrap_err();
    assert!(error.contains("changed since it was read"), "{error}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
    assert!(!files::backup_path(&path).exists());
}

#[test]
fn everyone_prints_the_same_links_as_individual_choices_in_file_order() {
    let path = temp_config("everyone");
    let (mut doc, _) = load(&path).unwrap();
    doc.add_user("bob", &util::format_uuid(&util::random_uuid())).unwrap();
    std::fs::write(&path, doc.text()).unwrap();
    let select = |answer| {
        let mut t = scripted(answer);
        share(&mut t, &path).unwrap();
        let text = output(&t);
        text.split_once("Links for [1]: ").unwrap().1.to_owned()
    };
    let alice = select("1\n");
    let bob = select("2\n");
    assert!(alice.starts_with("alice (reality)\n  vless://"));
    assert!(bob.starts_with("bob (reality)\n  vless://"));
    assert_eq!(select("3\n"), format!("{alice}{bob}"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
}

#[test]
fn default_user_name_fills_the_first_gap_and_rejects_a_taken_name() {
    let path = temp_config("user-gap");
    let (mut doc, _) = load(&path).unwrap();
    for name in ["user3", "user1", "user02"] {
        doc.add_user(name, &util::format_uuid(&util::random_uuid())).unwrap();
    }
    std::fs::write(&path, doc.text()).unwrap();
    let mut t = scripted("user3\n");
    assert!(add_user(&mut t, &path).is_err());
    let text = output(&t);
    assert_eq!(text.matches("Name [user2]").count(), 2, "{text}");
    assert!(text.contains("already exists"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
}

#[test]
fn external_edits_are_private_and_never_overwrite_a_concurrent_change() {
    let path = temp_config("external-conflict");
    let script = r#"set -eu
test "$1" != "$2"
test "$(stat -c %a "$2" 2>/dev/null || stat -f %Lp "$2")" = 600
echo '# editor' >> "$2"
echo '# another writer' >> "$1"
"#;
    let mut t = scripted("n\n");
    let result = edit_with(
        &mut t,
        &path,
        Command::new("sh").args(["-c", script, "editor"]).arg(path.as_ref()),
    );
    assert!(result.unwrap_err().contains("changed since it was read"));
    let live = std::fs::read_to_string(&path).unwrap();
    assert!(live.contains("another writer") && !live.contains("# editor"));
    assert!(!files::backup_path(&path).exists());
    assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn a_failed_editor_cannot_modify_the_live_config() {
    let path = temp_config("editor-failed");
    let before = std::fs::read(&path).unwrap();
    let mut t = scripted("n\n");
    let mut editor = Command::new("sh");
    editor.args(["-c", "echo '# unsaved' >> \"$1\"; exit 1", "editor"]);
    assert!(edit_with(&mut t, &path, &mut editor).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!files::backup_path(&path).exists());
}

#[test]
fn a_replaced_draft_must_be_a_regular_file() {
    let path = temp_config("editor-link");
    let before = std::fs::read(&path).unwrap();
    for script in [r#"rm -- "$2" && ln -s -- "$1" "$2""#, r#"rm -- "$2" && mkfifo "$2""#] {
        let mut editor = Command::new("sh");
        editor.args(["-c", script, "editor"]).arg(path.as_ref());
        let error = edit_with(&mut scripted(""), &path, &mut editor).unwrap_err();
        assert!(error.contains("reading edited draft"), "{error}");
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!files::backup_path(&path).exists());
}

#[test]
fn two_writers_cannot_both_commit_the_same_original() {
    let path = temp_config("two-writers");
    let original = std::fs::read_to_string(&path).unwrap();
    let start = std::sync::Barrier::new(2);
    let writes = std::thread::scope(|scope| {
        let workers = ["warn", "error"].map(|level| {
            let mut doc = Doc::new(&original).unwrap();
            doc.set(None, "log_level", level).unwrap();
            let (path, start) = (&path, &start);
            scope.spawn(move || {
                start.wait();
                actions::save(&mut scripted(""), path, &doc)
            })
        });
        workers.map(|worker| worker.join().unwrap())
    });
    assert_eq!(
        writes
            .iter()
            .filter(|r| matches!(r, Ok(Some(actions::EditApply::Reload))))
            .count(),
        1,
        "{writes:?}"
    );
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), original);
    assert!(crate::config::load(&path).unwrap().log_level < 2);
}

#[test]
fn saves_replace_the_target_atomically_and_keep_a_symlink() {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let path = temp_config("linked");
    let link = path.with_extension("link");
    std::os::unix::fs::symlink(path.file_name().unwrap(), &link).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let mut old = std::fs::File::open(&link).unwrap();
    let before = old.metadata().unwrap();
    let (mut doc, _) = load(&link).unwrap();
    doc.set(None, "log_level", "warn").unwrap();
    assert_eq!(
        actions::save(&mut scripted(""), &link, &doc).unwrap(),
        Some(actions::EditApply::Reload)
    );
    let mut snapshot = String::new();
    old.read_to_string(&mut snapshot).unwrap();
    assert_eq!(
        snapshot,
        doc.source(),
        "an open reader must retain its entire old snapshot"
    );
    assert!(link.is_symlink());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
    let after = path.metadata().unwrap();
    assert_eq!(
        (before.uid(), before.gid(), before.mode()),
        (after.uid(), after.gid(), after.mode())
    );
    assert_eq!(
        std::fs::read_to_string(files::backup_path(&link)).unwrap(),
        doc.source()
    );
}

#[test]
fn a_deleted_config_is_a_conflict() {
    let path = temp_config("removed");
    let (doc, _) = load(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(actions::save(&mut scripted(""), &path, &doc).is_err());
    assert!(!path.exists());
}

#[test]
fn menu_exits_normally_only_on_eof_or_an_explicit_exit() {
    let path = temp_config("io");
    run(&mut scripted(""), &path).unwrap();
    run(&mut scripted("q\n"), &path).unwrap();
    for input in [&b"\xff\n"[..], &b"1\n\xff\n"[..]] {
        let mut t = Term::new(std::io::Cursor::new(input), Vec::new(), false);
        let error = run(&mut t, &path).unwrap_err();
        assert!(error.starts_with("reading input:"), "{error}");
    }
}

#[test]
fn users_are_added_listed_and_removed_through_the_menu() {
    let path = temp_config("users");
    // Add bob with the generated uuid, list, remove alice (confirm), exit.
    let mut t = scripted("3\nbob\n\n\n1\n\n4\n1\ny\n\n0\n");
    run(&mut t, &path).unwrap();
    let out = output(&t);
    assert!(out.contains("vless://"), "links shown after adding: {out}");
    assert!(out.contains("bob (reality)"), "{out}");
    let c = crate::config::load(&path).unwrap();
    let names: Vec<&str> = c.users.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(names, ["bob"]);
    assert!(files::backup_path(&path).exists());
}

#[test]
fn a_listener_change_requires_restart() {
    let path = temp_config("restart-for-listen");
    let (mut doc, _) = load(&path).unwrap();
    doc.set(None, "listen", toml_edit::Array::from_iter(["[::]:8443"]))
        .unwrap();
    assert_eq!(
        actions::save(&mut scripted(""), &path, &doc).unwrap(),
        Some(actions::EditApply::Restart)
    );
}

#[test]
fn a_failed_preflight_can_be_cancelled_or_saved_without_applying() {
    let path = temp_config("preflight");
    let (mut doc, _) = load(&path).unwrap();
    doc.set(None, "log_file", ".").unwrap();
    assert_eq!(actions::save(&mut scripted("n\n"), &path, &doc).unwrap(), None);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.source());
    assert!(!files::backup_path(&path).exists());
    assert_eq!(
        actions::save(&mut scripted("y\n"), &path, &doc).unwrap(),
        Some(actions::EditApply::Manual)
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
    assert_eq!(
        std::fs::read_to_string(files::backup_path(&path)).unwrap(),
        doc.source()
    );
}

#[test]
fn menu_rejects_monitor_port_before_saving_or_restarting() {
    let path = temp_config("monitor-port");
    let source = format!(
        "metrics_listen = \"127.0.0.1:9108\"\n{}",
        std::fs::read_to_string(&path).unwrap()
    );
    std::fs::write(&path, &source).unwrap();
    let mut t = scripted("9108\nn\n");
    assert!(change_port(&mut t, &path).unwrap_err().contains("overlaps"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert!(!files::backup_path(&path).exists());
    assert!(!output(&t).contains("Restart"));
    let (mut doc, _) = load(&path).unwrap();
    doc.set(None, "listen", toml_edit::Array::from_iter(["[::]:9108"]))
        .unwrap();
    std::fs::write(&path, doc.text()).unwrap();
    let mut t = scripted("");
    check(&mut t, &path).unwrap();
    assert!(output(&t).contains("Standalone startup would fail"), "{}", output(&t));
}

#[test]
fn unchanged_activated_bindings_warn_and_preserve_unrelated_edits() {
    let path = temp_config("activated-menu-edit");
    let source = std::fs::read_to_string(&path).unwrap();
    let source = format!("metrics_listen = \"127.0.0.1:443\"\n{source}");
    std::fs::write(&path, &source).unwrap();
    let mut doc = Doc::new(&source).unwrap();
    doc.set(None, "log_level", "debug").unwrap();
    let mut t = scripted("");
    assert_eq!(
        actions::save(&mut t, &path, &doc).unwrap(),
        Some(actions::EditApply::Reload)
    );
    assert!(output(&t).contains("Standalone startup would fail"));

    let previous = std::fs::read_to_string(&path).unwrap();
    let standalone = previous
        .lines()
        .filter(|line| !line.starts_with("metrics_listen"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(files::backup_path(&path), &standalone).unwrap();
    let out = replace_in_editor(&path, &previous.replace("debug", "info"), "n\n");
    assert!(out.contains("Standalone startup would fail"));
    assert!(!out.contains("Keep the previous version"));
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), standalone);
    assert_eq!(
        std::fs::read_to_string(path.with_extension("toml.previous")).unwrap(),
        previous
    );
    assert!(std::fs::read_to_string(&path).unwrap().contains("log_level = \"info\""));
}

fn replace_in_editor(path: &Path, next: &str, answers: &str) -> String {
    let input = path.with_extension("fixture");
    std::fs::write(&input, next).unwrap();
    let mut t = scripted(answers);
    edit_with(&mut t, path, Command::new("cp").arg(input)).unwrap();
    output(&t)
}

#[test]
fn retained_overlap_does_not_replace_the_working_backup() {
    let path = temp_config("rejected-listener-draft");
    let good = std::fs::read_to_string(&path).unwrap();
    let draft = format!("metrics_listen = \"127.0.0.1:443\"\n{good}");
    let out = replace_in_editor(&path, &draft, "n\nn\n");
    assert!(out.contains("Keep the previous version"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), draft);
    let revised = format!("log_level = \"debug\"\n{draft}");
    replace_in_editor(&path, &revised, "n\n");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), revised);
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
    assert_eq!(
        std::fs::read_to_string(path.with_extension("toml.previous")).unwrap(),
        draft
    );

    let mut doc = Doc::new(&revised).unwrap();
    doc.set(None, "log_level", "info").unwrap();
    assert_eq!(
        actions::save(&mut scripted(""), &path, &doc).unwrap(),
        Some(actions::EditApply::Reload)
    );
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
}

#[test]
fn repairing_invalid_edits_preserves_both_bootable_snapshots() {
    let path = temp_config("editor-preserves-recovery-pair");
    let standalone = std::fs::read_to_string(&path).unwrap();
    let active = format!("metrics_listen = \"127.0.0.1:443\"\n{standalone}");
    std::fs::write(files::backup_path(&path), &standalone).unwrap();
    std::fs::write(&path, &active).unwrap();
    let invalid = format!("log_level = \"verbose\"\n{active}");
    replace_in_editor(&path, &invalid, "n\n");
    let another = format!("{invalid}# still invalid\n");
    replace_in_editor(&path, &another, "n\n");
    replace_in_editor(&path, &active, "n\n");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), active);
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), standalone);
    assert_eq!(
        std::fs::read_to_string(path.with_added_extension("previous")).unwrap(),
        active
    );
    assert_eq!(
        std::fs::read_to_string(path.with_added_extension("draft")).unwrap(),
        another
    );
}

#[test]
fn installing_certificates_protects_existing_overflow_snapshots() {
    use crate::ktls::accept::fixture::{CERT, KEY};
    let path = temp_config("overflow-certificate");
    let dir = path.parent().unwrap();
    let standalone = std::fs::read_to_string(&path).unwrap();
    std::fs::write(files::backup_path(&path), &standalone).unwrap();
    std::fs::write(path.with_added_extension("previous"), &standalone).unwrap();
    let with_cert = |name: &str| {
        standalone.replace(
            "[[users]]",
            &format!("[ktls]\ndomains = [\"test.local\"]\ncert = \"{name}.pem\"\nkey = \"key.pem\"\n\n[[users]]"),
        )
    };
    std::fs::write(dir.join("key.pem"), KEY).unwrap();
    for (name, suffix) in [("first", "incomplete"), ("second", "incomplete.1")] {
        let text = with_cert(name);
        assert_eq!(files::config_tier(&path, &text), 1);
        std::fs::write(&path, &text).unwrap();
        files::edit(&path, &text, "next").unwrap();
        assert_eq!(
            std::fs::read_to_string(path.with_added_extension(suffix)).unwrap(),
            text
        );
        std::fs::write(dir.join(format!("{name}.pem")), CERT).unwrap();
        assert_eq!(files::config_tier(&path, &text), 3);
    }
    let pending = with_cert("pending");
    std::fs::write(&path, &pending).unwrap();
    files::edit(&path, &pending, "next").unwrap();
    assert_eq!(
        std::fs::read_to_string(path.with_added_extension("incomplete.2")).unwrap(),
        pending
    );
    assert_eq!(
        std::fs::read_to_string(path.with_added_extension("incomplete.1")).unwrap(),
        with_cert("second")
    );
    assert_eq!(
        std::fs::read_to_string(path.with_added_extension("incomplete")).unwrap(),
        with_cert("first")
    );
}

#[test]
fn replacement_config_can_be_saved_after_a_non_utf8_backup() {
    let path = temp_config("menu-binary-backup");
    let original = std::fs::read_to_string(&path).unwrap();
    let backup = files::backup_path(&path);
    std::fs::write(&backup, [0xff, 0xfe, 0x23, 0]).unwrap();
    let mut doc = Doc::new(&original).unwrap();
    doc.set(None, "log_level", "debug").unwrap();
    assert_eq!(
        actions::save(&mut scripted(""), &path, &doc).unwrap(),
        Some(actions::EditApply::Reload)
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);
    // A real I/O error must still block the write.
    std::fs::remove_file(&backup).unwrap();
    std::fs::create_dir(&backup).unwrap();
    let mut second = Doc::new(&doc.text()).unwrap();
    second.set(None, "log_level", "info").unwrap();
    assert!(actions::save(&mut scripted(""), &path, &second).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
}

#[test]
fn repairing_a_draft_preserves_the_running_monitor() {
    let path = temp_config("repair-live-monitor");
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let good = format!(
        "metrics_listen = \"{}\"\n{}",
        held.local_addr().unwrap(),
        std::fs::read_to_string(&path).unwrap()
    );
    std::fs::write(&path, &good).unwrap();
    let bad = format!("log_level = \"verbose\"\n{good}");
    replace_in_editor(&path, &bad, "n\n");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
    let out = replace_in_editor(&path, &good, "n\n");
    assert!(out.contains("the edited config passed validation"), "{out}");
    assert!(!out.contains("Restart"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), good);
    // With broken TOML we cannot identify this occupied socket. Stage the
    // repaired file without offering an automatic restart or losing the backup.
    replace_in_editor(&path, "listen = [", "n\n");
    let out = replace_in_editor(&path, &good, "");
    assert!(out.contains("Check the occupied address"), "{out}");
    assert!(!out.contains("Restart"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), good);
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
}

#[test]
fn editor_refuses_a_monitor_on_an_occupied_undeclared_socket() {
    let path = temp_config("inherited-port-edit");
    let before = std::fs::read_to_string(&path).unwrap();
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = held.local_addr().unwrap();
    let out = replace_in_editor(&path, &format!("metrics_listen = \"{addr}\"\n{before}"), "y\n");
    assert!(out.contains("cannot bind proposed metrics_listen"));
    assert!(!out.contains("Restart"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
}

#[test]
fn settings_change_through_the_menu() {
    let path = temp_config("settings");
    // Port 8443, log level debug, block BitTorrent, keep the address,
    // an unknown item, then exit at end of input.
    let mut t = scripted("14\n8443\n\n16\n4\n\n17\ny\n\n15\n\n\nzz\n\n");
    run(&mut t, &path).unwrap();
    let out = output(&t);
    assert!(out.contains("no item `zz`"), "{out}");
    let c = crate::config::load(&path).unwrap();
    assert_eq!(c.listen[0].port(), 8443);
    assert_eq!(c.log_level, 3);
    assert!(c.outbound.block.bittorrent);
    // Enter at the address prompt keeps the current one ...
    assert_eq!(c.public_address.as_deref(), Some("203.0.113.7"));
    // ... and `-` removes it.
    let mut t = scripted("15\n-\n\n0\n");
    run(&mut t, &path).unwrap();
    assert_eq!(crate::config::load(&path).unwrap().public_address, None);
}

/// Two invalid edits kept in a row: the backup still holds the last
/// valid version, not the first invalid one.
#[test]
fn a_second_invalid_edit_keeps_the_good_backup() {
    let path = temp_config("edit");
    let good = std::fs::read_to_string(&path).unwrap();
    for draft in ["listen = [", "listen = ]"] {
        let out = replace_in_editor(&path, draft, "n\n");
        assert!(out.contains("the edited config is invalid"), "{out}");
    }
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
    // A valid repair next: the invalid draft it replaces is not backed up
    // over the good copy either.
    let out = replace_in_editor(&path, &format!("{good}# repaired\n"), "n\n");
    assert!(out.contains("the edited config passed validation"), "{out}");
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
}

/// A backup that only parses (its certificate moved) is not replaced
/// by a draft that does not parse, but is by one that parses too.
#[test]
fn a_parsing_backup_beats_an_unparseable_draft() {
    let path = temp_config("tiers");
    let good = std::fs::read_to_string(&path).unwrap();
    let moved = good.replace(
        "[[users]]",
        "[ktls]\ndomains = [\"vpn.example.org\"]\ncert = \"/moved/c.pem\"\nkey = \"/moved/k.pem\"\n\n[[users]]",
    );
    assert_eq!(files::config_tier(&path, &moved), 1);
    assert_eq!(files::config_tier(&path, "listen = ["), 0);
    assert_eq!(files::config_tier(&path, &good), 3);
    std::fs::write(files::backup_path(&path), &moved).unwrap();
    std::fs::write(&path, "listen = [").unwrap();
    files::edit(&path, "listen = [", "next").unwrap();
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), moved);
    let again = format!("{moved}# again\n");
    std::fs::write(&path, &again).unwrap();
    files::edit(&path, &again, "next").unwrap();
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), again);
}

/// With no backup yet, the replaced version is kept even if it no longer
/// passes `check` (its certificate moved, say): there is always a
/// previous version.
#[test]
fn the_first_backup_is_kept_even_when_it_no_longer_checks() {
    let path = temp_config("firstbak");
    let stale = "listen = [\"[::]:443\"]\n[ktls]\ncert = \"/moved/away.pem\"\n";
    std::fs::write(&path, stale).unwrap();
    files::edit(&path, stale, "next").unwrap();
    assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), stale);
}

#[test]
fn the_certificate_item_without_ktls_says_so() {
    let path = temp_config("cert");
    let mut t = scripted("22\n\n0\n");
    run(&mut t, &path).unwrap();
    assert!(output(&t).contains("REALITY needs no certificate"), "{}", output(&t));
}

/// Listeners on different ports are changed one at a time, and a change
/// that would collide with another listener is not saved.
#[test]
fn listeners_on_different_ports_change_one_at_a_time() {
    let path = temp_config("ports");
    let text = std::fs::read_to_string(&path).unwrap().replace(
        r#"listen = ["[::]:443"]"#,
        r#"listen = ["192.0.2.10:443", "192.0.2.10:8443"]"#,
    );
    std::fs::write(&path, text).unwrap();
    // Move the second to 9443; then try moving the first onto 9443 too.
    let mut t = scripted(
        "14
2
9443

14
1
9443

0
",
    );
    run(&mut t, &path).unwrap();
    let out = output(&t);
    assert!(out.contains("cannot both be bound"), "{out}");
    let c = crate::config::load(&path).unwrap();
    let ports: Vec<u16> = c.listen.iter().map(|a| a.port()).collect();
    assert_eq!(ports, [443, 9443]);
}

#[test]
fn the_last_user_cannot_be_removed() {
    let path = temp_config("last");
    let mut t = scripted("4\n\n0\n");
    run(&mut t, &path).unwrap();
    assert!(output(&t).contains("only user"));
}
