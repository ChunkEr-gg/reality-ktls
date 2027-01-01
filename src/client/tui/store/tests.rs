use std::os::unix::fs::PermissionsExt;

use super::*;

#[test]
fn the_lock_never_changes_the_permissions_of_another_file() {
    for symlink in [true, false] {
        let dir = crate::test_dir();
        let target = dir.path().join("other");
        let lock = dir.path().join("client.lock");
        std::fs::write(&target, b"unrelated").unwrap();
        std::fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        if symlink {
            std::os::unix::fs::symlink(&target, &lock).unwrap();
        } else {
            std::fs::hard_link(&target, &lock).unwrap();
        }
        assert!(Store::open_at(dir.path().into()).is_err());
        assert_eq!(target.metadata().unwrap().permissions().mode() & 0o777, 0o644);
    }
}

#[test]
fn saved_settings_obey_the_same_rules_as_the_form() {
    for invalid in [
        "listen = '0.0.0.0:1080'",
        "listen = '[::]:1080'",
        "listen = '127.0.0.1:8080'",
        "[settings]\nhttp_listen = '192.0.2.1:8080'",
        "[settings]\nspare_tunnels = 257",
        "[settings]\nmax_connections = 0",
        "[settings]\nmax_connections = 65537",
        "surprise = 1",
    ] {
        assert!(Store::decode(invalid).is_err(), "{invalid}");
    }
    let book = Store::decode("listen = '[::1]:0'\n[settings]\nxudp = false\nspare_tunnels = 0").unwrap();
    assert_eq!(book.listen, "[::1]:0".parse().unwrap());
    assert_eq!(
        book.settings,
        Settings {
            spare_tunnels: 0,
            ..Settings::default()
        }
    );
    let book = Store::decode("[settings.routing]\nprivate_direct = false\nblock = ['no rule']").unwrap();
    assert!(!book.settings.routing.private_direct && book.settings.routing.proxy_by_default);
    // Without the HTTP proxy its address is free for SOCKS5.
    Store::decode("listen = '127.0.0.1:8080'\n[settings]\nhttp = false").unwrap();
}

#[test]
fn a_file_of_the_former_desktop_client_loads_and_can_be_saved() {
    let old = format!(
        "listen = '127.0.0.1:1081'\n[[profiles]]\nlabel = 'home'\nlink = '{LINK}?security=tls'\n\
         results = ['12 ms', '', '', '']\n[settings]\nauto_start = true\ntun = false\n\
         log_connections = true\ntimeout = 10\nbypass_lan = false\ndirect_domains = ''\n\
         dns = '1.1.1.1'\nresolve_domains = false\n"
    );
    let dir = crate::test_dir();
    std::fs::write(dir.path().join("client.toml"), old).unwrap();
    let (mut store, book) = Store::open_at(dir.path().into()).unwrap();
    assert_eq!(book.listen.port(), 1081);
    assert_eq!(book.profiles[0].label, "home");
    assert_eq!(book.settings, Settings::default());
    store.save(&book).unwrap();
    drop(store);
    let (_, again) = Store::open_at(dir.path().into()).unwrap();
    assert_eq!(again.profiles[0].link, book.profiles[0].link);
}

const REALITY: &str = "vless://bbbbbbbb-1111-4111-8111-111111111111@server.test:443?security=reality\
    &sni=www.example.com&pbk=B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY&sid=01ab&flow=xtls-rprx-vision";

#[test]
fn links_are_found_wherever_they_are_pasted_from() {
    let a = format!("{LINK}?security=tls");
    for (text, want) in [
        (format!("{a}\n{REALITY}#x\n"), vec![a.clone(), format!("{REALITY}#x")]),
        (format!("{a}\r\n\r\n  {a}#two\r\n"), vec![a.clone(), format!("{a}#two")]),
        (format!("{a}\r{REALITY}\r"), vec![a.clone(), REALITY.into()]),
        (format!("{a} {REALITY}"), vec![a.clone(), REALITY.into()]),
        (format!("{a}{REALITY}"), vec![a.clone(), REALITY.into()]),
        (
            format!("{a}#My home server \n"),
            vec![format!("{a}#My%20home%20server")],
        ),
        (format!("{a}#one {a}#two"), vec![format!("{a}#one"), format!("{a}#two")]),
        (format!("link: \"{a}#q\", next"), vec![format!("{a}#q")]),
        (format!("`{a}`"), vec![a.clone()]),
        ("no links, only VLESS talk".into(), vec![]),
    ] {
        assert_eq!(find_links(&text), want, "{text:?}");
    }
}

#[test]
fn a_pin_applies_to_the_tls_links_of_an_import() {
    let pin = "ab".repeat(32);
    let both = format!("{REALITY}#one\n{LINK}?security=tls#two\n{LINK}?security=none#three");
    let read = import(&both, &pin).unwrap();
    let [Ok(reality), Ok(tls), Err(_)] = &read[..] else {
        panic!("{} links", read.len());
    };
    assert_eq!((reality.label.as_str(), &reality.pin), ("one", &None));
    assert_eq!(reality.details.security, "REALITY + Vision, as Chrome");
    assert_eq!((tls.label.as_str(), tls.effective_pin()), ("two", Some([0xab; 32])));
    assert_eq!(tls.details.security, "TLS 1.3");

    for (fp, shown) in [("safari", "as Safari"), ("random", "as any browser")] {
        let read = import(&format!("{REALITY}&fp={fp}"), "").unwrap();
        let security = &read[0].as_ref().ok().unwrap().details.security;
        assert!(security.ends_with(shown), "{security}");
    }

    let error = |text, pin| import(text, pin).err().unwrap();
    assert!(error("nothing here", "").contains("vless://"));
    // It would be ignored without a word.
    assert!(error(REALITY, &pin).contains("TLS"));
    assert!(import(&both, "ab").unwrap()[1].is_err());
}

#[test]
fn names_are_decoded_and_harmless() {
    for (fragment, label) in [
        ("Test%20server", "Test server"),
        ("%F0%9F%87%AD%F0%9F%87%B0%20HK", "\u{1f1ed}\u{1f1f0} HK"),
        ("100%", "100%"),
        ("%zz%4", "%zz%4"),
        ("%+1", "%+1"),
        ("a%1B%5B31mb", "a[31mb"),
        ("%FF", "\u{fffd}"),
        ("", "server.test:443"),
    ] {
        let profile = SavedProfile::new("", &format!("{LINK}?security=tls#{fragment}"), "").unwrap();
        assert_eq!(profile.label, label, "{fragment}");
    }
}

#[test]
fn the_profile_store_only_reads_regular_files() {
    let dir = crate::test_dir();
    std::os::unix::fs::symlink("/dev/null", dir.path().join("client.toml")).unwrap();
    assert!(Store::open_at(dir.path().into()).is_err());
}

#[test]
fn saving_does_not_break_a_link_to_a_profile_file() {
    for symlink in [true, false] {
        let dir = crate::test_dir();
        let original = dir.path().join("managed.toml");
        let path = dir.path().join("client.toml");
        std::fs::write(&original, "# managed\n").unwrap();
        if symlink {
            std::os::unix::fs::symlink(&original, &path).unwrap();
        } else {
            std::fs::hard_link(&original, &path).unwrap();
        }
        let (mut store, mut book) = Store::open_at(dir.path().into()).unwrap();
        book.listen.set_port(9090);
        assert!(store.save(&book).is_err());
        assert_eq!(path.metadata().unwrap().ino(), original.metadata().unwrap().ino());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "# managed\n");
    }
}

#[test]
fn a_link_to_the_directory_keeps_the_lock_and_updates_the_real_store() {
    let root = crate::test_dir();
    let dir = root.path().join("managed");
    let link = root.path().join("linked");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, Permissions::from_mode(0o750)).unwrap();
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    let (mut store, mut book) = Store::open_at(link).unwrap();
    assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o750);
    assert!(Store::open_at(dir.clone()).is_err());
    book.listen.set_port(9090);
    store.save(&book).unwrap();
    drop(store);
    assert_eq!(Store::open_at(dir).unwrap().1.listen, book.listen);
}

#[test]
fn an_extra_link_to_the_open_lock_prevents_a_save() {
    let dir = crate::test_dir();
    let (mut store, book) = Store::open_at(dir.path().into()).unwrap();
    std::fs::hard_link(dir.path().join("client.lock"), dir.path().join("other")).unwrap();
    assert!(store.save(&book).is_err());
    assert!(!store.path.exists());
}

#[test]
fn saving_preserves_external_profile_edits_creations_and_deletions() {
    let dir = crate::test_dir();
    let (mut store, book) = Store::open_at(dir.path().into()).unwrap();
    std::fs::write(&store.path, "# external\n").unwrap();
    assert!(store.save(&book).is_err());
    assert_eq!(std::fs::read_to_string(&store.path).unwrap(), "# external\n");
    drop(store);

    let (mut store, book) = Store::open_at(dir.path().into()).unwrap();
    store.save(&book).unwrap();
    // The same instance can save repeatedly.
    store.save(&book).unwrap();
    std::fs::write(&store.path, "# replaced\n").unwrap();
    assert!(store.save(&book).is_err());
    assert_eq!(std::fs::read_to_string(&store.path).unwrap(), "# replaced\n");
    std::fs::remove_file(&store.path).unwrap();
    assert!(store.save(&book).is_err());
    assert!(!store.path.exists());
}

#[test]
fn replacing_the_lock_cannot_create_two_writers() {
    let dir = crate::test_dir();
    let (mut old, book) = Store::open_at(dir.path().into()).unwrap();
    std::fs::remove_file(dir.path().join("client.lock")).unwrap();
    let (mut new, _) = Store::open_at(dir.path().into()).unwrap();
    assert!(old.save(&book).is_err());
    assert!(!old.path.exists());
    new.save(&book).unwrap();
}

#[test]
fn profiles_round_trip_privately_and_exclude_other_writers() {
    let dir = crate::test_dir();
    let (mut store, mut book) = Store::open_at(dir.path().into()).unwrap();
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
    assert_eq!(profile.details.parsed.name.to_str(), "server.test");
    assert_eq!(profile.pin.as_deref(), Some(pin.as_str()));
}

const LINK: &str = "vless://aaaaaaaa-1111-4111-8111-111111111111@server.test:443";

#[test]
fn duplicate_identity_ignores_order_fragment_and_external_pin_spelling() {
    let pin = "ab".repeat(32);
    let link = format!("{LINK}?security=tls&alpn=h2&pinnedPeerCertSha256={pin}#first");
    let other = format!("{LINK}/?alpn=h2&security=tls#second");
    let mut book = Book::default();
    book.insert(SavedProfile::new("", &link, "").unwrap(), None).unwrap();
    let duplicate = SavedProfile::new("", &other, &pin.to_uppercase()).unwrap();
    assert!(book.insert(duplicate.clone(), None).is_err());
    book.insert(duplicate, Some(0)).unwrap();
    assert_eq!(book.profiles.len(), 1);
    assert!(
        book.insert(SavedProfile::new("", &other, &"cd".repeat(32)).unwrap(), None)
            .is_ok()
    );
}

#[test]
fn duplicate_checks_use_decoded_ids_and_hosts_but_preserve_extensions() {
    let first = format!("{LINK}?security=tls&mode=Case");
    let compact = first.replace('-', "").replace("server.test", "SERVER.TEST");
    let mut book = Book::default();
    let pin = "ab".repeat(32);
    for (original, alternative) in [
        (first.clone(), compact),
        (
            first.replace("server.test", "[::1]") + "&sni=server.test",
            first.replace("server.test", "[0:0:0:0:0:0:0:1]") + "&sni=Server.Test",
        ),
    ] {
        let profile = SavedProfile::new("one", &original, &pin).unwrap();
        let duplicate = SavedProfile::new("two", &alternative, &pin).unwrap();
        book.insert(profile, None).unwrap();
        assert!(book.insert(duplicate, None).is_err());
    }
    let different = SavedProfile::new("other", &first.replace("Case", "case"), &pin).unwrap();
    book.insert(different, None).unwrap();
    assert_eq!(book.profiles.len(), 3);
}

#[test]
fn existing_equivalent_profiles_can_be_loaded_renamed_and_saved() {
    let uri = format!("{LINK}?security=tls");
    let mut book = Book::default();
    for link in [&uri, &uri.replace('-', "")] {
        book.profiles.push(SavedProfile::new("", link, "").unwrap());
    }
    let mut restored = Store::decode(&toml::to_string(&book).unwrap()).unwrap();
    let renamed = SavedProfile::new("renamed", &uri, "").unwrap();
    restored.insert(renamed.clone(), Some(1)).unwrap();
    let mut restored = Store::decode(&toml::to_string(&restored).unwrap()).unwrap();
    assert_eq!(restored.profiles.len(), 2);
    assert_eq!(restored.profiles[1].label, "renamed");
    assert!(restored.insert(renamed, None).is_err());
    let changed = SavedProfile::new("", &uri.replace(":443", ":8443"), "").unwrap();
    restored.insert(changed.clone(), Some(1)).unwrap();
    assert!(restored.insert(changed, Some(0)).is_err());
}

#[test]
fn query_values_with_separators_do_not_collide_with_extra_parameters() {
    let mut book = Book::default();
    for query in ["x=one%7Cy%3Dtwo", "x=one&y=two"] {
        let uri = format!("{LINK}?security=tls&{query}");
        book.insert(SavedProfile::new("", &uri, &"ab".repeat(32)).unwrap(), None)
            .unwrap();
    }
}

#[test]
fn importing_a_full_book_and_rejecting_overflow() {
    let mut book = Book::default();
    for i in 0..=MAX_PROFILES {
        let link = format!("{LINK}?security=tls&alpn=h2%2Chttp%2F1.1&node={i}#Test%20server");
        let profile = SavedProfile::new("", &link, &"ab".repeat(32)).unwrap();
        assert_eq!(book.insert(profile, None).is_ok(), i < MAX_PROFILES);
    }
    assert_eq!(book.profiles.len(), MAX_PROFILES);
}

#[test]
fn root_saves_for_the_owner_in_the_home_of_a_user() {
    let Some((home, user)) = crate::home_of_a_user() else {
        return;
    };
    let dir = home.path().join("Library/reality-ktls");
    for port in [1, 2] {
        let (mut store, mut book) = Store::open_at(dir.clone()).unwrap();
        book.listen.set_port(port);
        store.save(&book).unwrap();
        store.save(&book).unwrap();
        for (path, mode) in [
            (dir.parent().unwrap(), 0o700),
            (&dir, 0o700),
            (&dir.join("client.lock"), 0o600),
            (&dir.join("client.toml"), 0o600),
        ] {
            assert_eq!(crate::owner_and_mode(path), (user, mode), "{}", path.display());
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "something is left over");
    }
    // What an older client left to root can still be used, and is replaced.
    let path = dir.join("client.toml");
    for path in [&path, &dir.join("client.lock")] {
        std::os::unix::fs::chown(path, Some(0), Some(0)).unwrap();
    }
    let (mut store, book) = Store::open_at(dir).unwrap();
    assert_eq!(book.listen.port(), 2);
    store.save(&book).unwrap();
    assert_eq!(crate::owner_and_mode(&path), (user, 0o600));
}

#[test]
fn root_keeps_what_is_its_own_outside_the_home_of_a_user() {
    let Some((home, _)) = crate::home_of_a_user() else {
        return;
    };
    std::os::unix::fs::chown(home.path(), Some(0), Some(0)).unwrap();
    let dir = home.path().join("new/reality-ktls");
    let (mut store, book) = Store::open_at(dir.clone()).unwrap();
    store.save(&book).unwrap();
    for path in [&dir, &dir.join("client.lock"), &dir.join("client.toml")] {
        assert_eq!(crate::owner_and_mode(path).0.0, 0, "{}", path.display());
    }
}

/// Everything in a directory of root, to see whether it changes.
fn inventory(dir: &Path) -> Vec<String> {
    let paths = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path());
    let mut all: Vec<_> = paths
        .chain([dir.into()])
        .map(|path| {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            format!("{} {:?} {text}", path.display(), crate::owner_and_mode(&path))
        })
        .collect();
    all.sort();
    all
}

#[test]
fn no_link_leads_root_out_of_the_home_of_a_user() {
    use std::os::unix::fs::{lchown, symlink};
    let Some((home, user)) = crate::home_of_a_user() else {
        return;
    };
    let outside = crate::test_dir();
    for name in ["client.lock", "client.toml", "other"] {
        std::fs::write(outside.path().join(name), "# root\n").unwrap();
        std::fs::set_permissions(outside.path().join(name), Permissions::from_mode(0o644)).unwrap();
    }
    std::fs::set_permissions(outside.path(), Permissions::from_mode(0o755)).unwrap();
    let before = inventory(outside.path());
    let link = |target: &Path, link: &Path| {
        symlink(target, link).unwrap();
        lchown(link, Some(user.0), Some(user.1)).unwrap();
    };

    // The directory, or the one above it.
    let config = home.path().join("config");
    link(outside.path(), &config);
    assert!(Store::open_at(config.clone()).is_err());
    assert!(Store::open_at(config.join("reality-ktls")).is_err());
    assert_eq!(inventory(outside.path()), before);

    // The lock.
    let dir = home.path().join("dir");
    drop(Store::open_at(dir.clone()).unwrap());
    let lock = dir.join("client.lock");
    for hard in [false, true] {
        std::fs::remove_file(&lock).unwrap();
        match hard {
            true => std::fs::hard_link(outside.path().join("other"), &lock).unwrap(),
            false => link(&outside.path().join("other"), &lock),
        }
        assert!(Store::open_at(dir.clone()).is_err());
        assert_eq!(inventory(outside.path()), before);
    }
    std::fs::remove_file(&lock).unwrap();

    // The file. It can be read, like one that another tool manages.
    for hard in [false, true] {
        let path = dir.join("client.toml");
        match hard {
            true => std::fs::hard_link(outside.path().join("other"), &path).unwrap(),
            false => link(&outside.path().join("other"), &path),
        }
        let (mut store, book) = Store::open_at(dir.clone()).unwrap();
        assert!(store.save(&book).is_err());
        assert_eq!(inventory(outside.path()), before);
        std::fs::remove_file(&path).unwrap();
    }

    // The directory, once the client has it open.
    let (mut store, book) = Store::open_at(dir.clone()).unwrap();
    std::fs::rename(&dir, home.path().join("away")).unwrap();
    link(outside.path(), &dir);
    assert!(store.save(&book).is_err());
    assert_eq!(inventory(outside.path()), before);

    // A link to what is the user's own still works.
    std::fs::remove_file(&dir).unwrap();
    link(&home.path().join("away"), &dir);
    store.save(&book).unwrap();
    assert_eq!(
        crate::owner_and_mode(&home.path().join("away/client.toml")),
        (user, 0o600)
    );
}
