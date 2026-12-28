use super::*;

const KEY: &str = "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY";

#[test]
fn a_stream_at_the_limit_is_complete_and_one_extra_byte_is_an_error() {
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let stream = |data| {
        let (mut input, output) = UnixStream::pair().unwrap();
        input.write_all(data).unwrap();
        File::from(OwnedFd::from(output))
    };
    assert_eq!(read_bounded(stream(b"data"), 4).unwrap(), b"data");
    let e = read_bounded(stream(b"extra"), 4).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    let e = config_text(stream(&[0xff])).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    assert_eq!(config_bytes(stream(&[0xff])).unwrap(), [0xff]);
}

#[test]
fn oversized_configs_and_credentials_fail_before_parsing() {
    let dir = crate::test_dir();
    let path = dir.path().join("sparse");
    let file = std::fs::File::create(&path).unwrap();
    file.set_len((64 << 20) + 1).unwrap();
    assert!(matches!(read_file(&path), Err(e) if e.contains("64 MiB")));
    assert!(matches!(load(&path), Err(e) if e.contains("64 MiB")));
    file.set_len((4 << 20) + 1).unwrap();
    let text = "[reality]\nprivate_key_file='sparse'\ncovers=['a.example:443']\nserver_names=['a.example']\n";
    assert!(matches!(parse(text, dir.path()), Err(e) if e.contains("4 MiB") && e.contains("private_key_file")));
    assert!(matches!(crate::ktls::accept::cert_covers(&path, &[]), Err(e) if e.contains("4 MiB")));
}

#[test]
fn a_settings_link_must_still_point_to_a_file_on_reload() {
    let dir = crate::test_dir();
    let source = dir.path().join("source");
    let link = dir.path().join("linked");
    std::os::unix::fs::symlink("source", &link).unwrap();
    std::fs::write(&source, KEY).unwrap();
    assert_eq!(read_file(&link).unwrap(), KEY);
    std::fs::remove_file(&source).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    // Keep both ends open so a regression fails without hanging the test.
    let _pipe = std::fs::File::options().read(true).write(true).open(&source).unwrap();
    assert!(open_file(&link).unwrap_err().to_string().contains("regular file"));
    let text = "[reality]\nprivate_key_file='linked'\ncovers=['a.example:443']\nserver_names=['a.example']\n";
    let error = parse(text, dir.path()).unwrap_err();
    assert!(
        error.contains("private_key_file") && error.contains("regular file"),
        "{error}"
    );
}

#[test]
fn log_rotation_size_must_fit_in_bytes() {
    let config = |size, path| {
        let text = format!(
            "{path}\nlog_file_max_mb = {size}\n\
             [reality]\nprivate_key = '{KEY}'\ncovers = ['a:443']\nserver_names = ['a']\n\
             [[users]]\nname = 'alice'\nuuid = 'b831381d-6324-4d53-ad4f-8cda48b30811'\n"
        );
        parse(&text, Path::new("/"))
    };
    let max = u64::MAX / (1024 * 1024);
    let path = "log_file = 'service.log'";
    assert_eq!(
        config(max, path).unwrap().log_file.unwrap().max_bytes,
        max * 1024 * 1024
    );
    for path in ["", path] {
        for size in [0, max + 1, i64::MAX as u64] {
            assert!(matches!(config(size, path), Err(e) if e.contains("log_file_max_mb")));
        }
    }
}

#[test]
fn logs_and_rotations_do_not_overwrite_configuration_or_keys() {
    let dir = crate::test_dir();
    let dir = dir.path();
    let path = dir.join("config.toml");
    let private = dir.join("private");
    std::fs::write(&private, KEY).unwrap();
    std::fs::hard_link(&private, dir.join("same-key")).unwrap();
    std::os::unix::fs::symlink("config.toml", dir.join("redirect")).unwrap();
    let text = |log: &str| {
        format!(
            r#"log_file = "{log}"
log_file_keep = 3
[reality]
private_key_file = "private"
covers = ["www.example.com:443"]
server_names = ["www.example.com"]
[[users]]
name = "a"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
"#
        )
    };
    for log in [
        "config.toml",
        "./redirect",
        "private",
        "same-key",
        "missing/../config.toml",
    ] {
        std::fs::write(&path, text(log)).unwrap();
        let error = load(&path).unwrap_err();
        assert!(error.contains("log_file") && !error.contains(KEY), "{log}: {error}");
        assert!(snapshot(&path, Some(&[])).is_err());
    }
    assert!(!dir.join("missing").exists());
    std::fs::create_dir(dir.join("existing")).unwrap();
    std::fs::write(&path, text("existing/../logs/service.log")).unwrap();
    assert!(load(&path).is_ok());
    let log = dir.join("server");
    for suffix in ["1", "3", "4", "03", "+2", "0"] {
        let source = log.with_added_extension(suffix);
        std::fs::write(&source, text("server")).unwrap();
        assert_eq!(load(&source).is_err(), matches!(suffix, "1" | "3"), "{suffix}");
    }
    std::fs::write(&path, text("logs/private")).unwrap();
    assert!(load(&path).is_ok());
    assert!(!dir.join("logs").exists());
}

#[test]
fn minimal_config_parses_with_derived_short_id() {
    let text = format!(
        r#"
[reality]
private_key = "{KEY}"
covers = ["www.example.com:443"]
server_names = ["www.example.com"]

[[users]]
name = "a"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
"#
    );
    let c = parse(&text, Path::new("/")).unwrap();
    assert_eq!(c.listen, vec!["[::]:443".parse().unwrap()]);
    let r = c.reality.as_ref().unwrap();
    assert_eq!(c.users[0].short_id, derive_short_id(&r.private_key, &c.users[0].uuid));
    assert!(r.replay_retention() > r.max_time_diff * 2);
}

#[test]
fn the_example_placeholder_uuid_is_refused() {
    let text = "[ktls]\ndomains=[\"a.example\"]\ncert=\"c.pem\"\nkey=\"k.pem\"\n\
                [[users]]\nname=\"a\"\nuuid=\"00000000-0000-4000-8000-000000000000\"\n";
    let e = parse(text, Path::new("/")).unwrap_err();
    assert!(e.contains("example placeholder"), "got: {e}");
}

/// The unit runs unprivileged and can only read files under
/// `/etc/reality-ktls`, so the example must not point anywhere else.
/// The shipped example must be valid TOML, and its cert and key must each
/// live where the unit can read them.
///
/// It is deliberately not deployable as-is: `reality.private_key_file` is
/// read during parsing, so a full `parse()` stops on the missing key file
/// before it ever reaches the placeholder uuid. It is a template, and this
/// test can only pin the parts that do not need a configured host.
#[test]
fn the_example_config_is_valid_toml_with_a_cert_and_a_key_in_the_service_directory() {
    let text = include_str!("../../deploy/config.example.toml");
    // A typo is invisible to a line scan, so check the syntax for real.
    let raw: RawConfig = toml::from_str(text).expect("the shipped example must be valid TOML");
    assert!(raw.reality.is_some(), "example must configure [reality]");
    assert!(raw.ktls.is_some(), "example must configure [ktls]");

    // Count cert and key separately: two cert lines are not a cert and a key.
    let mut cert = 0;
    let mut key = 0;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("cert = ") {
            assert!(
                rest.trim().trim_matches('"').starts_with("/etc/reality-ktls/"),
                "cert path is outside the unit's chown list: {rest}"
            );
            cert += 1;
        } else if let Some(rest) = line.strip_prefix("key = ") {
            assert!(
                rest.trim().trim_matches('"').starts_with("/etc/reality-ktls/"),
                "key path is outside the unit's chown list: {rest}"
            );
            key += 1;
        }
    }
    assert_eq!(cert, 1, "exactly one cert path");
    assert_eq!(key, 1, "exactly one key path");
}

#[test]
fn zero_limits_are_refused() {
    for (key, value) in [
        ("max_connections", "0"),
        ("idle_timeout_secs", "0"),
        ("client_hello_timeout_ms", "0"),
    ] {
        let text = format!(
            "{key}={value}\n[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\n\
             server_names=[\"a\"]\n[[users]]\nname=\"a\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
        );
        let e = parse(&text, Path::new("/")).unwrap_err();
        assert!(e.contains(key), "{key}=0 must be refused, got: {e}");
    }
}

/// Durations that would overflow an `Instant` (a panic, which aborts the
/// server on its first session) are refused, as is a public_address
/// carrying a port (every link would get a second one).
#[test]
fn huge_durations_and_a_public_address_port_are_refused() {
    for (key, value) in [
        ("idle_timeout_secs", "18446744073709551615"),
        ("client_hello_timeout_ms", "18446744073709551615"),
        ("handshake_timeout_ms", "700000000"),
        ("connect_timeout_ms", "700000000"),
        ("public_address", "\"vpn.example.org:8443\""),
    ] {
        let text = format!(
            "{key}={value}\n[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\n\
             server_names=[\"a\"]\n[[users]]\nname=\"a\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
        );
        let e = parse(&text, Path::new("/")).unwrap_err();
        assert!(e.contains(key), "{key}={value} must be refused, got: {e}");
    }
    let ok = format!(
        "public_address=\"2001:db8::1\"\n[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\n\
         server_names=[\"a\"]\n[[users]]\nname=\"a\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
    );
    assert!(parse(&ok, Path::new("/")).is_ok(), "an IPv6 literal is not a port");
    let dns = format!(
        "[dns]\nmax_ttl_secs=18446744073709551615\n[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\n\
         server_names=[\"a\"]\n[[users]]\nname=\"a\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
    );
    assert!(parse(&dns, Path::new("/")).unwrap_err().contains("dns.max_ttl_secs"));
}

#[test]
fn handshake_limits_have_defaults_and_bounds() {
    let with = |extra: &str| {
        let text = format!(
            "[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\nserver_names=[\"a\"]\n{extra}\n\
             [[users]]\nname=\"a\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
        );
        parse(&text, Path::new("/")).map(|c| {
            let r = c.reality.unwrap();
            (r.handshake_burst, r.handshake_rate)
        })
    };
    assert_eq!(with(""), Ok((512, 128)));
    assert_eq!(with("handshake_burst=64\nhandshake_rate=16"), Ok((64, 16)));
    for (key, value) in [
        ("handshake_burst", "0"),
        ("handshake_rate", "0"),
        ("handshake_rate", "100001"),
    ] {
        let err = with(&format!("{key}={value}")).unwrap_err();
        assert!(err.contains(key), "{key}={value}: {err}");
    }
}

#[test]
fn zero_time_window_is_refused() {
    let text = format!(
        "[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\nserver_names=[\"a\"]\n\
         max_time_diff_ms=0\n[[users]]\nname=\"a\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
    );
    assert!(parse(&text, Path::new("/")).unwrap_err().contains("max_time_diff_ms"));
}

/// A field error names the field and where it is, but never echoes the
/// source line: that could be the private key, and it goes to the journal.
#[test]
fn errors_name_the_problem_and_its_line_without_quoting_the_source() {
    let users = "[[users]]\nname=\"a\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n";
    let reality = format!("[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\nserver_names=[\"a\"]\n");
    let cases = [
        (
            format!("max_connections = \"100\"\n{reality}{users}"),
            "max_connections",
            "line 1",
        ),
        (format!("{reality}[[users]]\nname=\"a\"\n"), "uuid", "line 5"),
        (format!("{reality}private_key2 = {KEY}\n{users}"), "", "line 5"),
    ];
    for (text, names, at) in cases {
        let e = parse(&text, Path::new("/")).unwrap_err();
        assert!(e.contains(names), "must name `{names}`: {e}");
        assert!(e.contains(at), "must say {at}: {e}");
        assert!(!e.contains(KEY), "must not quote the source: {e}");
        assert!(!e.contains('\n'), "one line for the journal: {e}");
    }
    // A secret rendered where a table belongs: serde quotes the string it
    // could not use, and that string must not reach the journal.
    for text in [
        format!("reality = \"{KEY}\"\n{users}"),
        format!("reality = \"a\\\"{KEY}\"\n{users}"),
        format!("max_connections = \"{KEY}\"\n{reality}{users}"),
    ] {
        let e = parse(&text, Path::new("/")).unwrap_err();
        assert!(!e.contains(KEY), "must not quote the value: {e}");
        assert!(e.contains("line "), "still says where: {e}");
    }
    assert_eq!(
        redact_strings(r#"invalid type: string "s\"ec\\ret", expected a table in `reality`"#),
        r#"invalid type: string "…", expected a table in `reality`"#
    );
    assert_eq!(line_column("ab\ncd", 4), (2, 2));
    assert_eq!(line_column("é=", 2), (1, 2));
    assert_eq!(line_column("é=", 1), (1, 1));
    assert_eq!(line_column("first\r\n🦀", usize::MAX), (2, 2));
}

#[test]
fn short_ids_are_exact_hex_pairs_padded_on_the_right() {
    for n in 1..=8 {
        let mut expected = [0_u8; 8];
        expected[..n].fill(0xab);
        assert_eq!(decode_short_id(&"aB".repeat(n)), Some(expected));
        assert_eq!(decode_short_id(&format!("{}0", "ab".repeat(n - 1))), None);
    }
    for invalid in ["", "+8", "-8", "é", "010203040506070809"] {
        assert_eq!(decode_short_id(invalid), None);
    }
}

#[test]
fn duplicate_checks_preserve_error_order_and_ignore_tls_only_short_ids() {
    let first = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let second = "c831381d-6324-4d53-ad4f-8cda48b30811";
    let user = |name, uuid| format!("[[users]]\nname=\"{name}\"\nuuid=\"{uuid}\"\nshort_id=\"ab\"\n");
    let reality = format!("[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\nserver_names=[\"a\"]\n");
    let one = user("alice", first);
    for (name, uuid, error) in [
        ("alice", first, "duplicate name"),
        ("bob", first, "duplicate uuid"),
        ("bob", second, "duplicate short_id"),
    ] {
        let text = format!("{reality}{one}{}", user(name, uuid));
        assert!(parse(&text, Path::new(".")).unwrap_err().contains(error));
    }
    let tls = "[ktls]\ndomains=[\"vpn.example.org\"]\ncert=\"cert.pem\"\nkey=\"key.pem\"\n";
    let cfg = parse(&format!("{tls}{one}{}", user("bob", second)), Path::new(".")).unwrap();
    assert_eq!(cfg.users[0].name, "alice");
    assert_eq!(cfg.users[1].name, "bob");
}

#[test]
fn duplicate_names_and_colliding_listeners_are_refused() {
    let reality = format!("[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\nserver_names=[\"a\"]\n");
    let user = |uuid: &str| format!("[[users]]\nname=\"alex\"\nuuid=\"{uuid}\"\n");
    let two = format!(
        "{reality}{}{}",
        user("b831381d-6324-4d53-ad4f-8cda48b30811"),
        user("c831381d-6324-4d53-ad4f-8cda48b30811")
    );
    let e = parse(&two, Path::new("/")).unwrap_err();
    assert!(e.contains("duplicate name"), "{e}");
    let one = user("b831381d-6324-4d53-ad4f-8cda48b30811");
    for listen in ["127.0.0.1:9108", "0.0.0.0:9108", "[::]:9108", "[::ffff:127.0.0.1]:9108"] {
        let text = format!("listen = [\"{listen}\"]\nmetrics_listen = \"127.0.0.1:9108\"\n{reality}{one}");
        assert!(
            check_monitor_bind(&parse(&text, Path::new("/")).unwrap())
                .unwrap_err()
                .contains("overlaps listener")
        );
    }
    for (listen, ok) in [
        (r#"["192.0.2.1:443", "192.0.2.1:8443"]"#, true),
        (r#"["192.0.2.1:443", "192.0.2.2:443"]"#, true),
        (r#"["0.0.0.0:443", "[2001:db8::1]:443"]"#, true),
        (r#"["192.0.2.1:9443", "192.0.2.1:9443"]"#, false),
        (r#"["0.0.0.0:443", "192.0.2.1:443"]"#, false),
        (r#"["[::]:443", "192.0.2.1:443"]"#, false),
        (r#"["[2001:db8::1]:443", "[::]:443"]"#, false),
    ] {
        let r = parse(&format!("listen = {listen}\n{reality}{one}"), Path::new("/"));
        assert_eq!(r.is_ok(), ok, "{listen}: {:?}", r.err());
    }
}

#[test]
fn host_port_split() {
    assert_eq!(split_host_port("[::1]:443"), Some(("::1", 443)));
    assert_eq!(split_host_port("a.b:80"), Some(("a.b", 80)));
    assert_eq!(split_host_port(":80"), None);
    assert_eq!(split_host_port("2001:db8::1"), None, "an unbracketed IPv6 literal");
    assert_eq!(split_host_port("2001:db8::1:443"), None);
    assert_eq!(split_host_port("[2001:db8::1"), None);
    assert_eq!(split_host_port("a.b:0"), None, "port 0 rejected");
    assert_eq!(split_host_port("a.b:+443"), None, "signed port rejected");
    assert_eq!(split_host_port("[not-v6]:443"), None, "non-IPv6 brackets rejected");
    assert_eq!(split_host_port("bad host:443"), None, "whitespace rejected");
}

#[test]
fn validates_server_names_users_ports_and_alpn() {
    assert!(valid_server_name("www.example.com"));
    assert!(valid_server_name("*.example.com"));
    assert!(valid_server_name("a"));
    assert!(!valid_server_name(""));
    assert!(!valid_server_name("*."));
    assert!(!valid_server_name("*.*.example.com"));
    assert!(!valid_server_name("a.*.example.com"));
    assert!(!valid_server_name("example.com."));
    assert!(!valid_server_name("bad host.com"));
    assert!(!valid_server_name("1.2.3.4"));
    assert!(!valid_server_name("edge.123"));
    assert!(!valid_server_name("*.123"));
    assert!(!valid_server_name("with_underscore.org"));
    assert!(!valid_server_name("example.com;rm"));

    let base = format!(
        "[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\nserver_names=[\"a\"]\n\
         [[users]]\nname=\"alice\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
    );
    assert!(parse(&format!("listen=[\"[::]:0\"]\n{base}"), Path::new("/")).is_err());
    assert!(parse(&format!("[dns]\nservers=[\"1.1.1.1:0\"]\n{base}"), Path::new("/")).is_err());
    assert!(parse(&format!("log_file=\"\"\n{base}"), Path::new("/")).is_err());
    let bad_user = format!(
        "[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\nserver_names=[\"a\"]\n\
         [[users]]\nname=\"-flag\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
    );
    assert!(parse(&bad_user, Path::new("/")).is_err());
    let bad_alpn = "[ktls]\ndomains=[\"a.example\"]\ncert=\"c.pem\"\nkey=\"k.pem\"\nalpn=[\"\"]\n\
         [[users]]\nname=\"alice\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n";
    assert!(parse(bad_alpn, Path::new("/")).is_err());
}
