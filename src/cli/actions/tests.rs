use super::*;
use crate::cli::term::tests::{output, scripted};

#[test]
fn sharing_a_certificate_leaves_external_files_and_directories_untouched() {
    let dir = crate::test_dir();
    let external = dir.path().join("managed-by-another-service");
    let link = dir.path().join("linked.pem");
    let alias = dir.path().join("alias.pem");
    let subdir = dir.path().join("subdir");
    let local = dir.path().join("local.pem");
    std::fs::write(&external, "external").unwrap();
    std::fs::write(&local, "ours").unwrap();
    std::fs::create_dir(&subdir).unwrap();
    let mode = |p: &Path| p.metadata().unwrap().permissions().mode() & 0o777;
    for path in [&external, &local] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::set_permissions(&subdir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&external, &link).unwrap();
    std::fs::hard_link(&external, &alias).unwrap();
    let mut t = scripted("");
    share_file(&mut t, &local);
    assert_eq!(mode(&local), 0o640);
    share_file(&mut t, &dir.path().join("missing.pem"));
    assert!(output(&t).is_empty());
    for path in [&link, &alias, &subdir] {
        share_file(&mut t, path);
        assert_eq!(mode(&external), 0o600);
        assert_eq!(mode(&subdir), 0o700);
        assert!(output(&t).contains(path.to_str().unwrap()));
    }
}

#[test]
fn the_hook_and_service_keep_the_config_directory_for_relative_certificate_paths() {
    let dir = crate::test_dir();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let target = elsewhere.join("current.toml");
    std::fs::write(&target, "settings").unwrap();
    let link = dir.path().join("config.toml");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let hook = hook_for("vpn.example.org", &link, Path::new("/bin/true")).unwrap();
    assert_eq!(absolute_path(&link).unwrap(), link);
    assert!(hook.contains(link.to_str().unwrap()));
    assert!(!hook.contains(target.to_str().unwrap()));
}

/// One lineage for every domain; wildcards make it a DNS-01 request and
/// name it after their parent when there is no exact name.
#[test]
fn certbot_requests_cover_every_domain() {
    let d = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let two = d(&["vpn.example.org", "cdn.example.org"]);
    assert_eq!(lineage_name(&two), Some("vpn.example.org"));
    assert_eq!(
        request_command("vpn.example.org", &two),
        "certbot certonly --standalone --cert-name vpn.example.org -d 'vpn.example.org' -d 'cdn.example.org'"
    );
    let wild = d(&["*.example.org"]);
    assert_eq!(lineage_name(&wild), Some("example.org"));
    assert_eq!(
        request_command("example.org", &wild),
        "certbot certonly --manual --preferred-challenges dns --cert-name example.org -d '*.example.org'"
    );
    assert_eq!(lineage_name(&d(&["*.a.test", "b.test"])), Some("b.test"));
    assert_eq!(lineage_name(&[]), None);
    // A name the wildcard covers is left out of the order; a deeper one
    // or another parent's is not.
    let mixed = d(&["vpn.example.org", "*.example.org", "a.b.example.org", "example.org"]);
    assert_eq!(
        request_names(&mixed),
        ["*.example.org", "a.b.example.org", "example.org"]
    );
    assert_eq!(
        request_command("vpn.example.org", &mixed),
        "certbot certonly --manual --preferred-challenges dns --cert-name vpn.example.org -d '*.example.org' -d 'a.b.example.org' -d 'example.org'"
    );
}

/// A lineage validated by hand is renewed with its own names (no `-d`),
/// challenge and key settings; any other with `certbot renew`.
#[test]
fn renewal_keeps_the_lineage_settings() {
    assert_eq!(
        renew_args("vpn.example.org", None),
        ["renew", "--cert-name", "vpn.example.org"]
    );
    let auto = "[renewalparams]\nauthenticator = standalone\nreuse_key = True\n";
    assert_eq!(renew_args("v", Some(auto)), ["renew", "--cert-name", "v"]);
    let dns = "[renewalparams]\nauthenticator = manual\npref_challs = dns-01,\nreuse_key = True\nkey_type = ecdsa\nelliptic_curve = secp384r1\nrsa_key_size = 2048\n";
    assert_eq!(
        renew_args("v", Some(dns)),
        [
            "certonly",
            "--manual",
            "--cert-name",
            "v",
            "--preferred-challenges",
            "dns-01",
            "--reuse-key",
            "--key-type",
            "ecdsa",
            "--elliptic-curve",
            "secp384r1"
        ]
    );
    let http = "[renewalparams]\nauthenticator = manual\npref_challs = http-01, dns-01,\nkey_type = rsa\nrsa_key_size = 4096\n";
    assert_eq!(
        renew_args("v", Some(http)),
        [
            "certonly",
            "--manual",
            "--cert-name",
            "v",
            "--preferred-challenges",
            "http-01,dns-01",
            "--key-type",
            "rsa",
            "--rsa-key-size",
            "4096"
        ]
    );
    let old = "[renewalparams]\nauthenticator = manual\nmanual_auth_hook = None\n";
    assert_eq!(renew_args("v", Some(old)), ["certonly", "--manual", "--cert-name", "v"]);
}

#[test]
fn a_manual_lineage_without_a_hook_is_recognised() {
    let manual = "version = 2.9.0\n[renewalparams]\nauthenticator = manual\npref_challs = dns-01,\n";
    assert!(manual_without_hook(manual));
    assert!(!manual_without_hook(&format!(
        "{manual}manual_auth_hook = /root/dns.sh\n"
    )));
    assert!(!manual_without_hook("[renewalparams]\nauthenticator = standalone\n"));
    assert!(!manual_without_hook(
        "[renewalparams]\nauthenticator = dns-cloudflare\n"
    ));
}

fn run_hook(script: &str, dest: &Path, lineage: &Path) -> std::process::Output {
    let group = std::process::Command::new("id").arg("-gn").output().unwrap();
    std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("systemctl() {{ return 1; }}\n{script}"))
        .env_remove("DOMAIN")
        .env_remove("CONFIG")
        .env_remove("BIN")
        .env("DEST", dest)
        .env("GROUP", String::from_utf8_lossy(&group.stdout).trim())
        .env("RENEWED_LINEAGE", lineage)
        .output()
        .unwrap()
}

#[cfg(target_os = "linux")] // the hook needs flock and GNU mv
#[test]
fn the_renewal_hook_asks_the_binary_to_reload_only_the_checked_config() {
    let dir = crate::test_dir();
    let dest = dir.path().join("dest");
    let live = dir.path().join("vpn.example.org");
    std::fs::create_dir(&dest).unwrap();
    std::fs::create_dir(&live).unwrap();
    std::fs::write(live.join("fullchain.pem"), "renewed cert").unwrap();
    std::fs::write(live.join("privkey.pem"), "renewed key").unwrap();
    let bin = dir.path().join("service helper");
    std::fs::write(&bin, "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$DEST/actions\"\n").unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = dir.path().join("operator's file.toml");
    let hook = hook_for("vpn.example.org", &config, &bin).unwrap();
    let out = run_hook(&hook, &dest, &live);
    assert!(out.status.success(), "{:?}", out.stderr);
    let actions = std::fs::read_to_string(dest.join("actions")).unwrap();
    let name = config.to_str().unwrap();
    assert_eq!(
        actions.lines().collect::<Vec<_>>(),
        ["check", "--ignore-bind-overlap", "-c", name, "reload", "-c", name,]
    );
}

#[cfg(target_os = "linux")] // the hook needs flock and GNU mv
#[test]
fn the_hook_rolls_back_a_failed_second_rename_and_preserves_linked_originals() {
    let dir = crate::test_dir();
    let dest = dir.path().join("certificate directory");
    let live = dir.path().join("vpn.example.org");
    std::fs::create_dir(&dest).unwrap();
    std::fs::create_dir(&live).unwrap();
    let cert = dest.join("fullchain.pem");
    let key = dest.join("privkey.pem");
    std::fs::write(live.join("fullchain.pem"), "new cert").unwrap();
    std::fs::write(live.join("privkey.pem"), "new key").unwrap();
    std::fs::write(dest.join("old cert"), "old cert").unwrap();
    std::os::unix::fs::symlink("old cert", &cert).unwrap();
    std::fs::write(&key, "old key").unwrap();
    let hook = hook_for("vpn.example.org", &dest.join("config.toml"), Path::new("/bin/true")).unwrap();
    let fail_key = r#"
mv() {
    case "$*" in
        *privkey.pem.new*) echo "simulated key failure" >&2; return 1 ;;
        *) command mv "$@" ;;
    esac
}
"#;
    let failed = run_hook(&format!("{fail_key}\n{hook}"), &dest, &live);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("simulated key failure"));
    assert_eq!(std::fs::read_to_string(&cert).unwrap(), "old cert");
    assert_eq!(std::fs::read_link(&cert).unwrap(), Path::new("old cert"));
    assert_eq!(std::fs::read_to_string(&key).unwrap(), "old key");
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 3);
}

#[cfg(target_os = "linux")] // the hook needs flock and GNU mv
#[test]
fn renewal_uses_private_staging_and_leaves_existing_scratch_names_alone() {
    let dir = crate::test_dir();
    let dest = dir.path().join("dest");
    let live = dir.path().join("vpn.example.org");
    std::fs::create_dir(&dest).unwrap();
    std::fs::create_dir(&live).unwrap();
    let marker = dest.join("unrelated");
    std::fs::write(&marker, "leave alone").unwrap();
    std::os::unix::fs::symlink(&marker, dest.join("privkey.pem.old")).unwrap();
    std::fs::write(dest.join("fullchain.pem.new"), "unrelated").unwrap();
    for file in ["fullchain.pem", "privkey.pem"] {
        std::fs::write(live.join(file), format!("renewed {file}")).unwrap();
        std::fs::write(dest.join(file), "old").unwrap();
    }
    let hook = hook_for("vpn.example.org", &dest.join("config.toml"), Path::new("/bin/true")).unwrap();
    let renewed = run_hook(&hook, &dest, &live);
    assert!(renewed.status.success(), "{:?}", renewed.stderr);
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "leave alone");
    assert!(dest.join("privkey.pem.old").is_symlink());
    assert_eq!(
        std::fs::read_to_string(dest.join("fullchain.pem.new")).unwrap(),
        "unrelated"
    );
    for file in ["fullchain.pem", "privkey.pem"] {
        let installed = dest.join(file);
        assert_eq!(std::fs::read_to_string(&installed).unwrap(), format!("renewed {file}"));
        assert_eq!(installed.metadata().unwrap().permissions().mode() & 0o777, 0o640);
    }
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 5);
}

/// The installed hook names its lineage and config, and the hook leaves
/// the certificate alone for any other lineage, or with no DOMAIN at all.
#[test]
fn the_hook_renews_only_its_own_lineage() {
    let temp = crate::test_dir();
    let dir = temp.path();
    let (dest, other) = (dir.join("dest"), dir.join("live/web.example.org"));
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("fullchain.pem"), "web").unwrap();
    std::fs::write(other.join("privkey.pem"), "web").unwrap();
    std::fs::write(dest.join("fullchain.pem"), "ours").unwrap();
    let config = dest.join("config.toml");
    std::fs::write(&config, "").unwrap();

    let hook = hook_for("vpn.example.org", &config, Path::new("/usr/bin/false")).unwrap();
    assert!(hook.contains("DOMAIN=${DOMAIN:-vpn.example.org}"), "{hook}");
    assert!(
        hook.contains(&format!("CONFIG=${{CONFIG:-'{}'}}", config.display())),
        "{hook}"
    );
    assert!(hook.contains("BIN=${BIN:-'/usr/bin/false'}"), "{hook}");
    let out = run_hook(&hook, &dest, &other);
    assert!(out.status.success(), "another lineage is skipped quietly");

    let out = run_hook(CERTBOT_HOOK, &dest, &other);
    assert!(!out.status.success(), "no DOMAIN is an error");
    assert!(String::from_utf8_lossy(&out.stderr).contains("DOMAIN is not set"));

    assert_eq!(std::fs::read_to_string(dest.join("fullchain.pem")).unwrap(), "ours");
    assert!(!dest.join("fullchain.pem.new").exists());
}

/// A pair that `check` rejects is never left in place: the previous pair
/// comes back, and with none, nothing stays (so setup copies again later).
#[cfg(target_os = "linux")] // the hook needs flock and GNU mv
#[test]
fn a_rejected_certificate_is_rolled_back() {
    let temp = crate::test_dir();
    let dir = temp.path();
    let (dest, live) = (dir.join("dest"), dir.join("live/vpn.example.org"));
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::create_dir_all(&live).unwrap();
    std::fs::write(live.join("fullchain.pem"), "wrong").unwrap();
    std::fs::write(live.join("privkey.pem"), "wrong").unwrap();
    let config = dest.join("config.toml");
    std::fs::write(&config, "").unwrap();
    let hook = hook_for("vpn.example.org", &config, Path::new("/usr/bin/false")).unwrap();
    let run = |bin: &str| {
        let group = std::process::Command::new("id").arg("-gn").output().unwrap();
        std::process::Command::new("sh")
            .arg("-c")
            .arg(&hook)
            .env("DEST", &dest)
            .env("GROUP", String::from_utf8_lossy(&group.stdout).trim())
            .env("RENEWED_LINEAGE", &live)
            .env("BIN", bin)
            .output()
            .unwrap()
    };
    let names = |d: &Path| {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };

    let out = run("/nonexistent/reality-ktls");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not found"));
    assert_eq!(
        names(&dest),
        ["config.toml"],
        "no binary to check with: nothing is touched"
    );

    assert!(!run("/usr/bin/false").status.success());
    assert_eq!(names(&dest), ["config.toml"], "a first pair that fails leaves nothing");

    std::fs::write(dest.join("fullchain.pem"), "ours").unwrap();
    std::fs::write(dest.join("privkey.pem"), "ours").unwrap();
    assert!(!run("/usr/bin/false").status.success());
    assert_eq!(names(&dest), ["config.toml", "fullchain.pem", "privkey.pem"]);
    assert_eq!(std::fs::read_to_string(dest.join("fullchain.pem")).unwrap(), "ours");
    assert_eq!(std::fs::read_to_string(dest.join("privkey.pem")).unwrap(), "ours");
}
