//! What is allowed in a config, but hardly meant.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::cert_name_matches;
use crate::config::Config;

/// One sentence for each doubt about the config at `path`.
pub fn doubts(config: &Config, path: &Path) -> Vec<String> {
    let mut found = Vec::new();
    if let (Some(k), Some(r)) = (&config.ktls, &config.reality) {
        let taken = |name: &&String| k.domains.iter().any(|domain| cert_name_matches(domain, name));
        found.extend(r.server_names.iter().filter(taken).map(|name| {
            format!("`{name}` is in ktls.domains, too, which come first: nobody gets to REALITY with it in reality.server_names")
        }));
    }
    let keys = config.reality.iter().filter_map(|r| r.private_key_file.as_ref());
    let keys = keys.chain(config.ktls.iter().map(|k| &k.key));
    for file in [path].into_iter().chain(keys.map(|key| key.as_path())) {
        if is_for_all(file) {
            found.push(format!(
                "every user of this machine can read {}, which should stay secret: chmod o-r",
                file.display()
            ));
        }
    }
    found
}

pub fn log(config: &Config, path: &Path) {
    for doubt in doubts(config, path) {
        crate::log!(1, "config_doubt", note = doubt);
    }
}

/// Whether every user can read a file, as far as the modes tell.
fn is_for_all(file: &Path) -> bool {
    let has = |path: &Path, bit| path.metadata().is_ok_and(|meta| meta.permissions().mode() & bit != 0);
    file.canonicalize()
        .is_ok_and(|file| has(&file, 0o004) && file.ancestors().skip(1).all(|dir| has(dir, 0o001)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{Permissions, set_permissions};

    const CONFIG: &str = r#"
        [reality]
        private_key_file = "reality.key"
        covers = ["127.0.0.1:1"]
        server_names = ["VPN.example.org", "*.example.org", "www.example.com"]
        [ktls]
        domains = ["vpn.example.org", "*.example.net"]
        cert = "cert.pem"
        key = "key.pem"
        [[users]]
        name = "test"
        uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    "#;

    #[test]
    fn a_name_for_both_ways_and_keys_that_all_can_read_are_doubtful() {
        // macOS puts `std::env::temp_dir()` under a 0700 per-user directory, so
        // `is_for_all` would never see files there as world-readable; `/tmp` is
        // world-traversable on both Linux and macOS (`/private/tmp`).
        let dir = tempfile::Builder::new()
            .prefix("rk-doubts-")
            .tempdir_in("/tmp")
            .unwrap();
        let path = dir.path().join("config.toml");
        let mode = |name: &str, mode| set_permissions(dir.path().join(name), Permissions::from_mode(mode)).unwrap();
        std::fs::write(&path, CONFIG).unwrap();
        std::fs::write(
            dir.path().join("reality.key"),
            "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY",
        )
        .unwrap();
        for name in ["cert.pem", "key.pem"] {
            std::fs::write(dir.path().join(name), "").unwrap();
            mode(name, 0o644);
        }
        mode("config.toml", 0o640);
        mode("reality.key", 0o600);
        mode("", 0o755);
        let config = crate::config::load(&path).unwrap();
        let found = doubts(&config, &path);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].contains("`vpn.example.org`"), "{found:?}");
        assert!(found[1].contains("/key.pem"), "{found:?}");
        mode("config.toml", 0o644);
        mode("reality.key", 0o604);
        assert_eq!(doubts(&config, &path).len(), 4);
        // Nobody gets that far.
        mode("", 0o750);
        assert_eq!(doubts(&config, &path).len(), 1);
    }
}
