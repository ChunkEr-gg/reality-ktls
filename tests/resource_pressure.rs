//! Resource-pressure behavior of the production server.
//!
//! The dedicated-mode soft-limit raise must run in a child process so the
//! test runner's own `RLIMIT_NOFILE` is never touched.
//!
//! The upstream file also drove a Critical-pressure pause and listener
//! readiness through an NXR landing node; those harnesses went with the
//! landing role (see `STRIPPED.md`).

use std::io;

use rust_reality::{
    config::{ValidatedConfig, load_bytes},
    server::production::ProductionServer,
};

const CHILD_ENV: &str = "RR_PRESSURE_TEST_CHILD";

/// Child entry point: runs the real setrlimit and a dedicated-mode compile.
///
/// The parent halves the child's soft limit before exec, so the raise has
/// visible work to do. Everything here is process-local to the child.
#[cfg(target_os = "linux")]
#[test]
fn dedicated_mode_raises_the_soft_limit_in_a_child_process() {
    if std::env::var_os(CHILD_ENV).is_some() {
        let before = rr_linux::descriptor_limit();
        assert_eq!(before.soft, 256, "the parent must lower the soft limit");
        let target =
            rust_reality::runtime::machine::soft_limit_raise_target(before.soft, before.hard)
                .expect("a lower soft limit must plan a raise");
        let after = rr_linux::raise_descriptor_soft_limit(target).expect("raise must succeed");
        assert_eq!(
            after.soft, before.hard,
            "the dedicated mode raises the soft limit exactly to the hard limit"
        );

        let config = entry_config(8_443, r#","runtime": { "profile": "dedicated" }"#);
        ProductionServer::from_config(config)
            .expect("a dedicated server must compile against the raised limit");
        return;
    }

    let Ok(bash) = which_bash() else {
        eprintln!("bash is unavailable; skipping the child-process raise test");
        return;
    };
    let executable = std::env::current_exe().expect("test executable path");
    let output = std::process::Command::new(bash)
        .arg("-c")
        .arg(format!(
            "ulimit -Sn 256 && exec '{}' --exact --nocapture dedicated_mode_raises_the_soft_limit_in_a_child_process",
            executable.display()
        ))
        .env(CHILD_ENV, "1")
        .output()
        .expect("the child process must spawn");
    assert!(
        output.status.success(),
        "child failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "linux")]
fn which_bash() -> io::Result<std::path::PathBuf> {
    for candidate in ["/bin/bash", "/usr/bin/bash"] {
        let path = std::path::Path::new(candidate);
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "bash not found"))
}

/// A validated entry node on one loopback port, plus optional extra sections.
fn entry_config(port: u16, extra: &str) -> ValidatedConfig {
    let json = format!(
        r#"{{
  "role": "entry",
  "listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "reality": {{ "cover": "www.example.com:443",
                "privateKey": "ERERERERERERERERERERERERERERERERERERERERERE" }},
  "users": [{{ "id": "11111111-1111-4111-8111-111111111111",
               "shortIds": ["0123456789abcdef"] }}],
  "routing": {{ "default": "direct" }}{extra}
}}"#
    );
    load_bytes(std::path::Path::new("fixture.json"), json.as_bytes())
        .unwrap_or_else(|error| panic!("entry fixture must load: {error}"))
}
