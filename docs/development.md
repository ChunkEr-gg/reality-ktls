# Development

[DESIGN.md](../DESIGN.md) explains how the program works inside.

## Build

```sh
cargo build --locked --release                         # everything
cargo build --locked --release --no-default-features   # the server alone
```

[`rust-toolchain.toml`](../rust-toolchain.toml) pins the toolchain. On a Mac you also need
the Xcode command line tools. All cryptography comes from aws-lc-rs.

## Tests

```sh
cargo test --locked
cargo test --locked --no-default-features
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo fmt --check
```

Long unit tests have a `tests.rs` of their own, in the directory named after the module.

### End to end

```sh
cargo build --locked --release
NATIVE_ONLY=1 tests/e2e/run.sh               # with the built-in client
XRAY=/usr/local/bin/xray tests/e2e/run.sh    # and with Xray-core
```

Everything runs on loopback, with nginx as the cover. The suite needs nginx, curl, openssl,
python3 and flock; with Xray also faketime and bc. It covers:

- REALITY with and without Vision, and kTLS; UDP over XUDP and, for other clients, plain;
- downloads and uploads with checksums, up to Vision's direct splice;
- the client's HTTP proxy;
- what strangers see: cover, fallback, wrong keys, short IDs and UUIDs, old timestamps, garbage;
- `probes.py`: odd openings get the same answer as at the cover, and at the same time;
- reload, block rules, the SOCKS5 upstream, BitTorrent and `check-cover`.

Set `BIN` to test another server, with `CLIENT_BIN` for a build that has the client.
`E2E_WORK` is the working directory, which must be your own and closed to others.

### Other suites

| Script | Checks |
|---|---|
| `tests/standalone.py` | the server from its release archive, with nothing else installed |
| `tests/client_smoke.py` | a client archive on its platform: TCP and UDP, both paths, command line and terminal UI |
| `tests/tun.py` | the TUN device with real routes. On Linux in network namespaces, away from your own network; on macOS only in CI, because it changes the machine |
| `tests/test_install.py` | the installer, against a local stand-in for GitHub |
| `tests/test_e2e_fixtures.py`, `tests/test_uml_runner.py` | the test harness itself |
| `tests/bench_config.py` | time to check configurations with up to 10,000 users; `--menu` times the menu as well |

### Kernel TLS without root

A User-Mode Linux guest runs the end-to-end suite on a kernel with TLS:

```sh
tests/uml/build.sh    # once, about 10 minutes
tests/uml/run.sh      # KERNEL=0 for the same without kernel TLS
```

This also needs gcc, make, bc, flex and bison. The build takes kernel 6.18.71 and checks its
SHA-256; for another one, set `KVER` and `KERNEL_SHA256`. The suite reads
`/proc/net/tls_stat` to make sure that the kernel did the work. The guest has one CPU, so
its timings say nothing about real speed.

## CI and releases

Each push runs [the workflow](../.github/workflows/server.yml): lints and tests on Linux and
on a Mac, the suites above against a pinned Xray-core (including the cached User-Mode Linux
kernel TLS run), and the release archives.

On `main` and same-repository pull requests, CI also signs the archives once every job
passes. A release is a tag on a `main` commit, with exactly those files and
`provenance.sigstore.json`. [Verify a build](install.md#verify-a-build) shows how to check one.
