# reality-ktls v2

A single-binary VLESS server. One TCP port (normally :443) serves:

| ClientHello SNI           | Path                                                                 |
|---------------------------|----------------------------------------------------------------------|
| a `[ktls] domains` name   | rustls handshake with your certificate, then kernel TLS when available. VLESS is recognised from the first record. Anything else goes to the fallback, or to a built-in nginx-style 404. |
| a `[reality] server_names` name | REALITY: authenticated clients get the tunnel (VLESS + XTLS Vision). Everyone else is spliced to the cover site. |
| anything else / not TLS   | spliced to the REALITY cover                                         |

Both paths carry TCP, plain VLESS UDP and Mux.Cool/XUDP (full-cone, cached per user and GlobalID).

## Build

```sh
cargo build --release          # target/release/reality-ktls
```

Crypto is aws-lc-rs only. TLS key exchange offers X25519MLKEM768 first.

## Use

```sh
reality-ktls generate x25519 | uuid | short-id
reality-ktls check -c /etc/reality-ktls/config.toml
reality-ktls share -c /etc/reality-ktls/config.toml alice --address 203.0.113.7 [--sni NAME] [--format xray]
reality-ktls run   -c /etc/reality-ktls/config.toml [--no-kernel-tls]
```

- **Config:** see [`deploy/config.example.toml`](deploy/config.example.toml).
- **systemd:** [`deploy/reality-ktls.service`](deploy/reality-ktls.service). The server speaks `sd_notify`, accepts socket activation (`LISTEN_FDS`) and reloads its config on `SIGHUP` without dropping connections. Listen addresses change only on restart.
- **Short ids:** each user gets one by default, derived from the server key and their
  UUID. On the REALITY path a UUID is accepted only behind its own short id; the kTLS
  path has no short id and authenticates on the UUID alone.
- **Users are global.** There is one `[[users]]` list, not one per path, so every
  configured user can be used on *either* path — subject to the short-id rule above on
  REALITY. Changing a user's short id therefore revokes their REALITY access while their
  kTLS access, which only needs the UUID, keeps working.
- **The example placeholder UUID is refused** (`00000000-0000-4000-8000-…`), so a copy of
  `deploy/config.example.toml` fails `check` until you generate a real one.
- **kTLS certificates:** `share` does not emit `pinnedPeerCertSha256`, so a link for a
  self-signed certificate must have that pin added by hand, or the client will reject the
  certificate.

## Data plane

- One task per connection, on thread-per-core workers.
- Each direction is in one of three modes: userspace records, kernel TLS (`SOL_TLS`, TLS 1.3 only), or raw TCP.
- Once Vision reaches Direct, or both TLS directions are in the kernel, the relay switches to `splice(2)`.
- Aborts are RSTs (`SO_LINGER 0`), never a FIN followed by an RST.
- Kernel TLS needs `modprobe tls`. Without it the server logs `kernel_tls_unavailable` and stays in userspace.

## Tests

```sh
cargo test
XRAY=/usr/local/bin/xray BIN=target/release/reality-ktls tests/e2e/run.sh
```

The e2e suite drives a real Xray-core client against one port, with nginx as the cover. It covers:
- REALITY with and without Vision, and kTLS;
- 256 MiB downloads, both plain and HTTPS-in-tunnel (Vision Direct/splice);
- large first writes;
- cover and fallback probes;
- negatives: wrong short id, key or UUID, stale timestamp, Vision on kTLS, garbage;
- plain UDP and XUDP;
- reload.

It needs nginx, faketime, curl, openssl and python3.

### Kernel TLS without root or KVM

`tests/uml/` runs the same suite inside a User-Mode Linux guest (kernel 6.8, `CONFIG_TLS=y`) whose root is the host filesystem, so nothing else needs installing:

```sh
tests/uml/build.sh            # once: builds the guest kernel, ~10 minutes
tests/uml/run.sh              # e2e with kernel TLS; KERNEL=0 for userspace
```

With kernel TLS the run also checks that `/proc/net/tls_stat` counters grow, that sessions ran with kernel TX and RX, and that downloads were spliced. UML is slow (1 CPU), so it checks correctness, not speed.

## Not in v2 yet

- io_uring
- BPF sockhash
- built-in ACME
- serving h2 itself

`DESIGN.md` has the module contracts.
