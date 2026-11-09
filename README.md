# reality-ktls

A single Linux binary that runs a VLESS server with two kinds of listener:

| `type` | What a client speaks | What it is for |
|---|---|---|
| `reality` (default) | VLESS + REALITY + `xtls-rprx-vision`, UDP over XUDP | Networks that inspect TLS. The server borrows a real site's TLS handshake (the *cover*), and anything that is not an authenticated client is handed to that site. |
| `ktls` | VLESS over ordinary TLS 1.3 with your own certificate, flow none, UDP as VLESS UDP or XUDP | Networks that only need TLS. After the handshake the session keys move into the kernel (kTLS) and TCP is relayed with `splice(2)`, so payload is not copied through userspace. |

Both kinds can run in one process, on different ports. Every authenticated
request is connected **directly** to its destination: there is no routing,
no outbound chaining and no client mode.

This tree is a strip-down of
[jacek4yang/rust-reality](https://github.com/jacek4yang/rust-reality) at
`16b3a79c` ([STRIPPED.md](STRIPPED.md) lists what was removed and added),
with the `ktls` listener ported from vless-ktls. The REALITY and XUDP code is
upstream's. The Vision server framing was later rewritten to follow Xray-core's
behaviour; [PORTING.md](PORTING.md) names the reference, and no Xray-core code
was copied.

```text
Xray / v2rayN / v2rayNG / Hiddify
  ├─ VLESS + REALITY + Vision ──▶ :443  reality listener ──┐
  └─ VLESS + TLS 1.3 (kTLS)  ───▶ :8443 ktls listener   ───┴─▶ direct ─▶ destination
```

## Build

Linux only. The pinned toolchain is in `rust-toolchain.toml`.

```bash
cargo build --release --locked
```

```bash
sudo install -m 0755 target/release/reality-ktls /usr/local/bin/reality-ktls
```

## Kernel TLS

The `ktls` listener works without kernel TLS: it falls back to userspace
rustls (and plain copying instead of `splice`) and logs a warning. To get the
kernel path, load the `tls` module and keep it loaded across reboots:

```bash
sudo modprobe tls
```

```bash
echo tls | sudo tee /etc/modules-load.d/tls.conf
```

The kernel loads the module on demand only for a process with
`CAP_NET_ADMIN`, which the service below does not have, so the
`modules-load.d` entry matters. TLS 1.3 kTLS needs a recent kernel (5.10 or
newer is a safe baseline). At startup the server probes which cipher suites
the kernel accepts and logs them in `ktls_listener_ready`.
`reality-ktls run --no-ktls` keeps every `ktls` listener in userspace, to rule
the kernel out while debugging.

## Quick start

Pick a cover site for the REALITY listener and test it **from the server**,
because the answer depends on the network path:

```bash
reality-ktls check-cover --cover www.microsoft.com:443
```

Generate the values that must not be typed by hand:

```bash
reality-ktls generate x25519      # private half -> server, public half -> REALITY clients
```

```bash
reality-ktls generate uuid 2      # one per user
```

```bash
reality-ktls generate short-id    # REALITY only
```

The `ktls` listener needs a certificate for a domain that points at the
server, for example from Let's Encrypt. Xray 26 removed `allowInsecure`, so a
self-signed certificate works only if every client pins it
(`pinnedPeerCertSha256`).

Write `/etc/reality-ktls/config.json`:

```json
{
  "role": "entry",
  "listeners": [
    { "port": 443 },
    {
      "port": 8443,
      "type": "ktls",
      "cert": "/etc/reality-ktls/tls/fullchain.pem",
      "key": "/etc/reality-ktls/tls/privkey.pem",
      "users": [
        { "id": "2b1d4c3e-5f60-4781-92a3-b4c5d6e7f809", "label": "alice-ktls" }
      ],
      "fallback": "127.0.0.1:8080"
    }
  ],
  "reality": {
    "cover": "www.microsoft.com:443",
    "privateKey": "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY"
  },
  "users": [
    {
      "id": "11111111-1111-4111-8111-111111111111",
      "shortIds": ["0123456789abcdef"],
      "label": "alice-reality"
    }
  ],
  "routing": { "default": "direct" },
  "runtime": { "limits": { "maxConnections": 512 } }
}
```

Every key and ID above is an example. Generate your own.

Check the file offline, then against this machine and network, then run it:

```bash
reality-ktls check -c /etc/reality-ktls/config.json
```

```bash
reality-ktls doctor -c /etc/reality-ktls/config.json
```

```bash
reality-ktls run -c /etc/reality-ktls/config.json
```

`check` never touches the network or the filesystem beyond the config.
`doctor` probes the cover with each server name, loads each `ktls`
certificate and key, reports kernel TLS support, and tries to reach each
`fallback`.

A node with only `ktls` listeners leaves out `reality` and the top-level
`users`. A node with only a REALITY listener leaves out the `ktls` one.

## Configuration

Anything not listed here is upstream's configuration, unchanged.
`reality-ktls explain -c <config>` prints what a configuration resolves to on
the current machine.

### Listeners

| Field | Applies to | Meaning |
|---|---|---|
| `port` | both | TCP port. Two listeners cannot share one. |
| `ip`, `ipv4`, `ipv6` | both | Address family and bind addresses (upstream; default dual-stack wildcard). |
| `type` | both | `reality` (default) or `ktls`. |
| `cert`, `key` | `ktls` | PEM certificate chain and private key. Required. |
| `users` | `ktls` | `[{ "id": "<uuid>", "label": "..." }]`. Required, at least one. Separate from the top-level REALITY `users`. |
| `alpn` | `ktls` | ALPN protocols offered. Default `["http/1.1"]`. A client that offers ALPN but none of these fails the handshake. |
| `fallback` | `ktls` | `host:port` of a web server. A connection that is not a valid VLESS request from a configured user with flow none is forwarded there with every byte it sent: a browser, a scanner, a wrong UUID, a Vision client. The port then looks like an ordinary HTTPS site. |

Without `fallback`, such a connection is closed right after the TLS
handshake. That is recognisable, so the server logs
`no_fallback_rejected_requests_are_closed` at startup. Point `fallback` at a
real site on the same host, serving the domain in the certificate.

### REALITY

`reality.cover`, `reality.privateKey`, `reality.serverNames` (default: the
cover host), `reality.maxTimeDiffMs`, `reality.coverOptimization` and the
top-level `users` (`id`, `shortIds`, `label`) are upstream's. They are
required when at least one listener has type `reality`, and rejected
otherwise. REALITY users always use `xtls-rprx-vision`.

### Shared settings

- `runtime.limits.maxConnections` caps accepted connections across **all**
  listeners together.
- `network.blockPrivate` (default `true`) refuses destinations that resolve
  to loopback, private, link-local, CGNAT, multicast or other non-public
  addresses. It applies to both listener types and to TCP and UDP. The
  REALITY cover and a `ktls` fallback are operator-configured and are not
  filtered.
- With `log.level` set to `debug`, each `ktls` session logs one
  `ktls_session_completed` line. It records the mode (`ktls` or `rustls`),
  suite, ALPN, command, relay, rejection reason and byte counts.

## Client share links

REALITY (Vision, uTLS chrome):

```text
vless://11111111-1111-4111-8111-111111111111@vpn.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=<public key>&sid=0123456789abcdef&type=tcp#reality
```

`sni` must be one of `reality.serverNames` (default: the cover host). `pbk`
is the public half of `reality.privateKey`. `sid` is one of the user's
`shortIds`.

kTLS (flow none):

```text
vless://2b1d4c3e-5f60-4781-92a3-b4c5d6e7f809@vpn.example.com:8443?encryption=none&security=tls&sni=vpn.example.com&alpn=http%2F1.1&fp=chrome&type=tcp#ktls
```

Leave `flow` empty for the `ktls` listener: a Vision client is treated as a
probe and sent to the fallback. Both links import into v2rayN, v2rayNG and
Hiddify.

Xray's client carries UDP to ports other than 53 and 443 over XUDP. It does
not put a datagram of 8000 bytes or more into an XUDP stream (its cap is
7526 bytes), so neither this server nor the official Xray server sees one.

## Deployment

[`deploy/reality-ktls.service`](deploy/reality-ktls.service) is a hardened
systemd unit. It runs as user `reality-ktls`, which must be able to read the
configuration and the `ktls` key:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin reality-ktls
```

```bash
sudo chown -R root:reality-ktls /etc/reality-ktls && sudo chmod -R g+rX,o-rwx /etc/reality-ktls
```

```bash
sudo install -m 0644 deploy/reality-ktls.service /etc/systemd/system/
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now reality-ktls
```

`systemctl reload reality-ktls` (SIGHUP) validates and publishes a new
configuration. Established connections keep the one that admitted them. A
change to `listeners`, `network` or `runtime` is refused by name and the
running configuration keeps serving. After renewing the certificate, restart
the service.

## Development

```bash
cargo test --workspace
```

```bash
cargo clippy --all-targets
```

In a sandbox without IPv6, 13 socket tests fail with `os error 97`. Nothing
else should fail.

[`tests/e2e`](tests/e2e/README.md) runs both listeners against real Xray
clients, including kernel TLS when the `tls` module is loaded.

## Acknowledgements

- [rust-reality](https://github.com/jacek4yang/rust-reality), the source of
  the REALITY, Vision, XUDP and production server code.
- [ktls](https://github.com/rustls/ktls), vendored in
  `crates/rr-ktls/src/vendor_ktls` with the local changes marked, and
  [rustls](https://github.com/rustls/rustls).
- [Xray-core](https://github.com/XTLS/Xray-core), for the protocols and the
  reference client and server used in testing. The Vision server framing
  follows its behaviour ([PORTING.md](PORTING.md)). No Xray-core source is
  included.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT License](LICENSE-MIT), at your option. See [NOTICE](NOTICE) for the
upstream projects whose code is included.
