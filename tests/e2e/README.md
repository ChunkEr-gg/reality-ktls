# End-to-end checks with a real Xray client

These scripts start reality-ktls with both listener types and drive them with
an official Xray-core client. They are the proof that the server works with
real clients. Run them after any change to the protocol code, after merging
upstream rust-reality changes, and on a new VPS.

They are not part of `cargo test`.

## Requirements

- Linux.
- A built server: `cargo build --release --locked`.
- An Xray-core binary, given as `XRAY`. Download it from the Xray-core
  releases and check it against the release `.dgst`.
- `nginx`, `curl`, `openssl`, `python3`, `faketime` and `bc`.
- Free loopback TCP ports 11080–11090, 18080, 18081, 18443–18475 and UDP 15353.

On Debian or Ubuntu:

```bash
sudo apt-get install -y nginx curl openssl python3 faketime bc
```

For kernel TLS on the `ktls` listener, load the module first (`sudo modprobe
tls`). Without it the `ktls` checks still run, in userspace TLS.

## Run

```bash
tests/e2e/setup.sh
```

```bash
XRAY=/path/to/xray tests/e2e/run.sh
```

`setup.sh` writes fixtures to `tests/e2e/work` (ignored by git), including a
1 GiB random download. On a small machine use `BIG_MB=256 tests/e2e/setup.sh`.
`run.sh` takes `BIN` (server binary) and `ARGS` (extra server flags, for
example `ARGS=--no-ktls`). The last line is `RESULT: N failure(s)`, and the
exit code is N.

## What it checks

1. A small file through each listener, by IPv4 address and by domain.
2. A first write of 3000 and 12000 bytes through each listener is echoed back
   intact by a TCP echo server, so no byte of the stream start is lost or
   repeated. Then a large download through each listener, compared by sha256.
3. A plain TLS probe of the REALITY port is served by the cover site, with the
   cover's certificate.
4. REALITY with a wrong shortId, a wrong public key or a stale timestamp is
   handed to the cover. A wrong UUID is refused inside the tunnel. Two controls
   show that the clock skew alone and the time window alone are accepted.
5. On the `ktls` port, a wrong UUID, a Vision client and a plain HTTPS request
   all reach the fallback web server. So do two short probes: 17 bytes that
   start like a request with an unknown UUID, and a request cut off after
   3 bytes.
6. UDP through SOCKS UDP ASSOCIATE: XUDP on both listeners, and plain VLESS UDP
   on the `ktls` listener.

With kernel TLS, `run.sh` prints `/proc/net/tls_stat` before and after. The
`ktls_session_completed` summary at the end shows each `ktls` session's mode
(`ktls` or `rustls`) and relay (`splice` or `copy`).

## Helpers

- `udp.py`: the UDP responder and SOCKS5 UDP client used by check 6.
- `tcp_echo.py`: the TCP echo server and SOCKS5 client used by check 2.
- `tls_records.py`: rebuilds TCP streams from a capture and lists TLS record
  types and sizes in wire order. It was used for the handshake comparison with
  Xray-core described in `REPORT.md`.
