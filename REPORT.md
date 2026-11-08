# Report: two-listener rust-reality

This tree is [jacek4yang/rust-reality](https://github.com/jacek4yang/rust-reality)
at `16b3a79c213398f774bdf7231b16da42e52a3b45`, stripped to a single REALITY +
Vision + XUDP entry node, plus a `ktls` listener type ported from vless-ktls.
The report covers the audit, the commits, and the tests. Each result quotes
real output.

Test environment: Linux 6.18 sandbox without IPv6 and without the `tls` ULP.
kTLS was tested in a User-Mode Linux 6.8.12 guest (1 CPU). The reference
client and server are Xray 26.10.31 (`a4a3dff`), and its zip checksum matches
the release `.dgst`.

## 1. Audit (Step 0, upstream unchanged)

**Choice of upstream.** Mewski/rust-reality HEAD `cb6d76ca` is an ancestor of
jacek4yang `main`:
- merge-base = `cb6d76ca`.
- 0 commits exist only on Mewski; 199 exist only on jacek4yang.

jacek4yang adds XUDP, so it was chosen.

**Outbound network.** Two kinds of non-test traffic existed:
- geoip/geosite `.dat` downloads from `cdn.jsdelivr.net`, only when a routing rule used `geoip:` or `geosite:`. **Removed by the strip.**
- Expected relaying: the cover connect, direct outbound, and system DNS.

`xudp.rs` `udp_route_available` runs `connect()` on a UDP socket to port 9. That is only a route lookup; no packet is sent. "Telemetry" means in-process counters. There is no phone-home, update check or remote sink.

**Hard-coded keys and UUIDs.** All of them are inside `#[cfg(test)]` modules, including the RFC 8448 vectors.

**build.rs and process spawning.**
- No `build.rs` in the built workspace. `tools/` is a separate workspace and is not built.
- No process spawning outside tests.

**unsafe.** Upstream has 9 non-test sites, all in `crates/rr-crypto`: CPUID/xgetbv, the s2n-bignum x25519 assembly and `getauxval`. The root crate and rr-session are `unsafe_code = "deny"`, and `undocumented_unsafe_blocks = deny`.

The port adds one crate, `crates/rr-ktls`, which holds every new `unsafe`:
- `setsockopt` for kTLS.
- `splice`.
- The vendored `ktls` 6.0.2.

The root crate stays `deny`.

**Filesystem writes.** All are opt-in: `format --write`, `runtime.statusFile` and the log file sink. The asset cache was removed.

**Panics.** There are 25 non-test candidates:
- 17 are helpers behind the fuzzing feature.
- The rest are invariant `expect`s on the server's own buffers or after explicit checks.

None can be reached by a peer.

**Supply chain (Step 0).**
- cargo-audit: 1422 advisories, 268 crates, no findings.
- cargo-deny: ok.

**Baseline tests.**
```
1290 passed, 13 failed, 26 ignored
```
All 13 failures are IPv6 binds ("os error 97"). Upstream's
`xudp_stock_xray_interop` passes against stock Xray for the entry role. Its
client-role test fails, but the strip deletes that role.

**Not usable / not used.**
- `undead-undead/rustls-reality`: not used.
- No Xray-core source was copied. Every gap was filled from rust-reality or vless-ktls, so the tree has no MPL-2.0 files.
- The request to attach `XTLS/Xray-core` as a repository was denied by the session's policy. Xray-core was used only as a released binary.

## 2. Commits (branch `strip`)

| Commit | Summary | Size |
|---|---|---|
| `6468a18e` | Strip rust-reality to a single REALITY+Vision entry node | 5554 files, +773 / −1,302,506 (mostly vendored data and removed crates) |
| `22463849` | Add a `ktls` listener type beside the REALITY listener | 41 files, +3706 / −101 |
| `59e077d7` | ktls: a hang-up ends a fallback session without a warning | 1 file, +38 / −7 |
| (this commit) | README, NOTICE, systemd unit, STRIPPED.md, this report | docs only |

[STRIPPED.md](STRIPPED.md) lists what was removed and every upstream
behaviour that changed.

`59e077d7` fixes a bug the UML run found. Under kTLS, a wrong-UUID client
that hung up during the fallback relay produced a warn-level EPIPE, and the
rejection reason was lost. Output from the first UML run (`rk.out`):

```
FAIL ktls-wrong-uuid: got 'curl: (52) Empty reply from server' rej=
RESULT: 1 failure(s)
```

After the fix, the same check passes (section 4).

## 3. Build, unit tests, lint, supply chain

```
cargo build --release --locked        65.6 s, binary 5,064,480 bytes
cargo test --workspace --no-fail-fast  total passed 940, failed 13, ignored 9
cargo clippy --all-targets             clean
cargo deny check                       advisories ok, bans ok, licenses ok, sources ok
cargo audit                            exit 0 (1422 advisories, 261 crates)
```

**Test failures.** All 13 failures are the same IPv6 binds as upstream (13
"Address family not supported" lines). The drop from 1290 to 940 passing
tests comes from the tests of deleted features being deleted with them. The
ported vless-ktls tests now live in `crates/rr-ktls` (relay, UDP) and
`src/server/ktls.rs`.

**cargo deny warnings.** It warns about duplicate `getrandom`, `syn` and
`thiserror`. `thiserror` 1 comes only from the vendored `ktls`.

## 4. End-to-end

**Harness.** The local harness (not in the repo) runs one server process
with both listeners:
- `reality` on 18443, with a local nginx cover `cover.test` on 18444.
- `ktls` on 18445, with its own certificate and a fallback on 127.0.0.1:18080.

It drives Xray 26.10.31 clients with uTLS chrome.

**Host run** (release binary, userspace TLS because the host has no `tls` ULP):

```
PASS reality small file (IPv4 address)
PASS reality small file (domain address)
PASS ktls small file (IPv4 address)
PASS ktls small file (domain address)
PASS reality 1024 MiB sha256 623030cb0d496ac0a637f334b07ef0eb7063b06fdeef1437c50fe55e3d1103ea (1.089408882s)
PASS ktls 1024 MiB sha256 623030cb0d496ac0a637f334b07ef0eb7063b06fdeef1437c50fe55e3d1103ea (1.203354731s)
PASS curl --resolve to the REALITY port shows the cover: COVER-SITE-OK
PASS TLS probe gets the cover certificate (subject=CN = cover.test)
PASS wrong-shortid: refused; client was handed the cover certificate (xray: x509: certificate signed by unknown authority)
PASS wrong-key: refused; client was handed the cover certificate (xray: x509: certificate signed by unknown authority)
PASS wrong-uuid: refused inside REALITY ("reason":"protocol")
PASS stale-timestamp: refused; client was handed the cover certificate (xray: x509: certificate signed by unknown authority)
PASS control: clock +10m with maxTimeDiffMs 0 accepts
PASS control: no skew with maxTimeDiffMs 60000 accepts
PASS ktls-wrong-uuid: refused, forwarded to fallback ("rejection":"unknown_user")
PASS ktls-vision-flow: refused, forwarded to fallback ("rejection":"unsupported_flow")
PASS plain HTTPS to the ktls port is served by the fallback web server
PASS reality UDP over XUDP: PASS UDP echo of 1/512/1400/4000/7000-byte datagrams
PASS ktls UDP over XUDP: PASS UDP echo of 1/512/1400/4000/7000-byte datagrams
PASS ktls UDP as VLESS command 0x02: PASS UDP echo of 1/512/1400/8000-byte datagrams
PASS server log shows ktls xudp sessions
RESULT: 0 failure(s)
```

The debug build gives the same 21 PASS lines with `RESULT: 0 failure(s)`.

How to read the checks:
- **Stale timestamp.** The server clock is skewed +10 min with `faketime`, because Go ignores `LD_PRELOAD`. The two controls show that the skew alone, and the window alone, are each accepted.
- **"Handed the cover certificate".** When REALITY authentication fails, Xray 26 falls back to WebPKI verification of the certificate it received and rejects the cover's.
- **UDP.** It goes through Xray's socks inbound with UDP ASSOCIATE.

**UML run, kernel TLS** (`rk2.out`; 256 MiB file, because the guest has 3 GB RAM and 1 CPU):

```
tls_stat before: ... TlsTxSw=3 TlsRxSw=3 ...
PASS reality 256 MiB sha256 c392cfd218a0c0d232ecfbd446245c873fec71b9ad603d445e67e49d4cf7e754 (6.495247104s)
PASS ktls 256 MiB sha256 c392cfd218a0c0d232ecfbd446245c873fec71b9ad603d445e67e49d4cf7e754 (6.053228544s)
tls_stat after downloads: ... TlsTxSw=6 TlsRxSw=6 ...
... (the same 21 checks, all PASS)
tls_stat end: ... TlsTxSw=20 TlsRxSw=20 ... TlsDecryptError=0
ktls sessions by command/mode:
    ('ktls', 'fallback', 'copy', 'malformed_request') 1
    ('ktls', 'fallback', 'copy', 'unknown_user') 1
    ('ktls', 'fallback', 'copy', 'unsupported_flow') 1
    ('ktls', 'tcp', 'splice', '') 3
    ('ktls', 'udp', '', '') 1
    ('ktls', 'xudp', '', '') 1
RESULT: 0 failure(s)
```

How the `tls_stat` counters move:
- The startup probe installs one kTLS socket per cipher suite, so each server start adds 3. That gives the initial 3.
- The ktls download adds 3 (6 after downloads).
- The rest of the run adds the other sessions and the probes of the 3 extra REALITY servers used by the negative tests.

Every ktls session ran in mode `ktls`, and TCP was relayed with `splice`.

**UML run, `--no-ktls`** (`rk.out`, second half): all checks PASS and
`RESULT: 0 failure(s)`. Every session is `('rustls', ..., 'copy', ...)`.
During the downloads `tls_stat` stays at 20 → 20, so no kernel TLS was used.
The rise to 29 at the end is the startup probes of the three extra REALITY
servers (3 × 3).

**Defaults checked by hand.**
- `check` rejects two listeners on one port.
- A loopback cover and a loopback ktls fallback work.
- A tunnelled request to 127.0.0.1 is refused with `"cause":"policy"`, because `network.blockPrivate` defaults to true.

## 5. Differential against official Xray-core

**Setup.**
- Both servers ran with the same x25519 key, shortId and nginx cover, and the same Xray chrome client.
- Xray-core 26.10.31 ran as the REALITY server.
- Both sides were captured with tcpdump.
- TLS records were rebuilt from TCP payloads and listed in wire order.

`[cover-flight]` stands for `S>C HS(2):122  CCS:1  App:36  App:439  App:9x  App:53`.

```
stream 0 rust-reality C>S HS(1):1715  [cover-flight]  [cfin]  C>S App:1178  S>C App:957  S>C App:1338  S>C App:1078  S>C App:1076  S>C App:439  S>C App:95  S>C App:69  C>S App:1238  C>S App:1384  C>S App:58  S>C App:282  S>C App:282  S>C App:66  S>C App:163 ...
stream 1 xray-core    C>S HS(1):1779  [cover-flight]  [cfin]  C>S App:1203  C>S App:287  S>C App:1077  C>S App:1338  C>S App:1042  C>S App:58  S>C App:1177  S>C App:163 ...
stream 2 rust-reality C>S HS(1):1715  [cover-flight]  [cfin]  C>S App:1203  C>S App:60  S>C App:1428  S>C App:1321  S>C App:931  S>C App:1139  S>C App:439  S>C App:97  S>C App:69 ...
stream 3 xray-core    C>S HS(1):1747  [cover-flight]  [cfin]  C>S App:1203  C>S App:108  S>C App:1077  C>S App:1086  C>S App:1320  C>S App:58  S>C App:1144  S>C App:282 ...
```

(The ClientHello size varies per connection because uTLS chrome uses GREASE
and extension shuffling.)

**Handshake: identical.** For an authenticated client, both servers send
exactly the cover's server flight:
- ServerHello 122, CCS 1, then encrypted records 36 / 439 / 95–97 / 53.
- The first server-to-client TCP segment is 778 (or 776) bytes for rust-reality, Xray-core and nginx alike.

For unauthenticated probes (curl), both servers relay the cover's records
exactly as nginx sends them directly, including NewSessionTicket 282 / 282.

**After the handshake: a Vision padding divergence.** It interoperates, but
the traffic shape differs.
- **rust-reality** (upstream code, `src/server/vision/relay_downlink.rs`) sends the VLESS response header straight away as its own long-padded record. It then pads each inner TLS record as a separate outer record, about four records of 0.9–1.4 KB, before switching to direct copy (raw 439 / 95 …). With inner plain HTTP, it adds a constant 238-byte record.
- **Xray-core** merges the response header with the first downlink read into one record: about 1077–1203 bytes with inner HTTPS, and 276–450 with inner HTTP (short padding).

A classifier that knows Xray-core's downlink shape could tell the two apart.
I left the upstream behaviour unchanged. Whether to align it is listed under
open decisions.

**Other observations.**
- Xray's client never puts a UDP datagram of 8000 bytes or more into an XUDP stream; its cap is 7526 bytes. Neither server sees one, so the e2e XUDP checks stop at 7000 bytes. Plain VLESS UDP on the ktls listener carries 8000 bytes.
- nginx logged `[crit] ... unexpected ccs message` during the differential. These lines come from Xray-core's own startup probes of the cover, not from rust-reality.

## 6. Not tested

- Real v2rayN, v2rayNG and Hiddify. Hiddify uses sing-box, so its REALITY and Vision client is a different implementation from the Xray client tested here.
- IPv6 (the sandbox has none).
- The FortiGate network itself, and real cover sites over the Internet.
- kTLS on the production kernel. It was tested only in a UML 6.8.12 guest.
- Long-running behaviour (hours, many users, memory over time).

## 7. Open decisions

1. Vision downlink padding: keep upstream's shape, or merge the header with the first read as Xray-core does.
2. Repository location, binary/package name (currently `rust-reality`), and whether the e2e harness belongs in the repository (currently kept outside it).
