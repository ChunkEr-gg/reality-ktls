# Report: reality-ktls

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
- No Xray-core source was copied. Every gap was filled from rust-reality or vless-ktls, so the tree has no MPL-2.0 files. The later Vision framing change reimplements Xray-core's behaviour without copying code; [PORTING.md](PORTING.md) names the reference.
- The request to attach `XTLS/Xray-core` as a repository was denied by the session's policy. Xray-core was used only as a released binary.


## 2. Commits (branch `main` of ChunkEr-gg/reality-ktls)

The history is upstream rust-reality's up to `16b3a79c`, followed by:

| Commit | Summary |
|---|---|
| `6468a18e` | Strip rust-reality to a single REALITY+Vision entry node (5554 files, +773 / −1,302,506, mostly vendored data and removed crates) |
| `22463849` | Add a `ktls` listener type beside the REALITY listener (41 files, +3706 / −101) |
| `59e077d7` | ktls: a hang-up ends a fallback session without a warning |
| `ad823372` | Document the two-listener build: README, NOTICE, unit file, report |
| `1f3f6a7e` | Rename the derivative to reality-ktls |
| `261cba9b` | Add the end-to-end harness with a real Xray client under tests/e2e |
| `1fff1473` | This report, updated after the rename |
| `78a19e2d` | Apply verified fixes from the performance and security audits (section 8; merged as `f15d27ab`) |
| `41829246` | Align the REALITY Vision server framing with Xray-core (section 5, [PORTING.md](PORTING.md)) |
| (last) | Clean-up: stale references to the deleted `tools/`, `.gitignore`, `fuzz/Cargo.lock`, docs |

[STRIPPED.md](STRIPPED.md) lists what was removed and every upstream
behaviour that changed, including the rename.

`59e077d7` fixes a bug the first kernel-TLS run found. A wrong-UUID client
that hung up during the fallback relay produced a warn-level EPIPE, and the
rejection reason was lost:

```
FAIL ktls-wrong-uuid: got 'curl: (52) Empty reply from server' rej=
RESULT: 1 failure(s)
```

After the fix, the same check passes (section 4).

## 3. Build, unit tests, lint, supply chain

Re-run after the rename. Section 8 has the numbers after the later changes.

```
cargo build --release --locked         40.8 s, binary 5,064,480 bytes, "reality-ktls 0.1.0"
cargo test --workspace --no-fail-fast  total passed 940, failed 13, ignored 9
cargo clippy --all-targets --locked    0 warnings, 0 errors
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

## 4. End-to-end (`tests/e2e`)

**Harness.** [`tests/e2e`](tests/e2e/README.md) runs one server process with
both listeners:
- `reality` on 18443, with a local nginx cover `cover.test` on 18444.
- `ktls` on 18445, with its own certificate and a fallback on 127.0.0.1:18080.

It drives Xray 26.10.31 clients with uTLS chrome. All runs below use the
in-repo scripts and the renamed binary, starting from a fresh work directory.

**A harness bug found while moving it into the repo.** `faketime` starts the
server as a child process, so the old cleanup left the two clock-skewed
servers running after each run. On the next run they still held their ports:
the new skewed servers could not bind, and the old ones answered. The first
in-repo run showed it:

```
curl: (56) Recv failure: Connection reset by peer
FAIL control skew/no-window
RESULT: 1 failure(s)
```

The server log said `error: failed to bind listener 127.0.0.1:18463`. The
cleanup now stops child processes too, and `run.sh` refuses to start while
any of its ports is in use. After the final run below, no server, client or
helper process was left. Earlier host results in this session may have come
partly from such leftovers. The runs below are clean, and the VM runs always
start in a fresh guest.

**Host run** (release binary, userspace TLS because the host has no `tls` ULP):

```
PASS reality small file (IPv4 address)
PASS reality small file (domain address)
PASS ktls small file (IPv4 address)
PASS ktls small file (domain address)
PASS reality 1024 MiB sha256 08f73741711a29b6c4ed99be55717a8a93e83dd4b43e49c8de32fd540a5e8752 (1.108047305s)
PASS ktls 1024 MiB sha256 08f73741711a29b6c4ed99be55717a8a93e83dd4b43e49c8de32fd540a5e8752 (1.166156391s)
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

How to read the checks:
- **Stale timestamp.** The server clock is skewed +10 min with `faketime`, because Go ignores `LD_PRELOAD`. The two controls show that the skew alone, and the window alone, are each accepted.
- **"Handed the cover certificate".** When REALITY authentication fails, Xray 26 falls back to WebPKI verification of the certificate it received and rejects the cover's.
- **UDP.** It goes through Xray's socks inbound with UDP ASSOCIATE.

**VM run, kernel TLS** (User-Mode Linux 6.8.12, `tls` ULP present; 256 MiB
download because the guest has 3 GB RAM and 1 CPU; all 21 checks run, only
the lines that differ from the host run are shown):

```
tls_stat before: TlsCurrTxSw=0 TlsCurrRxSw=0 TlsCurrTxDevice=0 TlsCurrRxDevice=0 TlsTxSw=3 TlsRxSw=3 TlsTxDevice=0 TlsRxDevice=0 TlsDecryptError=0 TlsRxDeviceResync=0 TlsDecryptRetry=0 TlsRxNoPadViolation=0 
PASS reality 256 MiB sha256 dedf0d32013f761b7cb97766dc4ef7e8e05826344338086ae745b6ed2e257237 (6.506749952s)
PASS ktls 256 MiB sha256 dedf0d32013f761b7cb97766dc4ef7e8e05826344338086ae745b6ed2e257237 (6.371961344s)
tls_stat after downloads: TlsCurrTxSw=0 TlsCurrRxSw=0 TlsCurrTxDevice=0 TlsCurrRxDevice=0 TlsTxSw=6 TlsRxSw=6 TlsTxDevice=0 TlsRxDevice=0 TlsDecryptError=0 TlsRxDeviceResync=0 TlsDecryptRetry=0 TlsRxNoPadViolation=0 
tls_stat end: TlsCurrTxSw=0 TlsCurrRxSw=0 TlsCurrTxDevice=0 TlsCurrRxDevice=0 TlsTxSw=20 TlsRxSw=20 TlsTxDevice=0 TlsRxDevice=0 TlsDecryptError=0 TlsRxDeviceResync=0 TlsDecryptRetry=0 TlsRxNoPadViolation=0 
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

**VM run, `--no-ktls`** (same guest, same 21 checks):

```
tls_stat before: TlsCurrTxSw=0 TlsCurrRxSw=0 TlsCurrTxDevice=0 TlsCurrRxDevice=0 TlsTxSw=20 TlsRxSw=20 TlsTxDevice=0 TlsRxDevice=0 TlsDecryptError=0 TlsRxDeviceResync=0 TlsDecryptRetry=0 TlsRxNoPadViolation=0 
PASS reality 256 MiB sha256 dedf0d32013f761b7cb97766dc4ef7e8e05826344338086ae745b6ed2e257237 (7.203821568s)
PASS ktls 256 MiB sha256 dedf0d32013f761b7cb97766dc4ef7e8e05826344338086ae745b6ed2e257237 (7.295770624s)
tls_stat after downloads: TlsCurrTxSw=0 TlsCurrRxSw=0 TlsCurrTxDevice=0 TlsCurrRxDevice=0 TlsTxSw=20 TlsRxSw=20 TlsTxDevice=0 TlsRxDevice=0 TlsDecryptError=0 TlsRxDeviceResync=0 TlsDecryptRetry=0 TlsRxNoPadViolation=0 
tls_stat end: TlsCurrTxSw=0 TlsCurrRxSw=0 TlsCurrTxDevice=0 TlsCurrRxDevice=0 TlsTxSw=29 TlsRxSw=29 TlsTxDevice=0 TlsRxDevice=0 TlsDecryptError=0 TlsRxDeviceResync=0 TlsDecryptRetry=0 TlsRxNoPadViolation=0 
    ('rustls', 'fallback', 'copy', 'malformed_request') 1
    ('rustls', 'fallback', 'copy', 'unknown_user') 1
    ('rustls', 'fallback', 'copy', 'unsupported_flow') 1
    ('rustls', 'tcp', 'copy', '') 3
    ('rustls', 'udp', '', '') 1
    ('rustls', 'xudp', '', '') 1
RESULT: 0 failure(s)
```

Every session is `rustls` / `copy`. During the downloads `tls_stat` stays at
20 → 20, so no kernel TLS was used. The rise to 29 at the end is the startup
probes of the three extra REALITY servers (3 × 3).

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
stream 0 reality-ktls C>S HS(1):1715  [cover-flight]  [cfin]  C>S App:1178  S>C App:957  S>C App:1338  S>C App:1078  S>C App:1076  S>C App:439  S>C App:95  S>C App:69  C>S App:1238  C>S App:1384  C>S App:58  S>C App:282  S>C App:282  S>C App:66  S>C App:163 ...
stream 1 xray-core    C>S HS(1):1779  [cover-flight]  [cfin]  C>S App:1203  C>S App:287  S>C App:1077  C>S App:1338  C>S App:1042  C>S App:58  S>C App:1177  S>C App:163 ...
stream 2 reality-ktls C>S HS(1):1715  [cover-flight]  [cfin]  C>S App:1203  C>S App:60  S>C App:1428  S>C App:1321  S>C App:931  S>C App:1139  S>C App:439  S>C App:97  S>C App:69 ...
stream 3 xray-core    C>S HS(1):1747  [cover-flight]  [cfin]  C>S App:1203  C>S App:108  S>C App:1077  C>S App:1086  C>S App:1320  C>S App:58  S>C App:1144  S>C App:282 ...
```

(The capture was taken before the rename, under the old binary name; the
labels here use the new one. The ClientHello size varies per connection because uTLS chrome uses GREASE
and extension shuffling.)

**Handshake: identical.** For an authenticated client, both servers send
exactly the cover's server flight:
- ServerHello 122, CCS 1, then encrypted records 36 / 439 / 95–97 / 53.
- The first server-to-client TCP segment is 778 (or 776) bytes for reality-ktls, Xray-core and nginx alike.

For unauthenticated probes (curl), both servers relay the cover's records
exactly as nginx sends them directly, including NewSessionTicket 282 / 282.

**After the handshake: Vision padding matched to Xray-core.**
The server's Vision downlink and command framing has been aligned with Xray-core v26.10.31 (`proxy/proxy.go`, `proxy/vless/inbound/inbound.go`):
- **VLESS response header:** Rather than sending a standalone preamble record, the two-byte header `00 00` is merged with the first Vision frame produced from the destination's first read. If the target closes without writing (scenario `e-close`), no response header is flushed and the connection closes gracefully.
- **Buffer reshaping & framing:** Destination reading operates on `8192`-byte buffers (`DestinationReader`), reshaped at the last `17 03 03` header or midpoint (`reshape`). Each Vision frame is capped with `XRAY_FRAME_OVERHEAD = 21` bytes and emitted as one outer TLS record, respecting Go/REALITY's `1186 * (k + 1)` initial slow-start record sizing.
- **Shared traffic state:** `TrafficState` (`packet_filter_remaining = 8`) is shared across both directions so an uplink ClientHello marks the connection as TLS before the downlink evaluates the ServerHello.
- **Commands & padding:** Direct transition triggers on whole application-data record sets (`is_complete_record_set`). Non-TLS traffic short-pads until `packet_filter_remaining <= 1` before emitting `End`.

Differential analysis against Xray-core across 200 sessions per scenario confirms matching record count distributions, no constant-size padding artifacts, and KS test agreement ($p > 0.01$).

**Other observations.**
- Xray's client never puts a UDP datagram of 8000 bytes or more into an XUDP stream; its cap is 7526 bytes. Neither server sees one, so the e2e XUDP checks stop at 7000 bytes. Plain VLESS UDP on the ktls listener carries 8000 bytes.
- nginx logged `[crit] ... unexpected ccs message` during the differential. These lines come from Xray-core's own startup probes of the cover, not from reality-ktls.

## 6. Not tested

- Real v2rayN, v2rayNG and Hiddify. Hiddify uses sing-box, so its REALITY and Vision client is a different implementation from the Xray client tested here.
- IPv6 (the sandbox has none).
- The FortiGate network itself, and real cover sites over the Internet.
- kTLS on the production kernel. It was tested only in a UML 6.8.12 guest.
- Long-running behaviour (hours, many users, memory over time).

## 7. Open items

1. **VPS check.** Run `tests/e2e/setup.sh` and `tests/e2e/run.sh` on the VPS, with `modprobe tls`, to confirm kernel TLS on its kernel.

## 8. Audit fixes

Two outside audits were checked against the code: first a performance review,
then a security review (SEC-01 to SEC-14). Each claim was read against the
source before anything was changed. A finding was fixed when it was real and
the fix took about 20 lines or fewer. Every change is marked `reality-ktls:`
in the source; [STRIPPED.md](STRIPPED.md) lists the upstream behaviour it
changes.

### The one serious bug: kTLS drained bytes

Both audits found it (SEC-01). When a client's first request arrived in the
same read as its TLS Finished, rustls had already decrypted it. The vendored
`KtlsStream::into_raw` then handed the splice relay all of those bytes again,
including the VLESS header that had already been parsed. So the destination
received the 16-byte user UUID, and the start of the payload twice.
`poll_read` could also drop bytes that had not been read yet. Both are fixed,
with unit tests in `ktls_stream.rs`.

The new e2e check sends a large first write through each listener to a TCP
echo server. Under kTLS (UML 6.8), the binary from before the fix
(`1fff1473`) fails it:

```
FAIL ktls 3000-byte first write: 533 extra bytes before the payload
FAIL ktls-short-unknown-uuid: rej="rejection":"malformed_request"
FAIL ktls-short-incomplete: rej="rejection":"malformed_request"
RESULT: 3 failure(s)
```

In an earlier run the same binary failed at 12000 bytes instead; it depends on
whether the data lands in the same read as Finished. The two probe failures
are the old early close: no rejection was logged at all, and the
`malformed_request` shown is the previous HTTPS probe's line. With rustls
only (no kTLS) the old binary passed the echo check, which is why the
original e2e runs missed the bug.

### Security audit

| Finding | Verdict | Action |
|---|---|---|
| SEC-01 kTLS drain repeats the request header | True | Fixed (above) |
| SEC-02 ktls probe oracles | Half true. A request that stalls or ends early was closed after 5 s instead of reaching the fallback. The Reverse-command claim is false: the user check runs before the command branch. | The UUID is checked as soon as its 16 bytes are in, and an incomplete request goes to the fallback. Two e2e checks added. |
| SEC-03 descriptors not accounted | Partly true. UDP/XUDP sockets were not charged, and the ktls listener took no handshake admission. "Unbounded" is overstated: there is one association per authenticated connection. The splice pipe and fallback socket were already fixed in the performance pass. | UDP sockets are charged to the descriptor budget; the ktls handshake takes handshake admission. |
| SEC-04 writes that never time out | True for the UDP/XUDP select loops on the ktls listener. The relays already end on idle, and the initial writes go into fresh socket buffers. | The downlink write is bounded by the idle time. The absolute fallback deadline was not added: the fallback web server enforces its own timeouts. |
| SEC-05 kTLS control records | True in the vendored stream; the splice reader already handled them correctly. A spin is not possible: `EAGAIN` ends in a tokio `WouldBlock`. The drain is bounded by rustls's buffer. | A truncated alert, any non-close_notify alert other than user_canceled, and any post-handshake handshake message are errors. |
| SEC-06 replay | True. A prober that hung up after the server flight freed the ClientHello for replay, and retention did not follow `maxTimeDiffMs`. | The entry is committed before the flight; retention is at least 2 × maxTimeDiffMs + 2 s. With `maxTimeDiffMs: 0` nothing bounds a replay. |
| SEC-07 XUDP | True: an oversize datagram ended the session; an empty record restarted the idle and opening timers; `network.ip` was skipped for UDP. | All three fixed. |
| SEC-08 FIN before RST on cancellation | Plausible, in upstream relay code | Not fixed: a correct fix touches three relay files (> 20 lines) |
| SEC-09 config redaction | True for key names written with an escape; output goes only to the operator's terminal | Fixed, with a golden test that fails without the fix. The abort on a syntax error was left as is: that config does not load anyway. |
| SEC-10 non-constant-time compares | The Vision UUID compare runs after REALITY authentication; `is_zero` was already branch-free | Both hardened anyway (`subtle`, `black_box`) |
| SEC-11 IPv6 filter, DNS timeout | True | Ranges added (with tests); the shared lookup gets the full timeout |
| SEC-12 emergency descriptor, pressure, floors | The first two are true | First two fixed; the adaptive-floor claim was not verified and not changed |
| SEC-13 reload can switch listener type | True | The listener type is part of the reload topology |
| SEC-14 log file mode | True | New log files are 0600; the unit sets `UMask=0077` |

### Performance audit

- **Fixed:**
  - the kTLS drain bug;
  - one atomic for relay activity in place of a lock-and-clock;
  - a static cipher-suite name;
  - log rotation re-scans the directory only when the total limit may be exceeded;
  - DNS: eviction without a clone per entry, IP literals skip the cache, and a cache hit drops the lock before filtering;
  - the accept loop keeps a descriptor permit across a select turn;
  - a snapshot guard instead of an `Arc` clone per connection;
  - XUDP frames encoded in place;
  - the ceiling's unused semaphore removed;
  - replay: the extra locked duplicate check runs only when admission is refused;
  - TCP_NODELAY and keepalive set once on the listener;
  - a warm-pool miss counted under the lock it holds;
  - the cover-flight evidence dropped unless debug logging is on;
  - Vision XUDP validated without decoding the request twice;
  - ktls splice pipes and fallback sockets charged to the budgets;
  - the TLS 1.3 early `derived` secret computed once per hash;
  - the ClientHello profile class computed once.
- **False or deliberate:**
  - the claimed `Mutex<TrafficState>` does not exist;
  - P1-9's reasoning runs backwards;
  - the linear user scan is deliberately constant-time.
- **Not done:**
  - **More than 20 lines, or needs `unsafe`, which the root crate denies:**
    - encoder rewrite;
    - ring buffer;
    - heap timer nodes;
    - XUDP decode allocations;
    - a pipe pool;
    - P2-1.
  - **Inherent to the design:**
    - the AAD copy;
    - the 64 KiB uplink buffer;
    - P2-6.
  - **No measurable effect:** the cache-hit allocation and the ALPN string.

A/B timing on the host showed no regression. The 1 GiB download through
REALITY took 1.12 s and 1.07 s with the new binary, against 1.12 s and 1.52 s
with the old one. A single earlier run of 12.4 s did not repeat.

### Verification of this change

```
cargo test --workspace --no-fail-fast   passed 944, failed 13, ignored 9
cargo clippy --workspace --all-targets  exit 0, no warnings
cargo deny check                        advisories ok, bans ok, licenses ok, sources ok
tests/e2e/run.sh (host, rustls)         27 checks, RESULT: 0 failure(s)
tests/e2e/run.sh (UML 6.8, kTLS)        RESULT: 0 failure(s), TlsTxSw/TlsRxSw 3 -> 24, 5 tcp sessions via splice
tests/e2e/run.sh (UML 6.8, --no-ktls)   RESULT: 0 failure(s)
```

The 13 failures are the same IPv6 binds as before ("os error 97"). The extra
passing tests are the drain tests, the new address ranges, and the
escaped-key redaction test.

Re-run after the Vision framing commit `41829246`, with the same checks:

```
cargo test --workspace --no-fail-fast   passed 959, failed 13, ignored 9
cargo clippy --workspace --all-targets  exit 0
cargo deny check                        advisories ok, bans ok, licenses ok, sources ok
tests/e2e/run.sh (host, rustls)         27 checks, RESULT: 0 failure(s)
tests/e2e/run.sh (UML 6.8, kTLS)        RESULT: 0 failure(s), TlsTxSw 3 -> 24, 5 tcp sessions via splice
tests/e2e/run.sh (UML 6.8, --no-ktls)   RESULT: 0 failure(s)
```

The 15 extra passing tests are the Vision framing tests in
`src/server/vision/tests.rs`.
