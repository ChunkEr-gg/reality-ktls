# Design

How reality-ktls works inside, and why. The [README](README.md) and the guides in
[`docs/`](docs) say how to use it.

One binary and one public socket (`[::]:443`). Each connection's ClientHello is read
record by record (never past its last byte) and routed on its SNI:

| SNI | Path |
|---|---|
| in `reality.server_names` | REALITY: dial a cover, forward the ClientHello, authenticate. Unauthenticated → splice client⇄cover. Authenticated → our own TLS 1.3 server flight shaped like the cover's, then VLESS (+Vision). |
| in `ktls.domains` | rustls handshake (aws-lc-rs, X25519MLKEM768, TLS 1.3/1.2), fed one record at a time when kernel TLS RX may take over (TLS 1.3) or buffered otherwise. Then the first application-data record decides: valid VLESS + known UUID → proxy; anything else → fallback web server (ALPN aware, optional PROXY v2). No waiting for more bytes, so there is no timing oracle. |
| anything else / not TLS | raw splice to the REALITY cover if REALITY is configured, otherwise close. |

After any handshake the session layer gets `DirectionKeys` (key, iv, seq) for each
direction. Data then moves via our own record layer (`tls/record.rs`), or the kernel
(SOL_TLS) once a direction is safe to hand over: at once for ktls sessions, and after
Vision `End` (or for Mux/UDP/non-Vision) for REALITY sessions. Vision `Direct` drops
the outer TLS and splices raw TCP.

The accept loop dispatches each connection to the least-loaded worker (active
sessions plus queued jobs, walking the worker ring in two contiguous ranges;
each worker queue holds 64 jobs, and listeners wait up to 50 ms for any queue
slot during bursts before rejecting). Workers run single-threaded Tokio local
runtimes (`LocalRuntime` + `spawn_local`), with one task per connection,
sharing worker-local admission/reload handles (`WorkerState`) via `Rc`. TCP
relays join the uplink and downlink futures in that task and share local state
through `Cell` and `RefCell`. On abort, the relay sets zero linger so the
socket closes with a reset. On glibc (`target_env = "gnu"`), a background
sampler (`util::trim_after_drains`) triggers `util::trim_heap_soon`
(`malloc_trim(0)`) after large drops in live connections (at least 512 and at
most half of peak).

A connection gives way to the others on its worker after about 256 KiB (about
1 MiB for zero-copy `splice`), or 128 datagrams (`util::turn`). Relays wait
with single-slot `turn::readable`/`turn::writable` (`poll_read_ready` /
`poll_write_ready`) and try I/O before waiting, which uses none of tokio's task
budget, so while both ends keep up they would otherwise hold the worker until
the transfer ends. They charge what they moved to that budget and wait for the
next turn before a read, never after one, so a dropped future loses no data.
New loops around `try_read` or `try_io` need the same.

A transfer that keeps coming over a network slower than the machine would wake
the relay for every few packets, at several times the CPU per byte of one at
full speed. After 32 waits in 32 ms with nothing sent the other way the
client's receive side and both of the server's splices therefore rest
(`arrivals.rs`): `SO_RCVLOWAT` keeps the kernel quiet until 64 KiB are there,
and after 1 ms the relay looks for itself, past tokio's readiness, which has not
heard of what is there. Any byte sent the other way ends the rest, as do 32
rests that brought less than 64 KiB in all. On the client it covers userspace
TLS, Vision's raw stage and the splice, on the server the splice alone. On one
core with the production kernel, four connections sharing 200 Mbit/s cost the
server 40% less CPU per byte into kernel TLS and two thirds less in Vision's raw
stage; message exchanges and transfers at full speed cost the same as before.
Kernel TLS receive reports whole records and needs no rest. What a stranger can
time, the cover site and the fallback website, never rests.

Apps, destinations and idle timers end connections with a reset as often as
not, so the client reports a hang-up only when the server has not answered and
the app still waits (`tunnel::ended`). With a TUN device the app was told that it
is connected before anybody knew, so the report names the site: VLESS has no
code for "could not connect", and the server just hangs up. An app that closed
its side waits no more; many try two addresses at once and drop the slower one.
Failures to open a tunnel, timeouts and bad data are always reported.

Logs use `crate::log!(level, "event", key = value, ...)`. Levels 0 through 3
are error, warning, info, and debug. Session logs omit client IP addresses.

Shutdown cancels listener and maintenance tasks and signals all connection
workers to stop. Workers drop their local sessions and sockets before they
report completion. The server waits up to two seconds for the workers and
joins their threads. A system resolver call already running in the blocking
pool can outlive the cancelled lookup and must not hold up process exit.

## Shared interfaces

Long unit tests are in a `tests.rs` of their own, in the directory named after the
module; short ones end its file.

- `tls/record.rs`: `Copy` `DirectionKeys { version, aead, key: [u8; 32], iv, seq }`, `Sealer::{seal, seal_prefixed, seal_slices, seal_in_place}`,
  `Opener::open(&mut record) -> (inner_ct, range)`, `record_len(buf)`, `DirectionKeys::tls13(aead, hash, secret)`,
  `DirectionKeys::from_rustls(..)`, `Aead::from_tls13_suite`.
- `tls/read.rs`: `Reader`, bounds-checked reading of handshake messages. `tls/conn.rs`: what a handshake through rustls needs on either side: `flush`, `feed`, `traffic_keys`, and `verifier` for certificates that are judged by something other than a CA.
- `crypto.rs`: `hmac_buf`, `hmac_sha256`, `hmac_sha512`, `hkdf_extract_buf`,
  `hkdf_expand_label_with_key_into`, `hkdf_expand_label_with_key_buf`, `hkdf_expand_label_buf`,
  `TranscriptHash`, `SecretBuf`, `Hash::{Sha256,Sha384}`, `StaticX25519`, `generate_x25519`,
  `key_exchange(group, client_share) -> (server_share, secret)`,
  `server_share_len(group)`, `aes_256_gcm_open`, group ids `X25519`, `SECP256R1`, `X25519MLKEM768`.
- `config.rs`: `Config`, `Reality`, `Ktls`, `User { name, uuid, short_id }`, `load`, `snapshot`, `parse_at`, `check_public_address`, `split_host_port`, `valid_server_name`.
- `session/io.rs`: `PlainRead::read_chunk`, `PlainWrite::{max_chunk, write_chunk, close}`.
  `max_chunk` is the largest chunk one `write_chunk` call accepts (Vision is the
  binding constraint: a chunk is reshaped into frames and any piece over the
  frame limit aborts the session). Batchers must split at that boundary.
- `arrivals.rs`: `Arrivals::{prompt, steady, with, read, next}`, `Wait::on`, `try_read`: when a steady transfer rests before a read. `Room::{new, read, ran_dry}`: how much of a stream the kernel may hold.
- `session/ctx.rs`: `Ctx { shared, user, activity, up, down }`, `Activity::{touch, touch_at, idle_expired}`.
- `server.rs`, `server/limiter.rs` & `server/monitor.rs`: `Shared { config, reality, ktls, local: Arc<LocalAddrs>, outbound: Outbound, xudp: Arc<XudpCache>, subs: Arc<Shares>, stats: Arc<Stats>, kernel: KernelCaps }` (`Outbound` owns the shared `Arc<Resolver>`), `preflight`, raw `accept4` over `AsyncFd`, least-loaded worker dispatch with 64-slot queues and 50 ms burst wait, a request judged by the settings in force when it arrives (clients open tunnels ahead of use, so a reload can fall between handshake and request), loopback `/healthz`, `/readyz`, `/metrics` (which samples the queues and the admission once per scrape).
- `server/doubts.rs`: `doubts(config, path)`, what is allowed in a config, but hardly meant. `check` and the menu print it; the start and each reload log `config_doubt`.
- `http1.rs`: what the servers and the proxy of HTTP/1 share: checks of request lines and header names, and where a body ends (`server/monitor.rs`, `fallback.rs`, `client/http.rs`, `client/forward.rs`, `update/https.rs`).
- `fallback.rs`: ALPN-aware kTLS fallback relay (`http1`/`h2c`, optional PROXY v2) or built-in nginx-style HTTP/1 responder.
- `share.rs`: `vless://` URI and Xray outbound JSON export (`links`, `prepare`, `MAX_LINK_SIZE = 16 KiB`).
- `update/`: the `update` command (`mod.rs`), with a blocking HTTPS GET over rustls (`https.rs`) and a JSON reader (`json.rs`) small enough to need no further crate. A release is staged in a temporary directory next to the program, so that `rename` replaces it at once; `tar -O` hands over the content alone, never links, owners or modes from the archive. In the TUI, `client/tui/updater.rs` looks and downloads on threads of their own; the program is replaced only after the session has ended and the system proxy is restored.
- `client/`: native VLESS client on `LocalRuntime` (`mod.rs`, `profile.rs`, `reality.rs`, `tunnel.rs`, `pool.rs`, `socks.rs`, `http.rs`, `stats.rs`, optional `tui/`): up to four threads (`worker.rs`, shared with the server) carry sessions—the accepting thread first, then the one with the fewest—sharing one demand-driven spare-tunnel pool (`pool.rs`, O(1) FIFO waiter delivery; a tunnel opened by another thread moves its socket to the runtime that uses it), TLS certificate-chain verification caching until the earliest certificate's `not_after` (`profile.rs`), single-packet TLS ChangeCipherSpec+Finished flight (`tunnel.rs`), `Rx`/`Tx`, kTLS `SOL_TLS`, Vision Direct splice, inline 19-byte Mux header, HTTP/1.1 proxy (`CONNECT` + forward), SOCKS5 UDP over XUDP (one tunnel for each app socket) with GRO/GSO, ingress framing and pooled idle reply storage, relaxed-atomic telemetry (`stats.rs`), glibc `trim_after_drains`, and an interactive `ratatui`/`crossterm` terminal UI (`tui/`, excluded from `--no-default-features` server builds) with a `0600` atomic profile store, live traffic sparklines, SOCKS5 self-test probe, and crash-safe macOS `networksetup` system proxy management.
- `client/route.rs` and `client/direct.rs`: which way a destination goes, and the way without the server. `Routes::of` compares the destination as the app gave it with the lists (`rules.rs`, the same as the server's `[outbound] block`); it never looks a name up, because the question would tell the local network what the tunnel hides. `LocalProxy::connect` is the one place where TCP sessions of both proxies split. A SOCKS5 UDP association splits per datagram: it opens a socket of its own for direct ones when the first comes, and looks each name up once, in a task, so a slow answer holds up nothing else. Direct bytes are in no traffic total, which are the tunnel's; `stats.rs` counts direct and blocked connections. All sockets that go around the server come from `direct.rs`.
- `client/flows.rs` and `client/tui/connections.rs`: the list of connections. An open TCP connection always has a `Flow` (one allocation and one map entry, about 0.2 µs from open to end, next to the 450 µs a tunnel takes), because a list opened later has to show it. All the rest waits for a `List`: connections that are over (`RECENT`) and the destinations of a UDP association (`DESTINATIONS`) are noted only while one is open, and dropped with it. Nothing runs on a timer; the screen looks when it samples the traffic. Counting costs one relaxed addition per chunk or run of datagrams.
- `client/tun/`: the TUN device. The client has no TCP stack of its own: `nat.rs` gives a packet from an app other addresses, so that it comes back to the system as one from `198.18.0.2` to a listener of the client, and the way back likewise; the port stands for the connection, in a table for each family. So each connection of an app is an ordinary socket, and goes through `LocalProxy::connect` like one of the proxies, with splice, kernel TLS, rules and the list of connections. A connection that the rules block, or that has nowhere to go, gets a reset before it exists. `packet.rs` reads and writes headers and changes checksums by what changed. Each UDP socket of an app has a `socks::carry` of its own, the same as a SOCKS5 association, with the device as `Source` and `Sink`. An app that asked a placeholder cannot tell who answers, so it hears only from the address that the name was found at, where the datagrams go around the server; those that come through the server have only its word for who sent them. `names.rs` answers questions about names with placeholders, one per name out of 130,000, which begin at a random place, so that an address from the last run rarely means another name; it answers AAAA and HTTPS with nothing, and passes on only what the network or a public resolver has to know. `resolver.rs` asks those, and answers apps that ask the system's resolver over TCP: a question that came over a connection goes on over one, because an answer was probably too long for a datagram, and each one for the public resolver gets a tunnel of its own, so that nothing else can follow it there past the rules. `Tun::serve` has the system use the device only once everything is served, and then connects to itself through it, which finds other VPNs and firewalls.
- `client/tun/helper.rs`, `takeover.rs`, `services.rs`: what needs an administrator. The client starts itself through `sudo` as a helper with a session and environment of its own. They talk over a socket pair, whose other end is the standard input of the helper: `sudo` passes on no other descriptor, and a path could be taken over by any program of the user. The helper hands over the device by `SCM_RIGHTS` and then knows only `up`, `down` and, for a Mac, `put back` with the resolvers of one service; the end of the socket, or a signal, means `down`. The default route stays: parts of the address space are more specific. On a Mac none of them may contain `0.0.0.0` or `::`: its kernel looks for the default route with these addresses, and takes the most specific route that has them. With `0.0.0.0/1` on the device it finds that one, and then the client's own sockets, which are tied to another interface, have no route at all. For the same reason the client does not start next to a VPN with such routes. On Linux every route belongs to the device, so there is nothing to recover; only a loosened `rp_filter` outlives a helper that gets `SIGKILL`. A Mac asks resolvers nearby past the device, so `services.rs` sets the resolvers of all network services, after a record of them in a locked file, which belongs to the user even if `sudo` started the client. The next start tries to restore them from it, but not every Mac lets a user do that; so before the device is switched on, `Link::setup` has the helper do it, or the next record would replace what the last one still knows. All programs of the system are looked up in `SYSTEM_PATH` only.
- Energy on a Mac: the threads that carry traffic, those of their blocking pools, the TUN helper and the background look for updates have the utility QoS class (`util::utility_thread`), which tells the scheduler to weigh energy over speed. Where they run stays its decision: utility threads may use the fast cores too. `BACKGROUND` would confine them to the efficient ones, but also mark their new sockets as background traffic, which gives way to the rest. A new thread does not inherit the class, so each one sets its own. The terminal UI's own thread keeps the default class, as does the one that waits for signals: it must restore the system proxy before a logout ends.
- `client/around.rs`: how the client itself gets past the device. While it is on, `net::connect`, `dns.rs` and `direct.rs` tie a socket to the interface of the default route if the device would get its traffic, which connecting a UDP socket tells without a packet. If the system's resolver gives a placeholder, the resolver of the network is asked. If the question cannot even be sent (`Failure::Unsent`), 1.1.1.1 is asked instead, past the device as well: macOS 15 lets only some programs use the local network, and makes an exception for a resolver only while it is the one of the system, which is the device now. An answer that does not come, or a bad one, is no reason to ask elsewhere, and names that only the network knows are never asked there. What the network is comes from `Around::outside`, which never looks itself, because on a Mac that means running four programs: `follow_network` does that on a blocking thread, every `LOOK`, or within a second after something failed (`forget`). Only a socket that cannot be tied waits for a new look, one for all that failed before it began. `follow_network` also looks each second whether the client still has the same address there; if not, `Dialer::start_over` drops the spare tunnels, which nobody would answer on, and `left_behind` ends the connections whose own address has gone from the machine, tunnels as well as direct ones. The system would keep them for up to two minutes, and the app behind the device cannot see why nothing comes. They end only once there is a new address of the same family: until then the same network may come back, and TCP goes on as if nothing had happened. The datagrams of an app open their next tunnel with the same GlobalID, so the server goes on with the same port. Without the device all of this costs one atomic load.
- `client/programs.rs`: runs programs of the system for the system proxy and the TUN device, replaced by a table in tests.
- `client/hello.rs`: the ClientHellos of `client/reality.rs`, one table of cipher suites and extensions per browser. `tests/hello/*.bin` holds what the browsers send, and the tests compare every constant byte with it. Chrome 160 and Firefox 162 were captured from the real browsers on Linux; Safari 26.3 is the profile of uTLS as Xray 26.11.9 sends it, not checked against a Mac. What changes from one connection to the next follows the browser too: GREASE values, Chrome's order of extensions, which key shares use the same X25519 key, and the cipher, key and payload size of the unused ECH extension. No profile pads: with an X25519MLKEM768 share the hello is far above the 512 bytes where browsers would. The session ID carries the REALITY authentication, sealed over the finished hello. Offering what a browser offers commits the client to little, because only a REALITY server gets past the certificate: compressed certificates, ALPS or a record size limit in the answer mean that the website answered. The `[ktls]` path stays on rustls, which cannot be told what to put in its ClientHello; sharing this builder would mean a TLS client of our own with certificate verification, for a path whose server does not pretend to be another website.
- `util.rs`: base64, hex, uuid, `random_bytes::<N>()`, `random_below(n)`, lock-free stderr logging, `utility_thread` (macOS QoS), `turn` cooperative budgeting, `spare` per-worker buffer pools, and glibc `trim_heap_soon`/`trim_after_drains`.

---

## ClientHello parsing — `src/tls/hello.rs`

`Incoming` keeps what has come of a hello, so that its caller can stop waiting,
look, and go on. Read the 5-byte record header, check type 0x16 and version
major 3, read exactly `len` body bytes (`1 <= len <= 16384`,
`MAX_RECORD_BODY`), and gather handshake bytes across at
most `MAX_HELLO_RECORDS` (512) records until the 4-byte handshake header's
length is satisfied. Single-record hellos are parsed directly from `wire`
without a separate reassembly copy. The first byte must be 0x16 and the
handshake type 1. The end or a reset before any byte arrives is `Stop::Closed`;
any violation, partial bytes before the end, or a total over `MAX_HELLO_BYTES`
(64 KiB) or `MAX_HELLO_RECORDS` is `Stop::Not`, and the cover gets all bytes read
so far.
`parse_hello_fields` (exposed in tests as `parse_client_hello`) is strict and
bounds-checked: legacy_version, random, session_id (≤ 32), cipher_suites (even
length), compression methods, extensions (no duplicate types, tracked inline up
to 32 extensions before spilling to a bitmap; total length exactly consumed),
and the extensions `server_name` (0), `supported_groups` (10),
`signature_algorithms` (13), `alpn` (16), `supported_versions` (43), `key_share` (51).
Extract SNI only for name type 0; lowercase it and strip a trailing dot. GREASE values
are kept as they are. The tests parse hand-built hellos and a real one, split them over
records and slow writes, cut and change them at every byte, and let them time out.

## REALITY handshake — `src/reality/{mod,auth,cert,cover,handshake}.rs`

**Auth** (match Xray REALITY exactly). Inputs: `hello.reality_x25519()`,
`hello.random`, `hello.session_id` (must be 32 bytes), and the REALITY AAD
(`hello.write_reality_aad` into a 2 KiB stack buffer, or a heap one for a
longer hello).
`shared = X25519(server_private, client_x25519)` (reject all-zero);
`auth_key = HKDF-SHA256(salt = random[0..20], ikm = shared, info = "REALITY", L = 32)`;
`plaintext(16) = AES-256-GCM-open(key = auth_key, nonce = random[20..32], aad = reality_aad, ct = session_id[0..16] ‖ tag = session_id[16..32])`.
The plaintext is `[ver0, ver1, ver2, 0, unix_secs u32 BE, short_id 8 bytes]`. Byte 3
must be 0. `short_id` maps to a user (constant-time compare over all users). Accept
only when `|now - unix_secs| * 1000 <= max_time_diff_ms`. Also require TLS 1.3 offered
and SNI in `server_names` (exact match, or `*.suffix` wildcard). **Replay cache**: key =
`hello.random`, TTL = `cfg.replay_retention()`, 16 keyed shards (`[Mutex<Replay>; 16]` with a
random per-instance salt inherited across reloads) with periodic purge, capped at 1,000,000
entries total (when full, reject: fail closed to the cover). Also a per-user token bucket
(`handshake_burst` 512, `handshake_rate` 128/s by default; one proxied TCP connection is
one handshake). Insert only after full auth succeeds.

**Cert** (`cert.rs`). At startup, generate one Ed25519 key pair
(`aws_lc_rs::signature::Ed25519KeyPair`) and hand-build a DER X.509 v3 certificate
template pre-framed as a TLS 1.3 Certificate handshake message (`cert_msg_for`):
serial 16 random bytes, empty issuer and subject, validity now−1d..now+10y
(UTCTime through 2049, GeneralizedTime from 2050), Ed25519 SPKI,
signatureAlgorithm Ed25519 (1.3.101.112), and a 64-byte signature BIT STRING. Per
connection, the signature bytes are replaced with
`HMAC-SHA512(auth_key, ed25519_public_key_32)`; the Xray client checks exactly
that. `certificate_verify_msg` builds the 72-byte CertificateVerify handshake
message on the stack: Ed25519 signature (scheme 0x0807) over
`0x20×64 ‖ "TLS 1.3, server CertificateVerify" ‖ 0x00 ‖ transcript_hash`.

**Cover** (`cover.rs`). `Covers` holds the configured `host:port` list, cached
`HostAddrs` entries (dialled via Happy Eyeballs, `HostAddrs::dial`, with a 250 ms
stagger and 5 s `CONNECT_TIMEOUT`), and the index of the healthy one. A
background `probe_loop` (every 600 s when all covers are healthy, 30 s
otherwise) drives failover and carries learned ticket profiles across reloads
(`inherit_profiles`). REALITY checks the ClientHello authentication before
dialing the cover, so that the cover sees the same either way. Only a hello that
is not whole after 100 ms (`COVER_PATIENCE`) has the cover dialled earlier. The
cover then gets each part as it
comes (`Listening`), while the server reads on for up to `client_hello_timeout`:
a website hangs up on silent clients after a time of its own, and that has to
run from the start. If the cover says something or leaves, the client is its
business from then on. If the hello turns out to be one of ours, the same
connection serves as the template; if it is for kTLS, the connection is dropped.
When authentication fails, the server forwards the
original ClientHello and splices to the cover. For authenticated clients it
reads the cover's handshake within a bounded time and byte budget, then drops
the cover connection:
- Record 1 must be a Handshake record holding a TLS 1.3 ServerHello (supported_versions
  = 0x0304, not an HRR, with the HRR magic random checked). That gives the **template**:
  cipher suite (must be 0x1301/2/3), key_share group (must have a matching client share
  we support), and exact extension bytes. If it isn't usable, fall back to our own
  defaults (suite: client's first of 1301/1302/1303; group: X25519MLKEM768 > X25519 >
  P-256 among the client's shares; ServerHello extensions supported_versions + key_share)
  and no record shaping.
- Then an optional CCS record (`emit_ccs` = whether the cover sent one), then the
  encrypted records: if the first is ≥ 512 bytes on the wire → `Coalesced{wire_len}`;
  otherwise read three more → `Positional{wire_lens[4]}` (once ≥ 512 bytes of
  encrypted handshake data have arrived, remaining slots use a 100 ms
  `INTER_RECORD_BUDGET` so 2- or 3-record covers degrade promptly), then a
  bounded **non-blocking** check (`RecReader::fill_now`, capped at 8 max-size
  records) for a fifth record header → `pre_cfin_nst: Option<wire_len>`. Overall
  budget 3 s for these reads. On timeout, use what you have or no shaping.

**Handshake** (`handshake.rs`). Our ServerHello = the cover's ServerHello message with
its key_share bytes replaced by ours (same group, so same length), legacy_session_id
echoing the client's, and the cover's server random kept. With no template, build one
ourselves. TLS 1.3 key schedule (RFC 8446 §7.1), suite hash SHA-256 or SHA-384 (0x1302).
Write ServerHello as a plaintext record, then CCS (`14 03 03 00 01 01`) if `emit_ccs`
(or always, with no template), then EncryptedExtensions (ALPN: under Positional, the
first client ALPN whose EE fits slot 0, else none; otherwise the client's first ALPN),
Certificate (one entry, no extensions), CertificateVerify, Finished. Pad the records to
the cover's shape with TLS 1.3 inner zero padding: Coalesced = all four messages in one
record of exactly `wire_len`; Positional = one message per record of exactly
`wire_lens[i]`. If ours don't fit, emit them unshaped in one record (don't fail). If
`pre_cfin_nst` is set, also send a genuine NewSessionTicket (handshake type 4,
lifetime 7200, random age_add, 8-byte nonce, random ticket, no extensions) under the
**server application** key, padded to that length. Send the whole flight with one
write. Then read from the client (bounded, within `timeout`): skip a plaintext CCS
record if present; the next record must decrypt under the client handshake key to a
Finished whose verify_data matches. Anything else → `Outcome::Closed` (the client was
authenticated, so no cover fallback at this point). After a valid Finished, send
**post-ClientFinished NewSessionTickets** like the cover does: `Covers` keeps a profile
of (count, wire lengths) learned by the background prober (a rustls client with a
no-verify verifier that completes a handshake with the cover and records the wire
lengths of up to 8 encrypted records arriving within `clamp(3 * rtt, 300 ms, 2 s)`
after its Finished; default `[count 2, natural size]` when unknown). Return `Established { rx: client app keys
seq 0, tx: server app keys with seq counting every app-key record sent, leftover: bytes
read past the Finished record }`.

The unit tests check the key schedule against the vectors of RFC 8448 §3 (simple 1-RTT),
the structure and signature of the certificate, the exact lengths of the flight on the
wire, and each reason to refuse a client. The loopback suite exercises the built-in
REALITY client and Xray-core.

## Kernel TLS — `src/ktls/{accept,sol}.rs`

`KtlsState::new`: load the PEM chain and key via `load_server_pair`
(`rustls::pki_types::pem::PemObject`, also used by `server::preflight`).
Build a `ServerConfig` with the aws-lc-rs provider (default kx groups with
X25519MLKEM768 first, as the `prefer-post-quantum` feature gives), TLS 1.3 and 1.2,
`alpn_protocols = cfg.alpn`, `enable_secret_extraction = true`,
`send_tls13_tickets = 2`, `ServerSessionMemoryCache::new(1024)`, and an
`aws_lc_rs::Ticketer`. `Shared::kernel` holds per-AEAD `KernelCaps { aes128,
aes256, chacha20 }` probed once via `sol::probe()` when `cfg.kernel` is enabled.

`handshake`: create a `rustls::ServerConnection`, feed `hello.wire`
(`read_tls` + `process_new_packets`), then loop: write all pending `write_tls` output
to the socket; if the handshake is done, stop; otherwise read from the socket
and feed it in. When `exact_boundary` is true (`shared.kernel.any()`) and TLS
1.3 is negotiated, reads **exactly one** TLS record (header, then body) so the
socket's receive queue ends on a record boundary for `TLS_RX`; otherwise uses
buffered `RecReader` reads to cut syscalls and returns any trailing bytes in
`KtlsEstablished::leftover`. After the handshake, flush pending output
(NewSessionTickets) and call `dangerous_extract_secrets()`, mapping into
`DirectionKeys::from_rustls(version, ..)`. On a rustls error, write its alert
and return `Err(InvalidData)`. Overall `timeout`.

`sol.rs` (Linux uapi, via `libc`): `SOL_TLS = 282`,
`TCP_ULP = 31`, `TLS_TX = 1`, `TLS_RX = 2`, `TLS_SET_RECORD_TYPE = 1`,
`TLS_GET_RECORD_TYPE = 2`, `TLS_1_3_VERSION = 0x0304`, cipher types AES_GCM_128 = 51
(key 16, iv 8, salt 4, rec_seq 8), AES_GCM_256 = 52 (key 32), CHACHA20_POLY1305 = 54
(key 32, iv 12, salt 0, rec_seq 8). crypto_info iv = `keys.iv[4..12]` with salt =
`keys.iv[0..4]` for GCM, and the full 12-byte iv for ChaCha. rec_seq = `keys.seq` BE.
`probe()` builds a loopback pair and probes `TCP_ULP` + `TLS_TX`/`TLS_RX` independently for
AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305, returning `KernelCaps` (`KernelCaps::NONE`
cleanly on kernels without `CONFIG_TLS`). After an RX install, `TLS_RX_EXPECT_NO_PAD` (4) is
set best-effort (Linux 6.0+, cached after `ENOPROTOOPT`/`EOPNOTSUPP`): Xray's clients never
pad, and a padded record is still decrypted correctly, a second time (`TlsRxNoPadViolation` in
`/proc/net/tls_stat`; the UML e2e asserts it does not grow). Unit tests cover struct layouts
and the `ENOENT` path. `splice`: thread-local pool of non-blocking pipes
(`pipe2(O_NONBLOCK|O_CLOEXEC)`, `F_SETPIPE_SZ` to 256 KiB, at most 16 per worker and 64
globally to stay well under `fs.pipe-user-pages-soft`). An idle splice holds no pipe: past
that limit, about 250 pipes, an unprivileged user gets 8 KiB ones, and splicing through
those costs over four times the CPU. Loop (`splice` / `splice_counted`): poll `turn::readable(from)`
via `turn::at_once` (returning the pipe to the pool before waiting if not ready), then
`try_io(Interest::READABLE, || splice(from → pipe, cap, SPLICE_F_MOVE|SPLICE_F_NONBLOCK))`;
0 = EOF; then drain the pipe into `to` with `to.writable()` + try_io splice and charge
`turn::spend(n / (4 * turn::BYTES))`. A pipe that
still holds data on error is closed, not pooled. Loopback unit tests verify `splice` and EOF
propagation. The User-Mode Linux suite exercises kernel TLS transmit and receive.

## Sockets and destinations — `src/net.rs`

`LocalAddrs` collects interface addresses through `getifaddrs`. The server
refreshes the list every 60 seconds and on reload. If that fails, as where a container
forbids netlink sockets, it keeps the last list and logs `own_addresses_unknown` once.
Destination checks inspect embedded IPv4
addresses in mapped (`::ffff:0:0/96`), compatible (`::/96`), SIIT
(`::ffff:0:0:0/96`), ISATAP (`0000:5efe:*` / `0200:5efe:*` interface IDs), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`
unconditionally blocked), 6to4 (`2002::/16`), and Teredo (`2001::/32`) addresses. Even with private destinations enabled,
the server rejects its own non-loopback addresses and infrastructure ranges
(IPv4/IPv6 link-local, CGNAT `100.64.0.0/10`, cloud metadata/control-plane IPs
`168.63.129.16`, `fd00:ec2::/32`, `fd20:ce::254`, and `64:ff9b:1::/48`). TCP destinations also
exclude the active monitor. UDP may use the same address and port because
the monitor listens on TCP.

`outbound::Outbound` resolves names through the shared DNS resolver and races
vetted addresses under the configured connect deadline. It interleaves
address families, staggers launches by at most 250 ms, and allows up to four
pending attempts. The first success wins. When racing targets via SOCKS5,
all proxy address races share the same four slots for the request. Each slot
covers TCP connect through completion of the SOCKS5 exchange.

The server binds the configured addresses. No `TCP_DEFER_ACCEPT` (it delays silent
connections on their way to the cover, which changes their timing), and `tune_stream` gives
every relayed socket (client, destination, cover, fallback, proxy) `TCP_NODELAY` and `TCP_NOTSENT_LOWAT` = 128 KiB; `enable_keepalive`
sets `SO_KEEPALIVE` (`60 s / 15 s / 4`) and `TCP_USER_TIMEOUT = 30 s` on
authenticated client and outbound destination sockets; all best effort.
`restore_default_notsent_lowat` clears the low-water override before every
`splice(2)` handoff: on the client socket for both kTLS and Vision Direct
downlink splice, on the destination socket for Vision Direct uplink splice, and
on both sockets for cover fallback splice (`tcp::splice_pair`). `sd_notify`:
`std::os::unix::net::UnixDatagram`; abstract sockets start with `@`.

The receive buffer of a destination socket grows on the relay's word, not the
kernel's (`arrivals::Room`, on `SO_BUF_LOCK`, Linux 5.14 or later). By itself, Linux
lets one large read raise it to the maximum in `tcp_rmem`, and a destination that
sends faster than the client reads then fills it. At 350 Mbit/s and 40 ms, 64
downloads from sites 4 ms away held 112 MB that way. On a machine with 1 GiB that is
past `tcp_mem`, and the kernel drops data of every connection. With `Room` they hold
24 MB at the same speed; from sites 20 ms away it is no better than without.

More room makes the destination send more, a round trip later. So the relay enlarges
the buffer when the client would run out before that: when data arrives after nothing
was waiting, and the client's socket sends what it still holds within one round trip of
the destination (`net::runs_out`, from `tcpi_pacing_rate` and `tcpi_rtt`). Each step
asks for eight times as much, once a quarter of the buffer was read since the last. At
the maximum the kernel takes over again. "Nothing was waiting" alone is not enough: 64
downloads still got to 900 KiB each. Without the look at the client's speed, 4 MiB from
a site 20 ms away took 550 ms instead of 400.

What a cover sends is held the same way: anybody could otherwise have the server hold
that much, by asking the cover for a large file and not reading it. The client's own
socket is left to the kernel, for its window is what a probe can see.

## VLESS and Vision — `src/session/{vless,vision}.rs`

The wire format follows Xray-core. **VLESS request**: version
0x00, uuid 16, addons length u8 + protobuf addons (field 1 = flow string, field 2 =
seed bytes; skip unknown fields correctly, reject malformed varints), command u8
(1 TCP, 2 UDP, 3 Mux), then, unless Mux, port u16 BE + address type (1 = IPv4 4 bytes,
2 = domain u8 len + bytes (len ≥ 1, valid UTF-8), 3 = IPv6 16 bytes). Flow "" → None,
"xtls-rprx-vision" or "xtls-rprx-vision-udp443" → Vision, anything else → Invalid.
**Vision**: frame = [uuid 16, first frame only] command u8, content_len u16 BE,
padding_len u16 BE, content, padding (zeros). Max wire frame 8192. Commands 0 Continue,
1 End, 2 Direct. Padding: long padding when content < 900 and `long_padding`:
`random_below(500) + 900 - content_len`, else `random_below(256)`, capped at
`8192 - 21 - content_len`. The traffic classifier in `vision.rs` inspects the inner TLS
handshake and tracks application-data record boundaries across reads to decide
when the downlink can switch to raw relay. The outer record payload grows
with the record count, up to 16384 bytes. Frames can span consecutive
records. The VLESS response header shares the first frame's record.

`Rx` and `Tx` start in `Pending(DirectionKeys)` so AEAD key schedules are only
expanded if userspace crypto is actually needed before `SOL_TLS` takes over.
`Tx::send_from` takes a read buffer from the worker's spares (`util::spare`)
when there is something to read and gives it back before it waits, so an idle
stream holds none and busy streams share memory that is still in the cache. So
does the download of a Mux TCP sub-session. In userspace TLS
without Vision framing it reads straight into the place the plaintext has on
the wire and seals it there. The first read takes one record. After a full
record the next read may fill the buffer, initially four records. A full
four-record read with more data already queued can grow the buffer to eight
records between writes. At most eight buffers per worker can grow, including
those waiting on writes and those in the spare pool. Dropping a buffer returns
its permit even on cancellation. This adds at most about 512 KiB per worker.
Vision keeps its 8 KiB framing limit and a pending kernel handoff still reads
one record. When a read filled one record or more and `FIONREAD` says more is
there, `MSG_MORE` lets the end share a packet with the next write. Only bytes that are
certain to follow count: not the end of the stream, and on the way in not a next record,
which may turn out to be empty.

`Tx` reuses one empty flushed record buffer (`SPARE_RECORDS`, up to `4 * MAX_PLAINTEXT`) per
worker between non-Vision bursts, so idle Mux/UDP tunnels do not each retain a write buffer.
In userspace TLS it lets the TCP `FIN` carry the closing alert (`MSG_MORE` before shutdown),
so close sends one fewer packet.

`Rx` starts with a small buffer (4 KiB, `spare::SMALL`) and doubles it while
reads fill it. In userspace TLS (`!kernel_ok`), read-ahead beyond one record
(`MAX_RECORD`) can grow up to `SOFT_BUF` (16 typical TLS 1.3 records), gated by
a per-worker `BULK_READERS = 64` permit budget (~16 MiB). When a userspace
`SOFT_BUF` buffer is drained between records and the socket is not immediately
readable, `Rx` returns it immediately to the worker's `BulkPool` (up to
`BULK_SPARES = 4` reusable batches, ~1 MiB) instead of holding it while idle;
one per-worker timer evicts unused pooled batches after 1 s (`IDLE`) and calls
`util::trim_heap_soon`. Other grown buffers (kernel/raw up to `RX_BUF`, or
partially-filled soft buffers) are kept for 1 s of silence before shrinking and
calling `util::trim_heap_soon`: one `malloc_trim(0)` on the blocking pool, five
seconds later, for all streams that went quiet meanwhile. Streams whose buffer
never grew arm no timer and return their 4 KiB buffer to `spare` while waiting.
Once Vision ends in `Plain` mode and inner-TLS sniffing completes
(`filter_remaining() == 0`), `Rx` drops its `VisionDecoder` so subsequent queued
bulk reads take the zero-copy `read_batch` path. `Rx::read_batch` opens up to
`MAX_RX_BATCH = 16` already-buffered userspace TLS records in place into
`RxBatch` (`[IoSlice; 16]`), which `tcp::relay` forwards directly via `writev(2)`
(`RxBatch::write_to`).

## Mux.Cool and XUDP — `src/session/mux.rs`

The session owns the sub-session map and the only client writer. Dropping an
entry cancels its worker, including on ID replacement or session shutdown.
Queued replies and completion messages carry the generation of the worker
that sent them. The writer discards them if the client has reused the ID.
The client and server share the wire codec in `mux/codec.rs`. TCP relay,
backpressure and stall handling live in `mux/tcp.rs`. UDP relay, socket
leases and reply routing live in `mux/udp.rs`.

Mux.Cool frame: `u16 BE metadata_len`, metadata = `session_id u16 BE, status u8
(1 New, 2 Keep, 3 End, 4 KeepAlive), option u8 (bit0 Data, bit1 Error)`, then
**if status == New**: `network u8 (1 TCP, 2 UDP)` + `vless::read_port_addr`, then, if
UDP and ≥ 8 bytes remain, an 8-byte XUDP GlobalID; **else if status == Keep and
metadata_len > 4**: `network u8 (2)` + port/addr (the per-packet UDP destination,
XUDP). Ignore any trailing metadata bytes. If option has Data: `u16 BE length` + data.
Metadata len ≤ 512; data ≤ 65535.

Server behaviour (Xray `common/mux/server.go` + `common/xudp`):
- New TCP: dial via `ctx.shared.outbound.dial_tcp(host, port, &ctx.shared.local)`;
  frame data goes to the socket; socket data comes back as `Keep|Data` frames
  (metadata len 4); on socket EOF send `End`; on uplink `End` close that sub-session
  by dropping its sender so the task drains what is queued, and **do not answer with
  an `End` of your own**: the client has already removed that session.
  On dial failure send `End` with option Error.
- New UDP: get the association from `XudpCache` when a GlobalID is present (key
  `(ctx.user, global_id)`, so the same GlobalID keeps the same local UDP port: full
  cone), else a fresh `net::DualUdp`. Each datagram goes to the frame's address (the New
  address or the Keep frame's per-packet address), resolved with
  `ctx.shared.outbound.resolve_udp`.
  Responses go back as `Keep|Data` frames **with** `network=2 + port/addr` of the
  source (metadata len > 4) so the client knows the sender.
- `KeepAlive`: no-op (drain any data). Unknown session on Keep: send `End` for it.
  Multiple concurrent session ids (0..=65535) must work, up to `MAX_SUBS` (1024) per
  session and, process-wide, half the `RLIMIT_NOFILE` soft limit, which the program
  raises to 65,536 at its start if it may and it is lower. With several users
  configured, none may hold more of the process-wide ones than are still free
  (`shares.rs`): one gets no more than half, the next one half of the rest, and so on.
  A New past the per-session limit is answered `End|Error`; past the others it is also
  logged as `mux_subs_exhausted`, at most once a second. UDP never waits on
  a destination: datagrams are dropped when larger than 8192 bytes, past the session's
  1 MiB UDP backlog, or past 1024 for one sub-session. The backlog counts the queue
  entry, payload allocation and destination name until the datagram is sent or dropped.
  One read from the client can bring hundreds of small datagrams before a sub-session
  gets to run, so consecutive `Keep` frames for the same live UDP sub-session
  pack matching equal-sized payloads into shared runs while preserving per-packet
  and `GSO_MAX` (64) limits, reserve up to `GSO_MAX` channel slots in one call,
  and if a burst leaves less than `2 * GSO_MAX` (128) slots of headroom the uplink
  yields once (`yield_now`) so the UDP sender can drain before dropping packets,
  without blocking on a full queue. The Mux writer returns its reply coalescing
  buffer to a per-worker spare slot between bursts so idle sessions do not retain it.
  On End, stop forwarding replies and drain the accepted datagrams before releasing
  the lease. For both TCP and UDP, data on End uses the same queue limits as Keep.
  The downlink queue is 64 frames, and those of 2 KiB or more share 32 KiB of it: on a
  slow client link the queue is always full, and a reply that joins it waits until all of
  it is sent. Smaller frames pass the ones that wait for that room. A UDP sub-session reuses its last IPv4 literal
  destination for 5 s. Named destinations honor the shared DNS cache TTL.
  Short TCP requests under 2 KiB can use one nonblocking write from the
  dispatcher once the worker finishes prefix filtering and all earlier
  writes. The worker owns the socket. A blocked write queues the full frame,
  a short write queues the remaining suffix, and a terminal error goes to
  the worker for the usual error response.
  Each queued TCP frame counts against the byte and message limits of its
  sub-session (`MAX_TCP_BACKLOG = 2 MiB`, `MAX_TCP_QUEUE = 1024`) and the
  session as a whole (`MAX_SESSION_BACKLOG = 16 MiB`, `MAX_SESSION_QUEUE = 32_768`),
  tracked together in one atomic `QueueDepth` that notifies only on limit
  crossings. The frame owns this charge until
  its write completes or the frame is dropped, including failed sends and
  cancelled writes. Counting messages bounds the memory used by many tiny
  frames. Over either budget the uplink
  **waits** for the destination: Mux.Cool has no per-stream flow control, so not
  reading the stream is the only way to slow the client, and it is what Xray's own
  server does. The cost is head-of-line blocking: while it waits, the other
  sub-sessions' uplink waits too. A fast upload to a slow destination is slowed to its
  pace, never killed. A destination whose backlog has not *moved* for `STALL_GRACE`
  (60 s, measured from the last write, or from when the queue last went from empty to
  non-empty) is shed, with `End|Error`, when it costs something: it is over its own
  budget, the session is over budget (largest stalled backlog first, only as many as
  it takes), or the client already ended it, since nothing else would ever reap a
  half-closed sub-session. A periodic reaper (`REAP_TICK = 5 s`) covers the last
  case while the uplink is not waiting.
- UDP goes to and from the kernel in batches, without waiting for a batch to fill.
  `DualUdp` enables `UDP_GRO` on bind; `DualUdp::recv_batch` reads up to 32
  waiting messages per `recvmmsg` into thread-local 64 KiB slots and splits any
  GRO aggregate (up to 128 segments) before handing datagrams to callers.
  Datagrams already queued for one destination (drained in bursts up to
  `GSO_MAX = 64`) are sent by `DualUdp::send_all`, which hands equal-sized runs
  (up to 64 datagrams / 65,507 bytes) to the kernel in one call (`UDP_SEGMENT`)
  and falls back to single sends for sizes the kernel refuses. Replies for one
  sub-session share a queued message up to 8192 bytes, the size one datagram may
  already have, so the queue's limit in bytes does not grow. Plain VLESS UDP
  reads the same way, bounds upload batches to `GSO_MAX` datagrams per
  `send_all`, and writes the replies of one batch together. The native client's
  SOCKS5 relay uses the same socket type towards the app: it receives segmented
  uploads through the GRO splitter, groups adjacent equal-sized same-peer
  requests (framed once at ingress as XUDP `Keep` frames),
  reserves whole bursts for an established tunnel in one call, lets tunnels
  run when a queue is full before dropping anything, and sends packed answers
  with `DualUdp::send_packed` (one buffer slice per GSO run). XUDP sockets and
  the client's towards the app ask for a deeper receive buffer, since their
  readers never wait for a client. Plain VLESS keeps the default until one batch
  contains 32 replies from its destination. It then asks once for up to twice
  the default, capped at 512 KiB including Linux overhead. Private Mux sockets
  keep the default to limit delay behind a slow client.
- UDP replies larger than 8192 bytes (Xray's `buf.Size`) are dropped. Xray's client
  rejects a larger packet frame with an error that ends its whole Mux connection. The
  writer's chunk size is not the limit: frames are split across chunks.
  All downlink frames go through one `mpsc` to a single writer loop calling
  `tx.write_chunk`, batching to `tx.max_chunk()` (splitting a batch at any byte offset is
  legal: the reader re-buffers across reads).
- `XudpCache`: `Mutex<HashMap<([u8; 16], [u8; 8]), Entry>>` keyed by the user's **uuid**
  (not the config index, so a reload that reorders users cannot hand one user's socket
  to another) plus the GlobalID, holding `Arc<DualUdp>`, a lease count, and a last-used
  time. The cache is process-wide and survives config reloads. Entries with 0 leases
  expire after 300 s (swept every 60 s, and on any miss) and are evicted LRU when at
  capacity (4096 overall, 64 per user);
  **idle entries never block new ones**. When every entry is leased, a new association
  simply isn't cached. One `UdpHub` owns each cached socket's receive loop and routes a
  datagram to the sub-session that last sent to its source, falling back to the
  association's default sink so a peer may still answer from an address the client never
  addressed (full cone).
- `serve_udp`: plain VLESS UDP, `u16 BE length + payload` both ways, one destination.
- The session ends when uplink EOF is followed by all sub-sessions finishing, or on
  `ctx.activity.idle_expired(ctx.idle_timeout())`, or on any I/O error from rx/tx.
  Call `ctx.activity.touch()` on traffic in either direction. When the idle timer fires
  the session survives only while some TCP sub-session has a queued backlog that is still
  moving (not stalled for `STALL_GRACE`): a destination that is slowly draining an upload
  keeps it, an idle session or one whose only backlog is stuck ends.

All of this runs in the caller's task, with a spawned task for each sub-session. The tests
cover the frame codec, TCP and UDP sub-sessions against loopback servers, the source address
in XUDP replies, the GlobalID cache keeping its port, and what happens when a destination
stalls or a session ends early.

---

## Operations

- `rules.rs`: `Rules`, a list of names, networks and ports, as `block` and `via_proxy` have it.
- `outbound.rs`: `Outbound` owns every destination decision. `dial_tcp(host, port,
  local)` and `resolve_udp(..)` check, in order: `block` domain/port rules (before
  DNS), resolution via `dns::Resolver`, `block` IP rules and `net::is_blocked`, the
  `ip` family policy. Then the destination is dialled directly (`net::race_connect`,
  Happy Eyeballs, `connect_timeout`) or, when it matches `via_proxy`, through the SOCKS5
  upstream. The proxy always receives the vetted IP, never the name, so a proxy on this
  host cannot be used to reach loopback. Errors for refused destinations are
  `PermissionDenied`. `BtTcpSniff` (stateful 20-byte prefix sniffer across split
  TCP writes) and `bittorrent_udp` recognise the BitTorrent handshake, DHT,
  tracker and uTP SYN (first packet to a peer only).
- `dns.rs`: one process-wide `Resolver`, carried across reloads while `[dns]` is
  unchanged. Concurrent lookups of one name share a query (`OnceCell` per name).
  Positive answers are cached for their TTL, clamped to `min_ttl..max_ttl`. Negative
  answers are cached 10 s and failures 2 s, counted from when the answer arrives. A CNAME
  chain's lowest TTL bounds the answer's. Pending slots count toward `cache_size`, and a
  slot whose lookup was abandoned is evicted. A hit in the last quarter of the TTL starts
  one refresh in the background, so a name in steady use never makes a connection wait;
  if the refresh fails or loses a family, the old answer serves out its TTL. `localhost`
  and `*.localhost` (RFC 6761) resolve directly to loopback on both backends. With no
  servers, the system resolver is used with `system_ttl`, on the absolute name (`host.`).
  It repeats a lost query only after 5 s, so a second lookup
  starts beside one that has no answer after 1 s, unless the user already has half of the
  lookups they may have at once. The stub resolver uses a random ID and a fresh socket per
  query, checks the question, sends EDNS(0) at 1232 and falls back to TCP on TC. It sends
  an unanswered query again after 400 ms (doubling), and asks the next server as well
  after 1 s of silence, or at once on a failure; the server that answered is asked first
  from then on. A and AAAA are queried in parallel. Once A has addresses, AAAA gets 50 ms
  more (RFC 8305); the other way round it is 150 ms, as IPv4 is the fallback. When one of
  them is late or fails (not merely empty), the other's addresses are cached only for the
  failure TTL, so the lost family is asked again soon. With `outbound.ip` at `ipv4_only`
  or `ipv6_only`, only that family of a destination is looked up, by the system resolver
  too. The cache tells such answers from those for both families, which the SOCKS5 proxy's
  own name gets.
- `host.rs`: the addresses of the hosts the process itself dials, which are the covers,
  the fallback site and a client's server. Literal IPs are stored inline and bypass lookup/locking;
  names come from the system resolver and are used for 60 s (cache hits check
  age once). Dials that miss together share one lookup and its result, even a
  failure. The lookup runs on if a dial gives up; after 5 s without an answer,
  new dials start another. A dial that finds the addresses older than 30 s has
  them looked up again in the background, and a failed dial discards only the
  list it used. A resolver can fall silent while the host is well, so the last
  addresses stay in use until a lookup finds others: a lookup that fails has them
  as its result, and a dial waits 1 s for one that is late, unless a dial to them
  has failed. With TUN the client looks its server up before the device is switched
  on. After that the system only has placeholders, and the resolvers nearby may
  not answer the client itself.
- Strangers (`server/limiter.rs`): every connection is one until it logs in, by a REALITY
  ClientHello that authenticates or by a known UUID on a kTLS domain. Strangers may hold
  half of `max_connections` (at least 1). When their share or the whole is full, the next
  connection waits, first come, first served, until the stranger that has been here longest
  has had `TIME_TO_LOG_IN` (2 s). That one is then reset, whatever it does: silent, in a
  handshake, spliced to a cover or a visitor of the fallback. Without those two seconds, new
  arrivals would push out users in the middle of their handshake. A user is never asked to
  leave, so a flood has to keep opening `max_connections` / 4 connections a second to keep
  users waiting. There is no limit per address. The cover decides how long a silent client
  may stay otherwise: `idle_timeout` counts only from when it has hung up, for a client that
  does not follow. An hour of silence (`COVER_SILENCE`) ends a relay whose cover never does.
- Removed users: the limiter also knows the login of each connection (UUID, and the
  short id with REALITY). Once a reload has published the new settings, `keep_only` ends
  the sessions whose login no longer exists. A session tells its login before it looks
  the user up, so a reload in between either refuses the request or ends the session.
- System resolver (`dns.rs`): at most 128 `getaddrinfo` calls at once, each counted until
  it returns, even if nobody waits any more. They are shared like the Mux sub-sessions
  (`shares.rs`): one user gets no more than 64, the next one half of the rest. The
  client has no users and gets 64. Past that, a lookup fails at once
  (`dns_resolver_busy`). This is not remembered as an answer, or the user who has too
  many could keep any name from the others for as long.
  `EAI_NONAME`/`EAI_NODATA`/`EAI_FAMILY`/`EAI_ADDRFAMILY` are negative answers; anything else is a failure.
- Handshake limit (`server.rs`): a resizable `Limiter` of `max_handshakes`. A slot
  is held from the parsed ClientHello to the end of the REALITY/kTLS handshake (never
  while the hello is read, during a cover splice or in a session). Uncontended
  handshakes take a free slot immediately without touching the clock or arming a
  timer; contended ones wait up to `handshake_timeout`. Reading the hello is
  bounded by `client_hello_timeout` and `max_connections` instead: taking a slot before
  it would let idle connections that never send a byte block real handshakes. Each
  handshake runs under `handshake_timeout`. When others wait, the one that has run
  longest is reset after `TIME_TO_LOG_IN`: a hello and then silence costs a stranger
  nothing.
- Session accounting: `tcp::relay` keeps `Totals` in a `Cell` as bytes move, and `Ctx`
  counts Mux/UDP bytes, so `run::dispatch` logs one `session` line at info for every
  session, failed or not.
- Logs go to stderr only: under systemd to the journal, which adds the time and has its
  own limits.
- `check_cover.rs`: a blocking, std-only probe (rustls `ClientConnection`, WebPKI
  roots from the system bundle). It never runs inside the server.
- `cli/`: `setup` (wizard), `menu` (numbered management menu), `user` (scripted
  add, remove and list), and `reload` (matching active-service reload), backed by
  `actions.rs`, `args.rs`, `doc.rs`, `files.rs`, `system.rs`, and `term.rs`.
  `term.rs` holds the prompts, whose input and output a test can replace.
  `doc.rs` edits the TOML in place (`toml_edit`) so comments survive; reads go through the real
  parser. Every save is validated with `config::parse_at` and `server::preflight`
  before `files.rs` locks the original, writes a durable backup, and replaces it
  atomically. `system.rs` wraps systemctl, journalctl, useradd and file
  permissions. The only network access is the cover probe.
