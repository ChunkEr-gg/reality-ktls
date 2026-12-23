# reality-ktls v2 — design and module contract

One binary and one public socket (`[::]:443`). Each connection's ClientHello is read
record by record (never past its last byte) and routed on its SNI:

| SNI | Path |
|---|---|
| in `reality.server_names` | REALITY: dial a cover, forward the ClientHello, authenticate. Unauthenticated → splice client⇄cover. Authenticated → our own TLS 1.3 server flight shaped like the cover's, then VLESS (+Vision). |
| in `ktls.domains` | rustls handshake (aws-lc-rs, X25519MLKEM768, TLS 1.3/1.2), fed one record at a time. Then the first application-data record decides: valid VLESS + known UUID → proxy; anything else → fallback web server (ALPN aware, optional PROXY v2). No waiting for more bytes, so there is no timing oracle. |
| anything else / not TLS | raw splice to the REALITY cover if REALITY is configured, otherwise close. |

After any handshake the session layer gets `DirectionKeys` (key, iv, seq) for each
direction. Data then moves via our own record layer (`tls/record.rs`), or the kernel
(SOL_TLS) once a direction is safe to hand over: at once for ktls sessions, and after
Vision `End` (or for Mux/UDP/non-Vision) for REALITY sessions. Vision `Direct` drops
the outer TLS and splices raw TCP.

The accept loop dispatches each connection to a worker. Workers run
single-threaded Tokio runtimes, with one task per connection. TCP relays join
the uplink and downlink futures in that task and share local state through
`Cell` and `RefCell`. On abort, the relay sets zero linger so the socket closes
with a reset.

A connection gives way to the others on its worker after about 256 KiB, or 128
datagrams (`util::turn`). Relays wait with `readable()` and then try, which uses
none of tokio's task budget, so while both ends keep up they would otherwise hold
the worker until the transfer ends. They charge what they moved to that budget and
wait for the next turn before a read, never after one, so a dropped future loses
no data. New loops around `try_read` or `try_io` need the same.

Logs use `crate::log!(level, "event", key = value, ...)`. Levels 0 through 3
are error, warning, info, and debug. Session logs omit client IP addresses.

Shutdown cancels listener and maintenance tasks and signals all connection
workers to stop. Workers drop their local sessions and sockets before they
report completion. The server waits up to two seconds for the workers and
joins their threads. A system resolver call already running in the blocking
pool can outlive the cancelled lookup and must not hold up process exit.

## Shared interfaces

- `tls/record.rs`: `Copy` `DirectionKeys { version, aead, key: [u8; 32], iv, seq }`, `Sealer::{seal, seal_slices}`,
  `Opener::open(&mut record) -> (inner_ct, range)`, `record_len(buf)`, `DirectionKeys::tls13(aead, hash, secret)`,
  `DirectionKeys::from_rustls(..)`, `Aead::from_tls13_suite`.
- `crypto.rs`: `hmac_buf`, `hmac_sha256`, `hmac_sha512`, `hkdf_extract_buf`, `hkdf_expand_with_key_into`,
  `hkdf_expand_label_with_key_into`, `TranscriptHash`, `digest`, `SecretBuf`,
  `Hash::{Sha256,Sha384}`, `StaticX25519`, `key_exchange(group, client_share) -> (server_share, secret)`,
  `server_share_len(group)`, `aes_256_gcm_open`, group ids `X25519`, `SECP256R1`, `X25519MLKEM768`.
- `config.rs`: `Config`, `Reality`, `Ktls`, `User { name, uuid, short_id }`, `split_host_port`, `valid_server_name`.
- `session/io.rs`: `PlainRead::read_chunk`, `PlainWrite::{max_chunk, write_chunk, close}`.
  `max_chunk` is the largest chunk one `write_chunk` call accepts (Vision is the
  binding constraint: a chunk is reshaped into frames and any piece over the
  frame limit aborts the session). Batchers must split at that boundary.
- `session/ctx.rs`: `Ctx { shared, user, activity, up, down }`, `Activity::{touch, idle_expired}`.
- `server.rs` & `server/monitor.rs`: `Shared { config, reality, ktls, kernel: KernelCaps, local: LocalAddrs, dns: Arc<Resolver>, outbound: Outbound, xudp: XudpCache, stats: Arc<Stats> }`, raw `accept4` over `AsyncFd`, least-loaded worker dispatch, a request judged by the settings in force when it arrives (clients open tunnels ahead of use, so a reload can fall between handshake and request), loopback `/healthz`, `/readyz`, `/metrics`.
- `client/`: native VLESS client (`mod.rs`, `profile.rs`, `reality.rs`, `tunnel.rs`, `pool.rs`, `socks.rs`, `http.rs`, and optional `desktop/` GUI) reusing `Rx`/`Tx`, kTLS `SOL_TLS`, Vision Direct splice, HTTP/1.1 proxy (`CONNECT` + forward), and full-cone XUDP.
- `util.rs`: base64, hex, uuid, `random_bytes::<N>()`, `random_below(n)`, lock-free stderr logging and rotating 0600 log file.

---

## ClientHello parsing — `src/tls/hello.rs`

`read_client_hello` uses one overall deadline. Read the 5-byte
record header, check type 0x16 and version major 3, read exactly `len` body bytes
(len ≤ 16384+256), and gather handshake bytes across records until the 4-byte
handshake header's length is satisfied. The first byte must be 0x16 and the handshake
type 1. Any violation, EOF, timeout, or a total over `MAX_HELLO_BYTES` returns
`NotHello(all bytes read so far)`. Only a socket error is `Err`. `parse_client_hello`
must be strict and bounds-checked: legacy_version, random, session_id (≤ 32),
cipher_suites (even length), compression methods, extensions (no duplicate types;
total length exactly consumed), and the extensions `server_name` (0), `supported_groups` (10),
`signature_algorithms` (13), `alpn` (16), `supported_versions` (43), `key_share` (51).
Extract SNI only for name type 0; lowercase it and strip a trailing dot. GREASE values
are kept as they are. Tests: build ClientHellos by hand (also a real one: capture
`openssl s_client` or Python `ssl` output to a local socket in a test helper, or embed
a hex fixture). Cover fragmentation across 2+ records, truncation at every byte
(must never panic), and the timeout path.

## REALITY handshake — `src/reality/{mod,auth,cert,cover,handshake}.rs`

**Auth** (match Xray REALITY exactly). Inputs: `hello.reality_x25519()`,
`hello.random`, `hello.session_id` (must be 32 bytes), `hello.reality_aad()`.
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
template: serial 16 random bytes, issuer/subject empty or a single CN, validity
now−1d..now+10y, Ed25519 SPKI, signatureAlgorithm Ed25519 (1.3.101.112), and a
64-byte signature BIT STRING. Per connection, the signature bytes are replaced with
`HMAC-SHA512(auth_key, ed25519_public_key_32)`; the Xray client checks exactly that.
CertificateVerify: Ed25519 signature (scheme 0x0807) over
`0x20×64 ‖ "TLS 1.3, server CertificateVerify" ‖ 0x00 ‖ transcript_hash`.

**Cover** (`cover.rs`). `Covers` holds the configured `host:port` list and the index
of the healthy one. A background probe drives failover. REALITY checks the
ClientHello authentication before dialing the cover so the server can enforce
its cover-relay admission limit. When authentication fails and a slot is
available, the server forwards the original ClientHello and splices to the
cover. For authenticated clients it reads the cover's handshake within a
bounded time and byte budget, then drops the cover connection:
- Record 1 must be a Handshake record holding a TLS 1.3 ServerHello (supported_versions
  = 0x0304, not an HRR, with the HRR magic random checked). That gives the **template**:
  cipher suite (must be 0x1301/2/3), key_share group (must have a matching client share
  we support), and exact extension bytes. If it isn't usable, fall back to our own
  defaults (suite: client's first of 1301/1302/1303; group: X25519MLKEM768 > X25519 >
  P-256 among the client's shares; ServerHello extensions supported_versions + key_share)
  and no record shaping.
- Then an optional CCS record (`emit_ccs` = whether the cover sent one), then the
  encrypted records: if the first is ≥ 512 bytes on the wire → `Coalesced{wire_len}`;
  otherwise read three more → `Positional{wire_lens[4]}`, then a **non-blocking** check
  (`try_read`) for a fifth record header → `pre_cfin_nst: Option<wire_len>`. Overall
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
lengths of encrypted records arriving within 300 ms after its Finished; default
`[count 2, natural size]` when unknown). Return `Established { rx: client app keys
seq 0, tx: server app keys with seq counting every app-key record sent, leftover: bytes
read past the Finished record }`.

Testing: unit-test auth with a synthetic transcript (seal with
`crypto::aes_256_gcm_seal`), test cert DER parsing (feed it to
`rustls::pki_types::CertificateDer` + `webpki::EndEntityCert` if convenient, or check
the structure by hand), and test the key schedule against RFC 8448 §3 (simple 1-RTT)
vectors. The loopback suite exercises the built-in REALITY client and Xray-core.

## Kernel TLS — `src/ktls/{accept,sol}.rs`

`KtlsState::new`: load the PEM chain and key with `rustls::pki_types::pem::PemObject`.
Build a `ServerConfig` with the aws-lc-rs provider (default kx groups with
X25519MLKEM768 first, as the `prefer-post-quantum` feature gives), TLS 1.3 and 1.2,
`alpn_protocols = cfg.alpn`, `enable_secret_extraction = true`,
`send_tls13_tickets = 2`, and a session storage/ticketer like a normal server. `Shared::kernel`
holds per-AEAD `KernelCaps { aes128, aes256, chacha20 }` probed once via `sol::probe()` when
`cfg.kernel` is enabled.

`handshake`: create a `rustls::ServerConnection`, feed `hello.wire`
(`read_tls` + `process_new_packets`), then loop: write all pending `write_tls` output
to the socket; if the handshake is done, stop; otherwise read **exactly one** TLS record
(header, then body) from the socket and feed it in. After the handshake, flush pending
output (NewSessionTickets) and call `dangerous_extract_secrets()`, mapping into
`DirectionKeys::from_rustls(version, ..)`. On a rustls error, write its alert and return
`Err(InvalidData)`. Overall `timeout`.

`sol.rs` (Linux uapi, via `libc`; define any constants libc lacks): `SOL_TLS = 282`,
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
those costs over four times the CPU. Loop: `from.readable()`, then
`try_io(Interest::READABLE, || splice(from → pipe, 256 KiB, SPLICE_F_MOVE|SPLICE_F_NONBLOCK))`;
0 = EOF; then drain the pipe into `to` with `to.writable()` + try_io splice. A pipe that
still holds data on error is closed, not pooled. Loopback unit tests verify `splice` and EOF
propagation. The User-Mode Linux suite exercises kernel TLS transmit and receive.

## Sockets and destinations — `src/net.rs`

`LocalAddrs` collects interface addresses through `getifaddrs`. The server
refreshes the list every 60 seconds and on reload. Destination checks inspect embedded IPv4 addresses in mapped, compatible, SIIT
(`::ffff:0:0/96`), ISATAP (`fe80::5efe:*`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`
unconditionally blocked), 6to4, and Teredo addresses. Even with private destinations enabled,
the server rejects its own non-loopback addresses and infrastructure ranges. TCP destinations also
exclude the active monitor. UDP may use the same address and port because
the monitor listens on TCP.

`outbound::Outbound` resolves names through the shared DNS resolver and races
vetted addresses under the configured connect deadline. It interleaves
address families, staggers launches by at most 250 ms, and allows up to four
pending attempts. The first success wins. When racing targets via SOCKS5,
all proxy address races share the same four slots for the request. Each slot
covers TCP connect through completion of the SOCKS5 exchange.

The server binds configured addresses or uses the sockets supplied by
`LISTEN_FDS` and `LISTEN_PID` starting at descriptor 3. No `TCP_DEFER_ACCEPT` (it delays silent
connections on their way to the cover, which changes their timing), and `tune_stream` gives every relayed socket (client, destination, cover,
fallback, proxy) `TCP_NODELAY` and `TCP_NOTSENT_LOWAT` = 128 KiB; all best effort.
Vision Direct clears the client socket's low-water override at the raw downlink
splice handoff. `sd_notify`: `std::os::unix::net::UnixDatagram`;
abstract sockets start with `@`. Tests: a table of blocked/allowed addresses for each
range, a PROXY v2 header byte check against the spec, dial_tcp to a loopback listener
(allow_private = true), and dial_tcp refusing 127.0.0.1 when allow_private = false.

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
there, `MSG_MORE` lets the end share a packet with the next write. Only bytes that are certain to follow count: not the end of the stream,
and on the way in not a next record, which may turn out to be empty.

`Rx` starts with a small buffer (4 KiB, also from the spares) and doubles it
while reads fill it. It waits without a buffer when nothing is buffered. One that has grown is kept for a
second of silence, so that a transfer does not start over at every pause;
then `util::trim_heap_soon` returns the freed memory to the system: one
`malloc_trim` on the blocking pool, five seconds later, for all streams that
went quiet meanwhile. Streams whose buffer never grew arm no timer.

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
- New TCP: dial via `ctx.shared.outbound.dial_tcp(host, port, &ctx.shared.local)` (originally `net::dial_tcp`; see the operations layer below);
  frame data goes to the socket; socket data comes back as `Keep|Data` frames
  (metadata len 4); on socket EOF send `End`; on uplink `End` close that sub-session
  by dropping its sender so the task drains what is queued, and **do not answer with
  an `End` of your own**: the client has already removed that session.
  On dial failure send `End` with option Error.
- New UDP: get the association from `XudpCache` when a GlobalID is present (key
  `(ctx.user, global_id)`, so the same GlobalID keeps the same local UDP port: full
  cone), else a fresh `net::DualUdp`. Each datagram goes to the frame's address (the New
  address or the Keep frame's per-packet address), resolved with `net::resolve_udp`.
  Responses go back as `Keep|Data` frames **with** `network=2 + port/addr` of the
  source (metadata len > 4) so the client knows the sender.
- `KeepAlive`: no-op (drain any data). Unknown session on Keep: send `End` for it.
  Multiple concurrent session ids (0..=65535) must work, up to `MAX_SUBS` (1024) per
  session and, process-wide, half the `RLIMIT_NOFILE` soft limit; a New
  past either is answered `End|Error` and logged `mux_subs_exhausted`. UDP never waits on
  a destination: datagrams are dropped when larger than 8192 bytes, past the session's
  1 MiB UDP backlog, or past 1024 for one sub-session. The backlog counts the queue
  entry, payload allocation and destination name until the datagram is sent or dropped.
  One read from the client can bring hundreds of small datagrams before a sub-session
  gets to run, so the count must not be the usual limit.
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
  sub-session and the session as a whole. The frame owns this charge until
  its write completes or the frame is dropped, including failed sends and
  cancelled writes. Counting messages bounds the memory used by many tiny
  frames. Over either budget the uplink
  **waits** for the destination: Mux.Cool has no per-stream flow control, so not
  reading the stream is the only way to slow the client, and it is what Xray's own
  server does. The cost is head-of-line blocking: while it waits, the other
  sub-sessions' uplink waits too. A fast upload to a slow destination is slowed to its
  pace, never killed. A destination whose backlog has not *moved* for `STALL_GRACE`
  (measured from the last write, or from when the queue last went from empty to
  non-empty) is shed, with `End|Error`, when it costs something: it is over its own
  budget, the session is over budget (largest stalled backlog first, only as many as
  it takes), or the client already ended it, since nothing else would ever reap a
  half-closed sub-session. A periodic reaper covers the last case while the uplink is
  not waiting.
- UDP goes to and from the kernel in batches, without waiting for a batch to fill.
  Datagrams already queued for one destination are sent by `DualUdp::send_all`, which
  hands runs of equal size to the kernel in one call (`UDP_SEGMENT`) and falls back to
  single sends for sizes the kernel refuses. `DualUdp::recv_batch` takes up to 32
  waiting datagrams per `recvmmsg` into a buffer owned by the worker thread. Replies for
  one sub-session share a queued message up to 8192 bytes, the size one datagram may
  already have, so the queue's limit in bytes does not grow. Plain VLESS UDP reads the
  same way and writes the replies of one batch together. The native client's SOCKS5 relay
  uses the same socket type towards the app: it queues a batch for the tunnels, letting
  them run when a queue is full before it drops anything, and sends the app all answers
  of one read together. XUDP sockets and the client's towards the app ask for a deeper
  receive buffer, since their readers never wait for a client. Plain VLESS keeps the
  default until one batch contains 32 replies from its destination. It then asks
  once for up to twice the default, capped at 512 KiB including Linux overhead.
  Private Mux sockets keep the default to limit delay behind a slow client.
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

Run all of this in the caller's task with `tokio::select!`/`join` and spawned
sub-session tasks (`tokio::spawn` is fine for sub-sessions). Tests: frame codec round
trips; a full in-memory test with mock `PlainRead`/`PlainWrite` (channels): New TCP to
a loopback echo server, an XUDP New+Keep to a loopback UDP echo checking that the
reply carries the source address, the GlobalID cache returning the same local port,
eviction of idle entries, and session id ≠ 0.

---

## Operations

- `outbound.rs`: `Outbound` owns every destination decision. `dial_tcp(host, port,
  local)` and `resolve_udp(..)` check, in order: `block` domain/port rules (before
  DNS), resolution via `dns::Resolver`, `block` IP rules and `net::is_blocked`, the
  `ip` family policy. Then the destination is dialled directly (`net::race_connect`,
  Happy Eyeballs, `connect_timeout`) or, when it matches `via_proxy`, through the SOCKS5
  upstream. The proxy always receives the vetted IP, never the name, so a proxy on this
  host cannot be used to reach loopback. Errors for refused destinations are
  `PermissionDenied`. `bittorrent_tcp`/`bittorrent_udp` recognise the BitTorrent
  handshake, DHT, tracker and uTP SYN (first packet to a peer only).
- `dns.rs`: one process-wide `Resolver`, carried across reloads while `[dns]` is
  unchanged. Concurrent lookups of one name share a query (`OnceCell` per name).
  Positive answers are cached for their TTL, clamped to `min_ttl..max_ttl`. Negative
  answers are cached 10 s and failures 2 s, counted from when the answer arrives. A CNAME
  chain's lowest TTL bounds the answer's. Pending slots count toward `cache_size`, and a
  slot whose lookup was abandoned is evicted. A hit in the last quarter of the TTL starts
  one refresh in the background, so a name in steady use never makes a connection wait;
  if the refresh fails or loses a family, the old answer serves out its TTL. With no
  servers, the system resolver is used with `system_ttl`, on the absolute name (`host.`),
  and `localhost` is loopback. It repeats a lost query only after 5 s, so a second lookup
  starts beside one that has no answer after 1 s, unless half of the 64 lookups allowed
  at once are taken. The stub resolver uses a random ID and a fresh socket per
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
- `host.rs`: the addresses of the hosts the process itself dials, which are the covers
  and a client's server. They come from the system resolver and are used for 60 s. Dials
  that miss together share one lookup and its result, even a failure. The lookup runs on
  if a dial gives up; after 5 s without an answer, new dials start another. A dial that
  finds the addresses older than 30 s has them looked up again in the background, and a
  failed dial discards only the list it used.
- Cover-relay limit (`server.rs`): a second resizable `Limiter` of half of
  `max_connections` (at least 1), taken with `try_admit` before a cover is dialled and
  held for the whole splice. With none free the client is reset at once
  (`cover_slots_exhausted` at debug), so probes and unauthenticated traffic cannot take
  every connection from real users.
- System resolver (`dns.rs`): at most 64 `getaddrinfo` calls at once, each holding its
  permit on the blocking pool until it returns (a timed-out lookup still counts until
  the libc call ends). Past that, a lookup fails at once (`dns_resolver_busy`).
  `EAI_NONAME`/`EAI_NODATA` are negative answers; anything else is a failure.
- Handshake limit (`server.rs`): a resizable `Limiter` of `max_handshakes`. A slot
  is held from the parsed ClientHello to the end of the REALITY/kTLS handshake (never
  while the hello is read, during a cover splice or in a session). Reading the hello is
  bounded by `client_hello_timeout` and `max_connections` instead: taking a slot before
  it would let idle connections that never send a byte block real handshakes. Each
  handshake runs under `handshake_timeout`.
- Session accounting: `tcp::relay` keeps `Totals` in a `Cell` as bytes move, and `Ctx`
  counts Mux/UDP bytes, so `run::dispatch` logs one `session` line at info for every
  session, failed or not.
- `util.rs` log sink: stderr, or a 0600 file rotated by size, with RFC 3339 UTC
  timestamps. `set_log_file` is called at start and on every reload.
- `check_cover.rs`: a blocking, std-only probe (rustls `ClientConnection`, WebPKI
  roots from the system bundle). It never runs inside the server.
- `cli/`: `setup` (wizard), `menu` (numbered management menu), and `user` (scripted
  add, remove and list). `term.rs` holds prompts that are generic over
  BufRead/Write, so tests can script them. `doc.rs` edits the TOML as text, so comments
  survive; reads go through the real parser. Every save is validated with
  `config::parse` and `Shared::build` before writing. `system.rs` wraps systemctl,
  journalctl, useradd and file permissions. The only network access is the cover probe.
