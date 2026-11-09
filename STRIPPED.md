# What was removed from rust-reality, and what was added

This tree is a strip-down of
[rust-reality](https://github.com/jacek4yang/rust-reality) at commit
`16b3a79c213398f774bdf7231b16da42e52a3b45`. The goal was to keep only one
public **entry** node: a REALITY + XTLS Vision (+ XUDP) listener that connects
every authenticated request **directly**. Everything below was deleted from
the tree, not feature-gated. Upstream history keeps it.

The configuration format is unchanged for what is left. A config that
uses a removed section or role is rejected with a diagnostic instead of
being silently ignored. Every struct still has `deny_unknown_fields`.

## Roles

| Removed | Upstream location | Notes |
|---|---|---|
| `landing` role (Handoff and NXR landing servers) | `src/config/node/landing.rs`, `src/server/handoff/**`, `src/server/nxr/**`, `src/server/pre_auth.rs` | `Role::ALL` is now `["entry"]`. `"role": "landing"` gets the unknown-role diagnostic. |
| `client` role (local SOCKS5 / HTTP CONNECT inbound, multi-line selection) | `src/client/**`, `src/config/node/client.rs`, `src/protocol/socks5*` | `rust-reality run` no longer has a client mode. |
| Bounded v1.8 landing compatibility loader | `src/config/landing_v18.rs`, `tests/landing_v18.rs` | |

## Protocols and transports

| Removed | Upstream location |
|---|---|
| Handoff: TLS-session transfer from LINE to LANDING, resumed sessions, the native Handoff UDP channel | `src/protocol/handoff/**`, `src/server/handoff/**`, `src/server/vision/handoff_relay.rs`, `src/server/vision/handoff_resume.rs` |
| NXR TCP carrier and NXR UDP carrier | `src/protocol/nxr/**`, `src/protocol/nxr_udp/**`, `src/server/nxr/**` |
| SOCKS5 outbound | `src/config/node/outbound.rs`, `src/server/outbound/**` (the registry) |
| Multi-hop / LINE→LANDING chaining, adaptive LINE→LANDING warm connections, the landing pre-auth warm pool | `src/server/handoff/**`, `src/server/pre_auth.rs`, parts of `src/server/warm_pool.rs` |
| `counted_write` (Handoff transfer accounting) | `src/server/counted_write.rs` |

The warm TCP pool **for the REALITY cover target** was kept
(`src/server/warm_pool.rs`, `reality.coverOptimization.warmTcp`). It is now the
pool's only user.

## Routing and outbounds

| Removed | Notes |
|---|---|
| Routing rules, routing policies, per-user `policy`, domain strategies | `src/server/routing.rs`, `src/server/routing/tests.rs`. `routing` now accepts only `{ "default": "direct" }`, and `check` rejects anything else with `must be \`direct\``. |
| `outbounds` section (named outbounds: `nxr`, `handoff`, `socks5`, `block`) | `src/config/node/outbound.rs`, `src/config/node/named.rs` |
| `assets` section (geoip/geosite `.dat` download, cache, matcher) | `src/assets/**`, `src/config/node/assets.rs`. This also removed the `ureq` dependency. |
| `OutboundRegistry` | Replaced by a single `DirectOutbound` (direct barrier, fd budget, shared DNS resolver, dial policy). |
| XUDP egress capabilities `Nxr` / `Handoff`, `XudpOutboundUnsupported` | XUDP goes direct only. |

## CLI and observability

| Removed | Notes |
|---|---|
| `explain --route` and the `routing:` section of `explain` | `EXPLAIN_SCHEMA_VERSION` went from 3 to 4. |
| `doctor` client and landing branches | `doctor` reports configuration, role, cover and (since the ktls listener) each `ktls` listener's certificate, kernel TLS and fallback. |
| `generate psk` subcommand | It only produced NXR/Handoff pre-shared keys. `generate psk` now fails to parse. |
| `runtime::client` (client-role runtime wiring) | `src/runtime/client.rs` |
| Log events `HandoffUdpSessionEnded`, `HandoffRotationWindowOpen`, `TransportPoolSummary`, the `HandoffUdpEndReason` enum, and the `handoff_server_sequence` field of `ConnectionCompleted` | `src/logging/sink.rs`, `src/logging/mod.rs`. Nothing could emit them any more. |
| Telemetry handoff / NXR / SOCKS5 pool totals | `TransportTelemetrySnapshot` is `{ generation, cover }`. |
| Landing replay ownership, the handoff replay cache, listener replay maps | `production/store.rs`, `production/bootstrap.rs`, `production/monitor.rs` |
| Reload checks for removed state (`ReplayPolicyChanged`, handoff key rotation, asset refresh timer, landing UDP spawn) | `production/reload.rs`, `production/supervisor.rs`, `production/reload_io.rs` |
| `FailureStage::{HandoffTransfer, HandoffFirstDownlink, HandoffRelay, LandingPreAuth, LandingAuthenticate, LandingDestination, LandingEgress}` and `FailureCause::LandingRejected` | Nothing could produce them any more. |
| Dead helpers this exposed | `AccountedTcpStream::from_parts`, `SocketAbortGuard`, `UserMap::for_each_value`, the source-map `content_span`/`member` helpers, routing matcher syntax helpers, `MAX_TIME_DIFFERENCE_SECONDS`, a `zeroed` key helper, and the `application_halves` / `RECORD_SLOT_WIRE_CAPACITY` re-exports. Two write-storage helpers became `#[cfg(test)]`. |

## Session-engine crate

`crates/rr-session` keeps the `rendezvous` and `vision` state machines. `client_race` (multi-line client selection) and `transfer` (the Handoff transfer model) were deleted, along with their part of the `session_semantics` fuzz target.

## Kept on purpose

These are client-side **protocol** pieces, not the client role:
`protocol/reality/client_hello`, `client_offer`, `client_handshake`,
`client_verify` and `protocol/vless/client`.

- The server needs `client_hello` and `client_offer` to probe the cover
  target and build cover profiles.
- The in-process handshake and record tests use `client_handshake` and
  `client_verify` as the counterparty.

## Tests, benches, fuzz

The tests that went were tests **of removed features**. Every test of what is
left was kept and adapted.

- **Integration tests deleted:**
  - `browser_line_capture`, `client_http_connect_e2e`,
    `client_multi_line_e2e`, `client_socks5_e2e`, `client_socks5_udp_e2e`
  - `landing_v18`, `routing_scale`, `xudp_handoff_e2e`, `xudp_nxr_e2e`
  - `quic_h3_udp443_e2e` and `xudp_udp_performance`. Both drove traffic
    through the rust-reality client role. XUDP interop against **stock
    Xray** is still covered by `tests/xudp_stock_xray_interop.rs`.
- **Integration tests trimmed:**
  - `resource_pressure`: the NXR landing harnesses went.
    `dedicated_mode_raises_the_soft_limit_in_a_child_process` stays.
  - `xudp_adversarial_lifecycle`: the routing-class, NXR and Handoff gates
    went. `rewrite_direct_to_block` became
    `unauthorized_rewrite_sends_zero_datagrams`.
  - `xudp_stock_xray_interop`: kept the stock-Xray-client test and dropped
    the rust-reality-client cases.
  - `config_scenarios`: the LINE→LANDING topologies went and the standalone
    topology stays.
  - `config_diagnostics`: the client-role and assets cases went.
  - `crypto_boundary` and `protocol_core_boundary`: their file lists now
    match the smaller tree.
- **Unit tests deleted:**
  - store outbound-table and pre-auth-pool generation tests
  - monitor landing-replay test, reload handoff/replay-rotation tests
  - failure-projection landing tests, telemetry hashed-outbound test
  - Vision handoff-reunite tests, the XUDP keep-rewrite-to-`block` test
  - routing, assets and outbound-registry tests
  - semantics tests for landing, outbounds, routing rules, key reuse across
    PSKs and assets
  - golden diagnostics for landing and outbound variants
- **Unit tests rewritten:**
  - The Vision "resumed session" tests now drive the production
    `relay_connected` path over a pre-connected destination. That is the
    function `handle_tcp_session` uses after dialling.
- **Benches deleted:** `nxr_request`, `routing`, `replay_expiry`
  (`NxrReplayCache`). The routing micro-bench went out of `vision`.
- **Fuzz targets deleted:**
  - `handoff_header`, `handoff_blob`, `handoff_open_transfer`,
    `handoff_round_trip`, `handoff_udp_packets`
  - `nxr_round_trip`, `nxr_udp_frames`
  - `fingerprint_capture` and `stability_evidence`, which depended on the
    deleted `tools/` workspace
  - The seeds of all of these went too.
  - The `config_json` generator now builds entry-only documents and still
    injects removed sections, to keep exercising their rejection.
- **Dev-dependencies dropped:** `quinn`, `h3`, `h3-quinn`, `rcgen`,
  `rustls` (test copy), `bytes`, `http`, `futures`.

## Repository material

- `tools/` (the `rr-dev` release/qualification workspace, `rr-fingerprint`,
  `rr-evidence-observe-server`, fixtures, references) and the `cargo dev`
  alias in `.cargo/config.toml`.
- `benchmarks/` (upstream's recorded performance evidence).
- `docs/` (ADRs and the English/Chinese manuals, which describe the removed
  roles throughout), `README.zh-CN.md`, `CHANGELOG.md`, `AGENTS.md`,
  `CONTRIBUTING.md`, `SECURITY.md`.
- `.github/` workflows and issue templates (they invoke `tools/rr-dev`).
- `deploy/rust-reality-vps.service`.

`LICENSE-MIT` and `LICENSE-APACHE` are kept unchanged.

## Added after the strip: the `ktls` listener

A listener with `"type": "ktls"` serves VLESS (flow none) over ordinary TLS
1.3 with its own certificate, moves the session into the kernel when it can,
and relays TCP with `splice(2)`. It is ported from vless-ktls.

| Added | Where |
|---|---|
| kTLS, splice and relay code, the TLS acceptor, VLESS UDP relay. All `unsafe` code lives here, because the root crate denies it. | `crates/rr-ktls` (vendored `ktls` 6.0.2 in `src/vendor_ktls`, with local changes marked) |
| The listener: handshake, VLESS request, constant-time user check, fallback forwarding, TCP / UDP / XUDP (Mux) commands | `src/server/ktls.rs` |
| Listener fields `type`, `cert`, `key`, `users`, `alpn`, `fallback`, with validation | `src/config/node/listener.rs`, `src/config/semantics.rs` |
| `reality` and top-level `users` became optional; they are required exactly when a REALITY listener exists | `src/config/node/entry.rs`, `src/config/semantics.rs` |
| `network.blockPrivate` (default `true`): refuses non-public destinations for both listener types, TCP and UDP | `src/server/address_policy.rs`, `src/server/connector.rs` |
| One `ConnectionRuntime` per `ktls` listener next to the shared REALITY runtime, under the same global connection admission (`runtime.limits.maxConnections`) | `src/server/production/snapshot.rs`, `connection.rs` |
| Log events `ktls_listener_ready`, `ktls_listener_warning` (no fallback; kernel TLS unavailable), `ktls_session_completed` (debug) | `src/logging/sink.rs`, `src/server/production/supervisor.rs` |
| `run --no-ktls` | `src/cli/model.rs`, `src/cli/commands.rs` |
| A semantic error about an absent field now puts the rule in the title, because it has no excerpt to attach a label to (needed for "`reality` is required when …") | `src/config/diagnostic/mod.rs` |

Upstream behaviour that changed:

- `DestinationConnector` filters destinations through `blockPrivate`.
  `DestinationConnector::new` (used for operator-configured targets: the
  cover and a `ktls` fallback) does not.
- Test fixtures that dial loopback set `blockPrivate: false`.
- `crypto_boundary` lists `src/server/ktls.rs` and
  `src/protocol/vless/validate.rs` (for `subtle`) and the `rr-ktls` files
  that name `ring`.

## Changed after the strip: audit fixes

Two outside audits of the code were checked line by line; the accepted fixes
are listed in REPORT.md section 8. The upstream rust-reality behaviour they
change, each marked `reality-ktls:` in the source:

- The REALITY replay entry is committed before the server flight is written,
  not after ClientFinished, so a prober that hangs up cannot reuse a captured
  ClientHello. Retention is at least twice `reality.maxTimeDiffMs` plus 2 s.
- `network.blockPrivate` also blocks IPv4-translated (`::ffff:0:0/96`) and
  Teredo addresses that embed a private IPv4 address, `64:ff9b:1::/48`,
  `2001:2::/48`, `2001:db8::/32` and `3fff::/20`.
- `network.ip` (`ipv4Only` / `ipv6Only`) applies to UDP and XUDP egress, as
  it did to TCP.
- A shared DNS lookup runs for the resolver's full timeout, not the first
  caller's remaining budget.
- XUDP drops a downlink datagram too large to frame instead of ending the
  session; XUDP sockets are charged to the descriptor budget; the Vision XUDP
  idle timer is no longer restarted by every record, and its opening phase has
  one deadline.
- The Vision request's UUID check is constant-time.
- SIGHUP refuses a reload that changes a bound port's listener type.
- New log files are created with mode 0600; the unit sets `UMask=0077`.
- Without a memory sampler, descriptor pressure is still published; a failed
  re-open of the emergency descriptor is retried at the next pressure event.
- Smaller changes with no visible effect: the connection ceiling no longer
  keeps a semaphore beside its counter, a ClientHello caches its profile
  class, the TLS 1.3 `derived` early secret is computed once per hash, the
  warm pool counts a miss under the lock it already holds, the cover-flight
  evidence is dropped unless debug logging is on, the listener socket carries
  TCP_NODELAY and keepalive so accepted sockets inherit them, and log
  rotation re-scans the directory only when the total limit may be exceeded.
- The config diagnostic scanner keeps the characters after an escape in a
  key name, so an escaped `privateKey` is still redacted.

## Changed after the strip: Vision framing

Commit `41829246` rewrote the REALITY listener's Vision downlink to follow
Xray-core v26.10.31's behaviour ([PORTING.md](PORTING.md); no code copied).
Against upstream rust-reality:

- The VLESS response header (`00 00`) is no longer sent on its own; it goes
  out with the first Vision frame. A destination that closes without writing
  gets no response header.
- Destination reads use 8 KiB buffers (`src/server/vision/destination.rs`)
  and are reshaped before framing (`framing.rs`).
- One traffic state is shared by the uplink and downlink
  (`src/server/vision/traffic.rs`), so the uplink's ClientHello is seen before
  the downlink inspects the ServerHello.
- `src/server/vision/nested.rs` is removed; the fuzz entry
  `fuzz_nested_tls_header_prefix` is still exported.
- `tests/differential` holds the harness used to compare the server with
  Xray-core.

## Renamed

The package, binary and library crate are renamed from `rust-reality` /
`rust_reality` to `reality-ktls` / `reality_ktls`, version 0.1.0, so the
derivative is not confused with the original project. The systemd unit is
`deploy/reality-ktls.service` (user `reality-ktls`, `/etc/reality-ktls`). One
internal domain-separation string, `rust-reality/client-hello-profile/v2`,
keeps its value so derived values do not change.
