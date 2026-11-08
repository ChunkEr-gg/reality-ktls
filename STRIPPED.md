# What was removed from rust-reality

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
| `doctor` client and landing branches | `doctor` reports configuration, role and cover only. |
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
