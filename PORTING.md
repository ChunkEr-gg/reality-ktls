# Porting and Reference Notes

## Vision Wire Framing & Traffic Shape

The REALITY listener's Vision server implementation is a clean-room behavioral reimplementation of Xray-core release **v26.10.31** (commit `a4a3dff`). Xray-core is licensed under MPL-2.0; no code or files were copied.

### Reference Source Locations
- `proxy/proxy.go` in Xray-core v26.10.31:
  - `VisionWriter` / `VisionReader`: stateful per-connection Vision padding and unwrapping.
  - `TrafficState`: shared connection-wide traffic classification state (`NumberOfPacketToFilter: 8`, `IsTLS`, `EnableXtls`, `Cipher`, `RemainingServerHello`).
  - `XtlsPadding`: long padding (target 900, range 500) vs short padding (range 256), capped at `buf.Size - 21 - contentLen`.
  - `XtlsFilterTls`: ClientHello and ServerHello parsing across unpadded buffers.
  - `IsCompleteRecord`: verification of complete TLS application-data record sets (`0x17 0x03 0x03`).
  - `ReshapeMultiBuffer`: splitting buffers of `>= buf.Size - 21` at the last `0x17 0x03 0x03` or midpoint.
- `proxy/vless/inbound/inbound.go` in Xray-core v26.10.31:
  - VLESS response header `00 00` buffered and flushed alongside the first downlink Vision frame using `BufferedWriter.SetFlushNext()`.
  - Silent/closing targets flush no response header.
- `github.com/xtls/reality`:
  - Outbound TLS 1.3 `ApplicationData` initial slow-start sizing capping the `k`-th packet at `1186 * (k + 1)` plaintext bytes (`1203` bytes TLS record).
