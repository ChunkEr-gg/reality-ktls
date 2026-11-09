//! Xray-compatible Vision traffic state, TLS filtering, and chunk reshaping.
//!
//! Mirrors `proxy.TrafficState`, `XtlsFilterTls`, `IsCompleteRecord` and
//! `ReshapeMultiBuffer` from Xray-core v26.10.31 so the server's padding and
//! command decisions match the reference implementation on the wire. The
//! reference is MPL-2.0; this is a behaviour reimplementation, not a port of
//! its code.
//!
//! One [`TrafficState`] is shared by both relay directions, exactly like Xray's
//! single `TrafficState` per connection: the TLS filter's eight-packet budget
//! and the `IsTLS` / `EnableXtls` flags are connection-wide, so an uplink
//! ClientHello already marks the connection as TLS before the downlink sees the
//! ServerHello.

use std::ops::Range;

/// Xray `buf.Size`, the maximum size of one destination read buffer.
pub(crate) const XRAY_BUF_SIZE: usize = 8192;

/// Bytes Xray reserves on every padded block: 16-byte UUID plus 5-byte header.
///
/// The reservation is unconditional, including on frames that no longer carry
/// the UUID, which is what bounds their padding.
const XRAY_FRAME_OVERHEAD: usize = 21;

/// Records the TLS filter inspects before it stops filtering.
const PACKETS_TO_FILTER: u8 = 8;

const TLS_SERVER_HELLO: u8 = 2;
const TLS_CLIENT_HELLO: u8 = 1;

/// `Tls13SupportedVersions` from Xray: extension 43, length 2, TLS 1.3.
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

/// `TlsApplicationDataStart` from Xray.
pub(crate) const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];

/// Cipher suites Xray recognises as TLS 1.3 (`Tls13CipherSuiteDic`).
const TLS13_CIPHER_SUITES: Range<u16> = 0x1301..0x1306;

/// The one recognised TLS 1.3 suite Xray refuses to switch to direct copy for.
const TLS_AES_128_CCM_8_SHA256: u16 = 0x1305;

/// Connection-wide Vision traffic state.
///
/// Field names and initial values follow Xray's `TrafficState`; the padding and
/// direct-copy decisions read them exactly where the reference does.
#[derive(Debug)]
pub(crate) struct TrafficState {
    packet_filter_remaining: u8,
    enable_xtls: bool,
    tls12_or_above: bool,
    is_tls: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl TrafficState {
    /// Creates the state Xray creates for a fresh Vision connection.
    pub(crate) const fn new() -> Self {
        Self {
            packet_filter_remaining: PACKETS_TO_FILTER,
            enable_xtls: false,
            tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }

    /// Whether inner TLS traffic has been recognised in either direction.
    pub(crate) const fn is_tls(&self) -> bool {
        self.is_tls
    }

    /// Whether a TLS 1.2-or-above ServerHello has been seen.
    pub(crate) const fn tls12_or_above(&self) -> bool {
        self.tls12_or_above
    }

    /// Whether the negotiated suite permits Xray's direct-copy transition.
    pub(crate) const fn enable_xtls(&self) -> bool {
        self.enable_xtls
    }

    /// Records left in the TLS filter's budget.
    pub(crate) const fn packet_filter_remaining(&self) -> u8 {
        self.packet_filter_remaining
    }

    /// Feeds one unpadded buffer through Xray's `XtlsFilterTls`.
    ///
    /// The caller passes the plaintext of one destination read (downlink) or
    /// one decoded client record (uplink), matching what Xray hands the filter.
    pub(crate) fn observe(&mut self, chunk: &[u8]) {
        if self.packet_filter_remaining == 0 {
            return;
        }
        self.packet_filter_remaining -= 1;

        if let Some(head) = chunk.get(..6) {
            if head[..3] == [0x16, 0x03, 0x03] && head[5] == TLS_SERVER_HELLO {
                self.remaining_server_hello = i32::from(u16::from_be_bytes([head[3], head[4]])) + 5;
                self.tls12_or_above = true;
                self.is_tls = true;
                if chunk.len() >= 79 && self.remaining_server_hello >= 79 {
                    let session_id_length = usize::from(chunk[43]);
                    let cipher_offset = 43 + session_id_length + 1;
                    if let Some(suite) = chunk.get(cipher_offset..cipher_offset + 2) {
                        self.cipher = u16::from_be_bytes([suite[0], suite[1]]);
                    }
                }
            } else if head[..2] == [0x16, 0x03] && head[5] == TLS_CLIENT_HELLO {
                self.is_tls = true;
            }
        }

        if self.remaining_server_hello > 0 {
            let end = usize::try_from(self.remaining_server_hello)
                .unwrap_or(usize::MAX)
                .min(chunk.len());
            self.remaining_server_hello -= i32::try_from(chunk.len()).unwrap_or(i32::MAX);
            if contains(&chunk[..end], &TLS13_SUPPORTED_VERSIONS) {
                self.enable_xtls = TLS13_CIPHER_SUITES.contains(&self.cipher)
                    && self.cipher != TLS_AES_128_CCM_8_SHA256;
                self.packet_filter_remaining = 0;
            } else if self.remaining_server_hello <= 0 {
                self.packet_filter_remaining = 0;
            }
        }
    }
}

/// Reports whether `chunk` is a whole number of complete TLS application-data
/// records, mirroring Xray's `IsCompleteRecord`.
///
/// Xray requires the record type to be `0x17` and the version `0x03 0x03`, so a
/// buffer holding a handshake record or a partial record is not "complete" and
/// therefore never triggers the end-of-padding transition.
pub(crate) fn is_complete_record_set(chunk: &[u8]) -> bool {
    let mut header_remaining = 5_usize;
    let mut record_length = 0_usize;
    let mut cursor = 0_usize;

    while cursor < chunk.len() {
        if header_remaining > 0 {
            let byte = chunk[cursor];
            cursor += 1;
            match header_remaining {
                5 if byte != 0x17 => return false,
                4 if byte != 0x03 => return false,
                3 if byte != 0x03 => return false,
                2 => record_length = usize::from(byte) << 8,
                1 => record_length |= usize::from(byte),
                _ => {}
            }
            header_remaining -= 1;
        } else if record_length > 0 {
            let remaining = chunk.len() - cursor;
            if remaining < record_length {
                return false;
            }
            cursor += record_length;
            record_length = 0;
            header_remaining = 5;
        } else {
            return false;
        }
    }

    header_remaining == 5 && record_length == 0
}

/// Splits one destination read into the pieces Xray's `ReshapeMultiBuffer`
/// would produce before padding.
///
/// Xray splits buffers of at least `buf.Size - 21` bytes at the last
/// `17 03 03` occurrence when that index is usable, otherwise at half the
/// buffer. The split keeps every padded block under the 8 KiB frame limit and
/// preserves an application-data header at the start of the second piece when
/// one is available.
pub(crate) fn reshape(chunk: &[u8]) -> (Range<usize>, Option<Range<usize>>) {
    if chunk.len() < XRAY_BUF_SIZE - XRAY_FRAME_OVERHEAD {
        return (0..chunk.len(), None);
    }
    let split = match last_index_of(chunk, &TLS_APPLICATION_DATA_START) {
        Some(index)
            if (XRAY_FRAME_OVERHEAD..=XRAY_BUF_SIZE - XRAY_FRAME_OVERHEAD).contains(&index) =>
        {
            index
        }
        _ => XRAY_BUF_SIZE / 2,
    };
    (0..split, Some(split..chunk.len()))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn last_index_of(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::{
        TLS_APPLICATION_DATA_START, TrafficState, XRAY_BUF_SIZE, is_complete_record_set, reshape,
    };

    fn record(content_type: u8, body: &[u8]) -> Vec<u8> {
        let length = u16::try_from(body.len()).expect("test body fits a record");
        let mut record = vec![content_type, 0x03, 0x03, (length >> 8) as u8, length as u8];
        record.extend_from_slice(body);
        record
    }

    fn server_hello(cipher_suite: u16, tls13: bool) -> Vec<u8> {
        let mut body = vec![0x02, 0x00, 0x00, 0x00, 0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(32);
        body.extend_from_slice(&[0x22; 32]);
        body.extend_from_slice(&cipher_suite.to_be_bytes());
        body.push(0);
        let mut extensions = Vec::new();
        if tls13 {
            extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        }
        let length = u16::try_from(extensions.len()).expect("test extensions fit");
        body.extend_from_slice(&length.to_be_bytes());
        body.extend_from_slice(&extensions);
        let handshake_length = u32::try_from(body.len() - 4).expect("test hello fits");
        body[1..4].copy_from_slice(&handshake_length.to_be_bytes()[1..]);
        record(0x16, &body)
    }

    #[test]
    fn a_fresh_state_starts_the_way_xray_does() {
        let state = TrafficState::new();
        assert!(!state.is_tls());
        assert!(!state.tls12_or_above());
        assert!(!state.enable_xtls());
        assert_eq!(state.packet_filter_remaining(), 8);
    }

    #[test]
    fn a_client_hello_marks_the_connection_as_tls_without_enabling_xtls() {
        let mut state = TrafficState::new();
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x10, 0x01];
        hello.extend_from_slice(&[0x00; 0x0f]);
        state.observe(&hello);

        assert!(state.is_tls());
        assert!(!state.tls12_or_above());
        assert!(!state.enable_xtls());
        assert_eq!(state.packet_filter_remaining(), 7);
    }

    #[test]
    fn a_tls13_server_hello_enables_xtls_and_stops_filtering() {
        for suite in [0x1301_u16, 0x1302, 0x1303, 0x1304] {
            let mut state = TrafficState::new();
            state.observe(&server_hello(suite, true));

            assert!(state.is_tls(), "suite {suite:#06x}");
            assert!(state.tls12_or_above(), "suite {suite:#06x}");
            assert!(state.enable_xtls(), "suite {suite:#06x}");
            assert_eq!(state.packet_filter_remaining(), 0, "suite {suite:#06x}");
        }
    }

    #[test]
    fn the_ccm8_suite_and_unknown_suites_do_not_enable_xtls() {
        for suite in [0x1305_u16, 0xc02f, 0x0000] {
            let mut state = TrafficState::new();
            state.observe(&server_hello(suite, true));

            assert!(state.tls12_or_above(), "suite {suite:#06x}");
            assert!(!state.enable_xtls(), "suite {suite:#06x}");
            assert_eq!(state.packet_filter_remaining(), 0, "suite {suite:#06x}");
        }
    }

    #[test]
    fn a_server_hello_without_tls13_support_is_tls12() {
        let mut state = TrafficState::new();
        state.observe(&server_hello(0xc02f, false));

        assert!(state.tls12_or_above());
        assert!(!state.enable_xtls());
        assert_eq!(state.packet_filter_remaining(), 0);
    }

    #[test]
    fn the_filter_stops_after_eight_buffers() {
        let mut state = TrafficState::new();
        for _ in 0..8 {
            state.observe(b"plain http bytes");
        }
        assert_eq!(state.packet_filter_remaining(), 0);
        assert!(!state.is_tls());

        state.observe(&server_hello(0x1301, true));
        assert!(
            !state.enable_xtls(),
            "a spent filter must ignore later traffic"
        );
    }

    #[test]
    fn complete_record_sets_require_whole_application_data_records() {
        let one = record(0x17, b"hello");
        assert!(is_complete_record_set(&one));

        let mut two = one.clone();
        two.extend_from_slice(&record(0x17, b"world"));
        assert!(is_complete_record_set(&two));

        assert!(!is_complete_record_set(&one[..one.len() - 1]));
        assert!(!is_complete_record_set(&record(0x16, b"handshake")));
        assert!(!is_complete_record_set(b"GET / HTTP/1.1"));
        // Xray's loop never runs on an empty buffer and its final invariant
        // holds trivially, so an empty buffer counts as complete. `buf.Copy`
        // never writes one, but the predicate must not diverge.
        assert!(is_complete_record_set(&[]));
    }

    #[test]
    fn small_chunks_are_never_split() {
        let chunk = vec![0x17; 100];
        let (first, second) = reshape(&chunk);
        assert_eq!(first, 0..100);
        assert!(second.is_none());
    }

    #[test]
    fn a_large_chunk_splits_at_the_last_application_data_header() {
        let mut chunk = vec![0x00; XRAY_BUF_SIZE];
        let index = XRAY_BUF_SIZE - 100;
        chunk[index..index + 3].copy_from_slice(&TLS_APPLICATION_DATA_START);

        let (first, second) = reshape(&chunk);
        assert_eq!(first, 0..index);
        assert_eq!(second, Some(index..XRAY_BUF_SIZE));
    }

    #[test]
    fn a_large_chunk_without_a_usable_header_splits_in_half() {
        let chunk = vec![0x00; XRAY_BUF_SIZE];
        let (first, second) = reshape(&chunk);
        assert_eq!(first, 0..XRAY_BUF_SIZE / 2);
        assert_eq!(second, Some(XRAY_BUF_SIZE / 2..XRAY_BUF_SIZE));
    }

    #[test]
    fn an_application_data_header_too_close_to_the_start_splits_in_half() {
        let mut chunk = vec![0x00; XRAY_BUF_SIZE];
        chunk[..3].copy_from_slice(&TLS_APPLICATION_DATA_START);
        let (first, second) = reshape(&chunk);
        assert_eq!(first, 0..XRAY_BUF_SIZE / 2);
        assert_eq!(second, Some(XRAY_BUF_SIZE / 2..XRAY_BUF_SIZE));
    }
}
