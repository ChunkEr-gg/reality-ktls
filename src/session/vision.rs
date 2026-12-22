//! OWNER: agent `vision`. XTLS Vision padding (server side), behaviourally
//! matching Xray-core proxy/proxy.go. See DESIGN.md "Vision".

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Still padding.
    Framed,
    /// Padding ended (command End): further bytes are plain inside outer TLS.
    Plain,
    /// Command Direct: further bytes bypass the outer TLS entirely.
    Direct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisionError {
    UserMismatch,
    UnknownCommand(u8),
    FrameTooLarge,
}

/// Maximum wire size of one Vision frame (Xray `buf.Size`).
const FRAME_MAX: usize = 8192;
/// Bytes Xray reserves on every padded block: 16-byte UUID plus 5-byte header,
/// even on frames that no longer carry the UUID.
const FRAME_OVERHEAD: usize = 21;
const PACKETS_TO_FILTER: u8 = 8;
const APP_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const SUPPORTED_VERSIONS_13: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
/// First-record plaintext cap (Go's tcpMSSEstimate 1208 - 5 - 16 - 1).
const RECORD_CAP_UNIT: usize = 1186;
const MAX_PLAINTEXT: usize = 16384;

const CMD_CONTINUE: u8 = 0;
const CMD_END: u8 = 1;
const CMD_DIRECT: u8 = 2;

/// Xray's TrafficState: inner-TLS detection shared by both directions.
#[derive(Debug)]
pub struct TrafficState {
    filter_remaining: u8,
    enable_xtls: bool,
    tls12_or_above: bool,
    is_tls: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl Default for TrafficState {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficState {
    pub fn new() -> Self {
        TrafficState {
            filter_remaining: PACKETS_TO_FILTER,
            enable_xtls: false,
            tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }

    /// XtlsFilterTls on one chunk (an unpadded uplink chunk or a downlink
    /// destination read).
    pub fn observe(&mut self, chunk: &[u8]) {
        if self.filter_remaining == 0 {
            return;
        }
        self.filter_remaining -= 1;

        if let Some(head) = chunk.get(..6) {
            if head[..3] == [0x16, 0x03, 0x03] && head[5] == 2 {
                self.remaining_server_hello = i32::from(u16::from_be_bytes([head[3], head[4]])) + 5;
                self.tls12_or_above = true;
                self.is_tls = true;
                if chunk.len() >= 79 && self.remaining_server_hello >= 79 {
                    let sid_len = usize::from(chunk[43]);
                    let off = 43 + sid_len + 1;
                    if let Some(s) = chunk.get(off..off + 2) {
                        self.cipher = u16::from_be_bytes([s[0], s[1]]);
                    }
                }
            } else if head[..2] == [0x16, 0x03] && head[5] == 1 {
                self.is_tls = true;
            }
        }

        if self.remaining_server_hello > 0 {
            let end = usize::try_from(self.remaining_server_hello)
                .unwrap_or(usize::MAX)
                .min(chunk.len());
            self.remaining_server_hello -= i32::try_from(chunk.len()).unwrap_or(i32::MAX);
            if contains(&chunk[..end], &SUPPORTED_VERSIONS_13) {
                // 0x1301..=0x1304 are TLS 1.3 suites; 0x1305 (CCM_8) is refused.
                self.enable_xtls = (0x1301..0x1305).contains(&self.cipher);
                self.filter_remaining = 0;
            } else if self.remaining_server_hello <= 0 {
                self.filter_remaining = 0;
            }
        }
    }

    pub fn is_tls(&self) -> bool {
        self.is_tls
    }

    pub fn enable_xtls(&self) -> bool {
        self.enable_xtls
    }

    pub fn tls12_or_above(&self) -> bool {
        self.tls12_or_above
    }

    /// Records left in the TLS filter's budget.
    pub fn filter_remaining(&self) -> u8 {
        self.filter_remaining
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Whether `chunk` is a whole number of complete TLS application-data
/// records (Xray's `IsCompleteRecord`).
pub fn is_complete_record_set(chunk: &[u8]) -> bool {
    let mut header_remaining = 5usize;
    let mut record_len = 0usize;
    let mut i = 0usize;
    while i < chunk.len() {
        if header_remaining > 0 {
            let b = chunk[i];
            i += 1;
            match header_remaining {
                5 if b != 0x17 => return false,
                4 | 3 if b != 0x03 => return false,
                2 => record_len = usize::from(b) << 8,
                1 => record_len |= usize::from(b),
                _ => {}
            }
            header_remaining -= 1;
        } else if record_len > 0 {
            if chunk.len() - i < record_len {
                return false;
            }
            i += record_len;
            record_len = 0;
            header_remaining = 5;
        } else {
            return false;
        }
    }
    header_remaining == 5 && record_len == 0
}

/// Xray's `ReshapeMultiBuffer`: split reads of at least `8192 - 21` bytes at
/// the last `17 03 03` (when usable), else in half.
pub fn reshape(chunk: &[u8]) -> (&[u8], Option<&[u8]>) {
    if chunk.len() < FRAME_MAX - FRAME_OVERHEAD {
        return (chunk, None);
    }
    let split = match chunk.windows(3).rposition(|w| w == APP_DATA_START) {
        Some(i) if (FRAME_OVERHEAD..=FRAME_MAX - FRAME_OVERHEAD).contains(&i) => i,
        _ => FRAME_MAX / 2,
    };
    (&chunk[..split], Some(&chunk[split..]))
}

/// Uplink unpadding.
pub struct VisionDecoder {
    uuid: [u8; 16],
    first_frame: bool,
    uuid_read: usize,
    header: [u8; 5],
    header_read: usize,
    content_remaining: usize,
    padding_remaining: usize,
    command: Option<u8>,
    mode: Mode,
    failed: Option<VisionError>,
}

impl VisionDecoder {
    pub fn new(uuid: [u8; 16]) -> Self {
        VisionDecoder {
            uuid,
            first_frame: true,
            uuid_read: 0,
            header: [0; 5],
            header_read: 0,
            content_remaining: 0,
            padding_remaining: 0,
            command: None,
            mode: Mode::Framed,
            failed: None,
        }
    }

    /// Appends unpadded content of `input` to `out`. Once the mode is no
    /// longer Framed, the rest of `input` after the final frame is appended
    /// verbatim (and so is every later input). Errors are terminal.
    pub fn decode(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Mode, VisionError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let r = self.decode_inner(input, out);
        if let Err(e) = r {
            self.failed = Some(e);
        }
        r
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn decode_inner(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Mode, VisionError> {
        if self.mode != Mode::Framed {
            out.extend_from_slice(input);
            return Ok(self.mode);
        }
        let mut cur = 0usize;
        while cur < input.len() {
            if self.first_frame && self.uuid_read < 16 {
                let n = (input.len() - cur).min(16 - self.uuid_read);
                if input[cur..cur + n] != self.uuid[self.uuid_read..self.uuid_read + n] {
                    return Err(VisionError::UserMismatch);
                }
                self.uuid_read += n;
                cur += n;
                continue;
            }
            if self.header_read < 5 {
                let n = (input.len() - cur).min(5 - self.header_read);
                self.header[self.header_read..self.header_read + n].copy_from_slice(&input[cur..cur + n]);
                self.header_read += n;
                cur += n;
                if self.header_read == 5 {
                    self.start_frame()?;
                }
                continue;
            }
            if self.content_remaining > 0 {
                let n = (input.len() - cur).min(self.content_remaining);
                out.extend_from_slice(&input[cur..cur + n]);
                self.content_remaining -= n;
                cur += n;
                continue;
            }
            if self.padding_remaining > 0 {
                let n = (input.len() - cur).min(self.padding_remaining);
                self.padding_remaining -= n;
                cur += n;
                continue;
            }
            self.finish_frame();
            if self.mode != Mode::Framed {
                out.extend_from_slice(&input[cur..]);
                break;
            }
        }
        if self.header_read == 5 && self.content_remaining == 0 && self.padding_remaining == 0 && self.command.is_some()
        {
            self.finish_frame();
        }
        Ok(self.mode)
    }

    fn start_frame(&mut self) -> Result<(), VisionError> {
        let cmd = self.header[0];
        if cmd > CMD_DIRECT {
            return Err(VisionError::UnknownCommand(cmd));
        }
        let content = usize::from(u16::from_be_bytes([self.header[1], self.header[2]]));
        let padding = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
        let prefix = 5 + if self.first_frame { 16 } else { 0 };
        if prefix + content + padding > FRAME_MAX {
            return Err(VisionError::FrameTooLarge);
        }
        self.command = Some(cmd);
        self.content_remaining = content;
        self.padding_remaining = padding;
        Ok(())
    }

    fn finish_frame(&mut self) {
        let Some(cmd) = self.command.take() else {
            return;
        };
        self.mode = match cmd {
            CMD_CONTINUE => Mode::Framed,
            CMD_END => Mode::Plain,
            _ => Mode::Direct,
        };
        self.first_frame = false;
        self.header_read = 0;
    }
}

/// Follows inner TLS record boundaries across destination reads.
#[derive(Default)]
struct RecordProgress {
    header: [u8; 5],
    header_len: usize,
    remaining: usize,
    disabled: bool,
}

impl RecordProgress {
    fn observe(&mut self, mut data: &[u8]) -> bool {
        if self.disabled {
            return false;
        }
        let mut app_data = false;
        while !data.is_empty() {
            if self.remaining == 0 {
                let size = (self.header.len() - self.header_len).min(data.len());
                self.header[self.header_len..self.header_len + size].copy_from_slice(&data[..size]);
                self.header_len += size;
                data = &data[size..];
                if self.header_len < self.header.len() {
                    break;
                }
                self.header_len = 0;
                let len = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                if !(0x14..=0x17).contains(&self.header[0])
                    || self.header[1] != 3
                    || len > crate::tls::record::MAX_CIPHERTEXT
                {
                    self.disabled = true;
                    return false;
                }
                self.remaining = len;
            }
            let size = self.remaining.min(data.len());
            self.remaining -= size;
            data = &data[size..];
            app_data |= self.remaining == 0
                && self.header[..3] == APP_DATA_START
                && u16::from_be_bytes([self.header[3], self.header[4]]) >= 17;
        }
        app_data
    }
}

/// Downlink padding.
pub struct VisionEncoder {
    uuid: [u8; 16],
    first_frame: bool,
    padding_active: bool,
    records_sent: usize,
    mode: Mode,
    records: RecordProgress,
    /// Reused framing buffer while in `Mode::Framed`, released once Vision ends.
    scratch: Vec<u8>,
}

/// Plaintext cap of the next record under Go's slow-start behaviour.
fn record_cap(records_sent: usize) -> usize {
    RECORD_CAP_UNIT
        .saturating_mul(records_sent.saturating_add(1))
        .min(MAX_PLAINTEXT)
}

impl VisionEncoder {
    pub fn new(uuid: [u8; 16]) -> Self {
        VisionEncoder {
            uuid,
            first_frame: true,
            padding_active: true,
            records_sent: 0,
            mode: Mode::Framed,
            records: RecordProgress::default(),
            scratch: Vec::new(),
        }
    }

    /// Applies Xray's VisionWriter to one destination read and streams each
    /// outer TLS record plaintext directly to `emit` without allocating a
    /// `Vec<Vec<u8>>` per chunk.
    pub fn encode_chunk_with<E>(
        &mut self,
        chunk: &[u8],
        traffic: &mut TrafficState,
        prefix: Option<&[u8]>,
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<Result<Mode, E>, VisionError> {
        if self.mode != Mode::Framed {
            // Logic error by the caller; degrade to plain records.
            if let Err(e) = self.emit_raw(chunk, prefix.unwrap_or(&[]), &mut emit) {
                return Ok(Err(e));
            }
            return Ok(Ok(self.mode));
        }

        traffic.observe(chunk);
        let is_tls = traffic.is_tls();
        let tls12_or_above = traffic.tls12_or_above();
        let enable_xtls = traffic.enable_xtls();
        let filter_remaining = traffic.filter_remaining();

        // Completeness is computed before reshaping and holds for every piece.
        let complete = is_complete_record_set(chunk);
        let observed_app_data = self.records.observe(chunk);
        let (first, second) = reshape(chunk);
        let pieces: [&[u8]; 2] = [first, second.unwrap_or(&[])];
        let piece_count = if second.is_some() { 2 } else { 1 };
        if pieces.iter().any(|p| p.len() > FRAME_MAX - FRAME_OVERHEAD) {
            return Err(VisionError::FrameTooLarge);
        }

        let mut prefix = prefix;
        let mut long_padding = is_tls;
        let mut switch_direct = false;
        let mut ended_at = None;

        for (index, piece) in pieces.iter().take(piece_count).enumerate() {
            let last = index + 1 == piece_count;

            if is_tls && piece.len() >= 6 && piece[..3] == APP_DATA_START && complete {
                if enable_xtls {
                    switch_direct = true;
                }
                let command = if last {
                    if enable_xtls { CMD_DIRECT } else { CMD_END }
                } else {
                    CMD_CONTINUE
                };
                if let Err(e) = self.emit_frame(piece, command, true, prefix.take(), &mut emit) {
                    return Ok(Err(e));
                }
                self.padding_active = false;
                long_padding = false;
                continue;
            }

            // A full-sized inner record can span several Vision reads. The
            // final frame still carries all bytes consumed in this read.
            if last && tls12_or_above && observed_app_data {
                let command = if enable_xtls { CMD_DIRECT } else { CMD_END };
                if let Err(e) = self.emit_frame(piece, command, true, prefix.take(), &mut emit) {
                    return Ok(Err(e));
                }
                self.padding_active = false;
                if enable_xtls {
                    switch_direct = true;
                }
                continue;
            }

            if !tls12_or_above && filter_remaining <= 1 {
                // Xray ends padding one packet early for compatibility with
                // earlier Vision receivers; the rest goes out unpadded.
                self.padding_active = false;
                if let Err(e) = self.emit_frame(piece, CMD_END, long_padding, prefix.take(), &mut emit) {
                    return Ok(Err(e));
                }
                ended_at = Some(index + 1);
                break;
            }

            let command = if last && !self.padding_active {
                if enable_xtls { CMD_DIRECT } else { CMD_END }
            } else {
                CMD_CONTINUE
            };
            if let Err(e) = self.emit_frame(piece, command, long_padding, prefix.take(), &mut emit) {
                return Ok(Err(e));
            }
        }

        if switch_direct {
            self.mode = Mode::Direct;
            self.scratch = Vec::new();
        } else if !self.padding_active {
            if let Some(ended) = ended_at {
                for piece in pieces.iter().take(piece_count).skip(ended) {
                    if let Err(e) = self.emit_raw(piece, &[], &mut emit) {
                        return Ok(Err(e));
                    }
                }
            }
            self.mode = Mode::Plain;
            self.scratch = Vec::new();
        }
        Ok(Ok(self.mode))
    }

    #[cfg(test)]
    pub fn encode_chunk(
        &mut self,
        chunk: &[u8],
        traffic: &mut TrafficState,
        prefix: Option<&[u8]>,
    ) -> Result<(Vec<Vec<u8>>, Mode), VisionError> {
        let mut records = Vec::new();
        let mode =
            match self.encode_chunk_with(chunk, traffic, prefix, |rec| -> Result<(), std::convert::Infallible> {
                records.push(rec.to_vec());
                Ok(())
            })? {
                Ok(mode) => mode,
                Err(never) => match never {},
            };
        Ok((records, mode))
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Emits a zero-content Vision frame carrying `prefix` (used to flush the
    /// VLESS response header on Vision+Mux startup or zero-byte TCP close).
    pub fn encode_empty_frame<E>(
        &mut self,
        end: bool,
        prefix: Option<&[u8]>,
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<Mode, E> {
        if self.mode != Mode::Framed {
            if let Some(p) = prefix
                && !p.is_empty()
            {
                self.emit_raw(&[], p, &mut emit)?;
            }
            return Ok(self.mode);
        }
        let command = if end { CMD_END } else { CMD_CONTINUE };
        self.emit_frame(&[], command, false, prefix, &mut emit)?;
        if end {
            self.padding_active = false;
            self.mode = Mode::Plain;
            self.scratch = Vec::new();
        }
        Ok(self.mode)
    }

    /// Builds one frame (response header in front of the first one) into
    /// `self.scratch` and emits it in slices under the slow-start cap.
    fn emit_frame<E>(
        &mut self,
        content: &[u8],
        command: u8,
        long_padding: bool,
        prefix: Option<&[u8]>,
        emit: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let max_padding = FRAME_MAX - FRAME_OVERHEAD - content.len();
        let candidate = if content.len() < 900 && long_padding {
            crate::util::random_below(500) as usize + 900 - content.len()
        } else {
            crate::util::random_below(256) as usize
        };
        let padding = candidate.min(max_padding);
        let prefix = prefix.unwrap_or(&[]);
        self.scratch.clear();
        self.scratch.reserve(prefix.len() + 21 + content.len() + padding);
        self.scratch.extend_from_slice(prefix);
        if self.first_frame {
            self.scratch.extend_from_slice(&self.uuid);
            self.first_frame = false;
        }
        self.scratch.push(command);
        self.scratch.extend_from_slice(&(content.len() as u16).to_be_bytes());
        self.scratch.extend_from_slice(&(padding as u16).to_be_bytes());
        self.scratch.extend_from_slice(content);
        self.scratch.resize(self.scratch.len() + padding, 0);
        let buf = std::mem::take(&mut self.scratch);
        let res = self.emit_split(&buf, emit);
        self.scratch = buf;
        res
    }

    fn emit_raw<E>(
        &mut self,
        content: &[u8],
        prefix: &[u8],
        emit: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if prefix.is_empty() {
            self.emit_split(content, emit)
        } else {
            self.scratch.clear();
            self.scratch.reserve(prefix.len() + content.len());
            self.scratch.extend_from_slice(prefix);
            self.scratch.extend_from_slice(content);
            let buf = std::mem::take(&mut self.scratch);
            let res = self.emit_split(&buf, emit);
            self.scratch = buf;
            res
        }
    }

    fn emit_split<E>(&mut self, mut data: &[u8], emit: &mut impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        while !data.is_empty() {
            let n = data.len().min(record_cap(self.records_sent));
            emit(&data[..n])?;
            self.records_sent += 1;
            data = &data[n..];
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: [u8; 16] = [0x42; 16];

    fn record(ct: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![ct, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
        r.extend_from_slice(body);
        r
    }

    fn server_hello(suite: u16, tls13: bool) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0, 3, 3];
        body.extend_from_slice(&[0x11; 32]);
        body.push(32);
        body.extend_from_slice(&[0x22; 32]);
        body.extend_from_slice(&suite.to_be_bytes());
        body.push(0);
        let ext: &[u8] = if tls13 { &[0, 0x2b, 0, 2, 3, 4] } else { &[] };
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(ext);
        let hl = (body.len() - 4) as u32;
        body[1..4].copy_from_slice(&hl.to_be_bytes()[1..]);
        record(0x16, &body)
    }

    fn app_data(n: usize) -> Vec<u8> {
        record(0x17, &vec![0x55; n])
    }

    fn frame(first: bool, cmd: u8, content: &[u8], pad: usize) -> Vec<u8> {
        let mut v = Vec::new();
        if first {
            v.extend_from_slice(&UUID);
        }
        v.push(cmd);
        v.extend_from_slice(&(content.len() as u16).to_be_bytes());
        v.extend_from_slice(&(pad as u16).to_be_bytes());
        v.extend_from_slice(content);
        v.resize(v.len() + pad, 0);
        v
    }

    // ---- decoder ----

    #[test]
    fn decode_fragmented_at_every_byte() {
        let mut wire = frame(true, 0, b"hello", 7);
        wire.extend_from_slice(&frame(false, 0, b"", 0));
        wire.extend_from_slice(&frame(false, CMD_END, b"world", 3));
        wire.extend_from_slice(b"RAW");
        let mut dec = VisionDecoder::new(UUID);
        let mut out = Vec::new();
        let mut last = Mode::Framed;
        for b in &wire {
            last = dec.decode(std::slice::from_ref(b), &mut out).unwrap();
        }
        assert_eq!(last, Mode::Plain);
        assert_eq!(out, b"helloworldRAW");
    }

    #[test]
    fn decode_multiple_frames_in_one_input_and_direct() {
        let mut wire = frame(true, 0, b"a", 2);
        wire.extend_from_slice(&frame(false, CMD_DIRECT, b"b", 0));
        wire.extend_from_slice(b"tail");
        let mut dec = VisionDecoder::new(UUID);
        let mut out = Vec::new();
        assert_eq!(dec.decode(&wire, &mut out).unwrap(), Mode::Direct);
        assert_eq!(out, b"abtail");
        dec.decode(b"more", &mut out).unwrap();
        assert_eq!(out, b"abtailmore");
        assert_eq!(dec.mode(), Mode::Direct);
    }

    #[test]
    fn decode_mode_switches_when_frame_ends_exactly_at_input_end() {
        let wire = frame(true, CMD_END, b"x", 0);
        let mut dec = VisionDecoder::new(UUID);
        let mut out = Vec::new();
        assert_eq!(dec.decode(&wire, &mut out).unwrap(), Mode::Plain);
        assert_eq!(out, b"x");
    }

    #[test]
    fn decode_errors_are_terminal() {
        let mut dec = VisionDecoder::new(UUID);
        let mut out = Vec::new();
        let mut wire = frame(true, 0, b"a", 0);
        wire[0] ^= 1;
        assert_eq!(dec.decode(&wire, &mut out), Err(VisionError::UserMismatch));
        assert_eq!(
            dec.decode(&frame(true, 0, b"a", 0), &mut out),
            Err(VisionError::UserMismatch)
        );

        let mut dec = VisionDecoder::new(UUID);
        assert_eq!(
            dec.decode(&frame(true, 9, b"a", 0), &mut out),
            Err(VisionError::UnknownCommand(9))
        );

        let mut dec = VisionDecoder::new(UUID);
        let mut wire = UUID.to_vec();
        wire.extend_from_slice(&[0, 0x20, 0, 0, 0]); // content 8192 + 21 > 8192
        assert_eq!(dec.decode(&wire, &mut out), Err(VisionError::FrameTooLarge));
        let mut dec = VisionDecoder::new(UUID);
        let mut wire = UUID.to_vec();
        wire.extend_from_slice(&[0, 0x1f, 0xeb, 0, 0]); // 8171 + 21 = 8192: ok
        assert!(dec.decode(&wire, &mut out).is_ok());
    }

    // ---- traffic state ----

    #[test]
    fn fresh_state() {
        let t = TrafficState::new();
        assert!(!t.is_tls() && !t.tls12_or_above() && !t.enable_xtls());
        assert_eq!(t.filter_remaining(), 8);
    }

    #[test]
    fn client_hello_marks_tls() {
        let mut t = TrafficState::new();
        let mut h = vec![0x16, 3, 1, 0, 0x10, 1];
        h.extend_from_slice(&[0; 15]);
        t.observe(&h);
        assert!(t.is_tls() && !t.tls12_or_above() && !t.enable_xtls());
        assert_eq!(t.filter_remaining(), 7);
    }

    #[test]
    fn tls13_server_hello_enables_xtls() {
        for suite in [0x1301u16, 0x1302, 0x1303, 0x1304] {
            let mut t = TrafficState::new();
            t.observe(&server_hello(suite, true));
            assert!(t.is_tls() && t.tls12_or_above() && t.enable_xtls(), "{suite:#x}");
            assert_eq!(t.filter_remaining(), 0);
        }
        for suite in [0x1305u16, 0xc02f, 0] {
            let mut t = TrafficState::new();
            t.observe(&server_hello(suite, true));
            assert!(t.tls12_or_above() && !t.enable_xtls(), "{suite:#x}");
        }
    }

    #[test]
    fn tls12_server_hello_and_spent_filter() {
        let mut t = TrafficState::new();
        t.observe(&server_hello(0xc02f, false));
        assert!(t.tls12_or_above() && !t.enable_xtls());
        assert_eq!(t.filter_remaining(), 0);

        let mut t = TrafficState::new();
        for _ in 0..8 {
            t.observe(b"plain http bytes");
        }
        assert_eq!(t.filter_remaining(), 0);
        t.observe(&server_hello(0x1301, true));
        assert!(!t.enable_xtls());
    }

    #[test]
    fn complete_record_sets() {
        let one = app_data(5);
        assert!(is_complete_record_set(&one));
        let mut two = one.clone();
        two.extend_from_slice(&app_data(9));
        assert!(is_complete_record_set(&two));
        assert!(!is_complete_record_set(&one[..one.len() - 1]));
        assert!(!is_complete_record_set(&record(0x16, b"hs")));
        assert!(!is_complete_record_set(b"GET / HTTP/1.1"));
        assert!(is_complete_record_set(&[]));
    }

    #[test]
    fn reshape_rules() {
        let c = vec![0x17; 100];
        assert_eq!(reshape(&c), (&c[..], None));

        let mut c = vec![0u8; 8192];
        c[8092..8095].copy_from_slice(&APP_DATA_START);
        let (a, b) = reshape(&c);
        assert_eq!((a.len(), b.unwrap().len()), (8092, 100));

        let c = vec![0u8; 8192];
        let (a, b) = reshape(&c);
        assert_eq!((a.len(), b.unwrap().len()), (4096, 4096));

        let mut c = vec![0u8; 8192];
        c[..3].copy_from_slice(&APP_DATA_START);
        let (a, _) = reshape(&c);
        assert_eq!(a.len(), 4096);
    }

    // ---- encoder ----

    /// Decodes all records of an encode call back; checks cap and prefix.
    fn run(enc: &mut VisionEncoder, t: &mut TrafficState, chunk: &[u8], prefix: Option<&[u8]>) -> (Vec<Vec<u8>>, Mode) {
        let before = enc.records_sent;
        let (recs, mode) = enc.encode_chunk(chunk, t, prefix).unwrap();
        for (i, r) in recs.iter().enumerate() {
            assert!(r.len() <= record_cap(before + i), "record {} too large", before + i);
            assert!(!r.is_empty());
        }
        (recs, mode)
    }

    fn command_of(first_frame: bool, wire: &[u8]) -> u8 {
        wire[if first_frame { 16 } else { 0 }]
    }

    #[test]
    fn tls13_server_hello_then_app_data_is_direct() {
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        let (r1, m1) = run(&mut enc, &mut t, &server_hello(0x1301, true), Some(&[0, 0]));
        assert_eq!(m1, Mode::Framed);
        assert!(r1.len() <= 2 && r1[0].len() >= 2 + 21 + 90);
        assert_eq!(&r1[0][..2], &[0, 0], "response header leads the first record");
        assert_eq!(&r1[0][2..18], &UUID);
        assert_eq!(command_of(true, &r1[0][2..]), CMD_CONTINUE);

        let (r2, m2) = run(&mut enc, &mut t, &app_data(300), None);
        assert_eq!(m2, Mode::Direct);
        assert_eq!(command_of(false, &r2[0]), CMD_DIRECT);
        assert_eq!(enc.mode(), Mode::Direct);
    }

    #[test]
    fn round_trip_through_decoder() {
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        let sh = server_hello(0x1301, true);
        let ad = app_data(2000);
        let mut wire = Vec::new();
        let (r, _) = run(&mut enc, &mut t, &sh, None);
        r.iter().for_each(|x| wire.extend_from_slice(x));
        let (r, m) = run(&mut enc, &mut t, &ad, None);
        r.iter().for_each(|x| wire.extend_from_slice(x));
        assert_eq!(m, Mode::Direct);
        let mut dec = VisionDecoder::new(UUID);
        let mut out = Vec::new();
        assert_eq!(dec.decode(&wire, &mut out).unwrap(), Mode::Direct);
        let mut expect = sh;
        expect.extend_from_slice(&ad);
        assert_eq!(out, expect);
    }

    #[test]
    fn plain_http_ends_one_packet_early_and_rest_is_unpadded() {
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        let mut wire = Vec::new();
        let mut modes = Vec::new();
        let mut expect = Vec::new();
        for i in 0..8u8 {
            let chunk = vec![b'a' + i; 50];
            expect.extend_from_slice(&chunk);
            let (r, m) = run(&mut enc, &mut t, &chunk, None);
            r.iter().for_each(|x| wire.extend_from_slice(x));
            modes.push(m);
            if m != Mode::Framed {
                break;
            }
        }
        // observe #7 leaves filter_remaining == 1 -> End on the 7th chunk.
        assert_eq!(modes.len(), 7);
        assert_eq!(modes[6], Mode::Plain);
        assert!(modes[..6].iter().all(|m| *m == Mode::Framed));
        let mut dec = VisionDecoder::new(UUID);
        let mut out = Vec::new();
        assert_eq!(dec.decode(&wire, &mut out).unwrap(), Mode::Plain);
        assert_eq!(out, expect);
    }

    #[test]
    fn end_early_tail_is_unpadded_raw() {
        // Pre-spend the filter to 1 remaining, then a big chunk that reshapes.
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        for _ in 0..6 {
            run(&mut enc, &mut t, b"xx", None);
        }
        let chunk = vec![b'z'; 8192];
        let (recs, m) = run(&mut enc, &mut t, &chunk, None);
        assert_eq!(m, Mode::Plain);
        let total: usize = recs.iter().map(Vec::len).sum();
        // first half framed (5 header + 4096 + padding), second half raw 4096.
        let framed_first = 5 + 4096;
        assert!(total >= framed_first + 4096);
        let tail: Vec<u8> = recs.concat();
        assert_eq!(&tail[tail.len() - 4096..], &chunk[4096..]);
        assert_eq!(tail[0], CMD_END);
    }

    #[test]
    fn tls12_ends_after_first_app_data() {
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        let (_, m) = run(&mut enc, &mut t, &server_hello(0xc02f, false), Some(&[0, 0]));
        assert_eq!(m, Mode::Framed);
        let (r, m) = run(&mut enc, &mut t, &app_data(100), None);
        assert_eq!(m, Mode::Plain);
        assert_eq!(command_of(false, &r[0]), CMD_END);
    }

    #[test]
    fn tls12_ends_after_large_record_spanning_reads() {
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        let (_, m) = run(&mut enc, &mut t, &server_hello(0xc02f, false), Some(&[0, 0]));
        assert_eq!(m, Mode::Framed);
        let big = app_data(16 * 1024);
        let (_, m1) = run(&mut enc, &mut t, &big[..8192], None);
        assert_eq!(m1, Mode::Framed);
        let (_, m2) = run(&mut enc, &mut t, &big[8192..16384], None);
        assert_eq!(m2, Mode::Framed);
        let (_, m3) = run(&mut enc, &mut t, &big[16384..], None);
        assert_eq!(m3, Mode::Plain);
    }

    #[test]
    fn tls13_without_complete_records_continues() {
        // Partial app-data record is not "complete": stays framed.
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        run(&mut enc, &mut t, &server_hello(0x1301, true), None);
        let mut partial = app_data(100);
        partial.truncate(60);
        let (r, m) = run(&mut enc, &mut t, &partial, None);
        assert_eq!(m, Mode::Framed);
        assert_eq!(command_of(false, &r[0]), CMD_CONTINUE);
    }

    #[test]
    fn tls13_switches_after_a_record_spanning_vision_reads() {
        let mut enc = VisionEncoder::new(UUID);
        let mut traffic = TrafficState::new();
        let mut decoder = VisionDecoder::new(UUID);
        let mut output = Vec::new();
        let hello = server_hello(0x1301, true);
        let record = app_data(MAX_PLAINTEXT + 17);
        // The following record need not end at the same TCP read boundary.
        let next = app_data(100);
        let tail = [&record[16387..], &next[..15]].concat();
        let chunks = [
            (hello.as_slice(), Mode::Framed),
            (&record[..3], Mode::Framed),
            (&record[3..8195], Mode::Framed),
            (&record[8195..16387], Mode::Framed),
            (tail.as_slice(), Mode::Direct),
        ];
        for (chunk, expected) in chunks {
            let (records, mode) = run(&mut enc, &mut traffic, chunk, None);
            assert_eq!(mode, expected);
            for wire in records {
                decoder.decode(&wire, &mut output).unwrap();
            }
            assert_eq!(decoder.mode(), expected);
        }
        decoder.decode(&next[15..], &mut output).unwrap();
        assert_eq!(output, [hello, record, next].concat());
    }

    #[test]
    fn long_padding_while_tls_short_after_app_data() {
        // ClientHello seen on the uplink marks the connection as TLS.
        let mut h = vec![0x16, 3, 1, 0, 0x10, 1];
        h.extend_from_slice(&[0; 15]);
        for _ in 0..20 {
            let mut e = VisionEncoder::new(UUID);
            let mut t2 = TrafficState::new();
            t2.observe(&h);
            let (r, _) = e.encode_chunk(&[0x16; 10], &mut t2, None).unwrap();
            let wire: usize = r.iter().map(Vec::len).sum();
            // 16 uuid + 5 header + 10 content + padding(900..1400 - 10)
            assert!((21 + 900..21 + 1400).contains(&wire), "{wire}");
        }
    }

    #[test]
    fn short_padding_for_non_tls() {
        for _ in 0..20 {
            let mut e = VisionEncoder::new(UUID);
            let mut t = TrafficState::new();
            let (r, _) = e.encode_chunk(b"hello", &mut t, None).unwrap();
            let wire: usize = r.iter().map(Vec::len).sum();
            assert!((21 + 5..21 + 5 + 256).contains(&wire), "{wire}");
        }
    }

    #[test]
    fn records_follow_slow_start_cap() {
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        // Non-TLS 8000-byte read: one frame of ~8021+padding, split by cap.
        let chunk = vec![b'q'; 8000];
        let (recs, m) = run(&mut enc, &mut t, &chunk, Some(&[0, 0]));
        assert_eq!(m, Mode::Framed);
        assert_eq!(recs[0].len(), 1186);
        assert_eq!(recs[1].len(), 2372);
        assert_eq!(recs[2].len(), 3558);
        let mut wire = Vec::new();
        recs.iter().for_each(|r| wire.extend_from_slice(r));
        assert_eq!(&wire[..2], &[0, 0]);
        let mut dec = VisionDecoder::new(UUID);
        let mut out = Vec::new();
        dec.decode(&wire[2..], &mut out).unwrap();
        assert_eq!(out, chunk);
        assert_eq!(enc.records_sent, recs.len());
    }

    #[test]
    fn oversized_chunk_is_rejected() {
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        let r = enc.encode_chunk(&vec![0u8; 16384], &mut t, None);
        assert_eq!(r.err(), Some(VisionError::FrameTooLarge));
    }

    #[test]
    fn large_app_data_reshapes_and_both_pieces_decode() {
        let mut enc = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        run(&mut enc, &mut t, &server_hello(0x1301, true), None);
        // Two complete records totalling 8192 bytes; split at last 17 03 03.
        let mut chunk = app_data(4000);
        chunk.extend_from_slice(&app_data(8192 - 4005 - 5));
        assert_eq!(chunk.len(), 8192);
        let (recs, m) = run(&mut enc, &mut t, &chunk, None);
        assert_eq!(m, Mode::Direct);
        let wire = recs.concat();
        // Decode non-first frames directly: two frames, last is Direct.
        let mut i = 0;
        let mut cmds = Vec::new();
        let mut content = Vec::new();
        while i < wire.len() {
            cmds.push(wire[i]);
            let c = usize::from(u16::from_be_bytes([wire[i + 1], wire[i + 2]]));
            let p = usize::from(u16::from_be_bytes([wire[i + 3], wire[i + 4]]));
            content.extend_from_slice(&wire[i + 5..i + 5 + c]);
            i += 5 + c + p;
        }
        assert_eq!(cmds, vec![CMD_CONTINUE, CMD_DIRECT]);
        assert_eq!(content, chunk);
    }
}
