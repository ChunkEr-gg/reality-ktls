//! XTLS Vision padding (shared by server and client), behaviourally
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

impl From<VisionError> for std::io::Error {
    fn from(e: VisionError) -> Self {
        Self::new(std::io::ErrorKind::InvalidData, format!("vision: {e:?}"))
    }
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
pub fn is_complete_record_set(mut chunk: &[u8]) -> bool {
    while let Some((&[0x17, 3, 3, hi, lo], rest)) = chunk.split_first_chunk() {
        match rest.split_at_checked(usize::from(u16::from_be_bytes([hi, lo]))) {
            Some((body, rest)) if !body.is_empty() => chunk = rest,
            _ => return false,
        }
    }
    chunk.is_empty()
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

/// Up to `n` bytes from the front of `input`.
fn take<'a>(input: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (part, rest) = input.split_at(n.min(input.len()));
    *input = rest;
    part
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
        self.decode_inner(input, out).inspect_err(|&e| self.failed = Some(e))
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn decode_inner(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<Mode, VisionError> {
        if self.mode != Mode::Framed {
            out.extend_from_slice(input);
            return Ok(self.mode);
        }
        while !input.is_empty() {
            if self.first_frame && self.uuid_read < 16 {
                let part = take(&mut input, 16 - self.uuid_read);
                if !self.uuid[self.uuid_read..].starts_with(part) {
                    return Err(VisionError::UserMismatch);
                }
                self.uuid_read += part.len();
            } else if self.header_read < 5 {
                let part = take(&mut input, 5 - self.header_read);
                self.header[self.header_read..][..part.len()].copy_from_slice(part);
                self.header_read += part.len();
                if self.header_read == 5 {
                    self.start_frame()?;
                }
            } else if self.content_remaining > 0 {
                let part = take(&mut input, self.content_remaining);
                out.extend_from_slice(part);
                self.content_remaining -= part.len();
            } else if self.padding_remaining > 0 {
                self.padding_remaining -= take(&mut input, self.padding_remaining).len();
            } else {
                self.finish_frame();
                if self.mode != Mode::Framed {
                    out.extend_from_slice(input);
                    break;
                }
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
    pub fn encode_chunk_with<E: From<VisionError>>(
        &mut self,
        chunk: &[u8],
        traffic: &mut TrafficState,
        prefix: Option<&[u8]>,
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<Mode, E> {
        if self.mode != Mode::Framed {
            // Logic error by the caller; degrade to plain records.
            self.emit_raw(chunk, prefix.unwrap_or(&[]), &mut emit)?;
            return Ok(self.mode);
        }

        traffic.observe(chunk);
        let &mut TrafficState {
            is_tls,
            tls12_or_above,
            enable_xtls,
            filter_remaining,
            ..
        } = traffic;
        // What ends the padding.
        let end = if enable_xtls { CMD_DIRECT } else { CMD_END };

        // Completeness is computed before reshaping and holds for every piece.
        let complete = is_complete_record_set(chunk);
        let observed_app_data = self.records.observe(chunk);
        let (first, second) = reshape(chunk);
        let pieces: [&[u8]; 2] = [first, second.unwrap_or(&[])];
        let piece_count = if second.is_some() { 2 } else { 1 };
        if pieces.iter().any(|p| p.len() > FRAME_MAX - FRAME_OVERHEAD) {
            return Err(VisionError::FrameTooLarge.into());
        }

        let mut prefix = prefix;
        let mut long_padding = is_tls;
        let mut switch_direct = false;
        let mut ended_at = None;

        for (index, piece) in pieces.iter().take(piece_count).enumerate() {
            let last = index + 1 == piece_count;

            if is_tls && piece.len() >= 6 && piece[..3] == APP_DATA_START && complete {
                let command = if last { end } else { CMD_CONTINUE };
                self.emit_frame(piece, command, true, prefix.take(), &mut emit)?;
                switch_direct |= enable_xtls;
                self.padding_active = false;
                long_padding = false;
                continue;
            }

            // A full-sized inner record can span several Vision reads. The
            // final frame still carries all bytes consumed in this read.
            if last && tls12_or_above && observed_app_data {
                self.emit_frame(piece, end, true, prefix.take(), &mut emit)?;
                switch_direct |= enable_xtls;
                self.padding_active = false;
                continue;
            }

            if !tls12_or_above && filter_remaining <= 1 {
                // Xray ends padding one packet early for compatibility with
                // earlier Vision receivers; the rest goes out unpadded.
                self.padding_active = false;
                self.emit_frame(piece, CMD_END, long_padding, prefix.take(), &mut emit)?;
                ended_at = Some(index + 1);
                break;
            }

            let command = if last && !self.padding_active {
                end
            } else {
                CMD_CONTINUE
            };
            self.emit_frame(piece, command, long_padding, prefix.take(), &mut emit)?;
        }

        if switch_direct {
            self.mode = Mode::Direct;
            self.scratch = Vec::new();
        } else if !self.padding_active {
            if let Some(ended) = ended_at {
                for piece in pieces.iter().take(piece_count).skip(ended) {
                    self.emit_raw(piece, &[], &mut emit)?;
                }
            }
            self.mode = Mode::Plain;
            self.scratch = Vec::new();
        }
        Ok(self.mode)
    }

    #[cfg(test)]
    pub fn encode_chunk(
        &mut self,
        chunk: &[u8],
        traffic: &mut TrafficState,
        prefix: Option<&[u8]>,
    ) -> Result<(Vec<Vec<u8>>, Mode), VisionError> {
        let mut records = Vec::new();
        let mode = self.encode_chunk_with(chunk, traffic, prefix, |record| {
            records.push(record.to_vec());
            Ok::<_, VisionError>(())
        })?;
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
        self.emit_scratch(emit)
    }

    fn emit_raw<E>(
        &mut self,
        content: &[u8],
        prefix: &[u8],
        emit: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if prefix.is_empty() {
            return self.emit_split(content, emit);
        }
        self.scratch.clear();
        self.scratch.reserve(prefix.len() + content.len());
        self.scratch.extend_from_slice(prefix);
        self.scratch.extend_from_slice(content);
        self.emit_scratch(emit)
    }

    fn emit_scratch<E>(&mut self, emit: &mut impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        let buf = std::mem::take(&mut self.scratch);
        let res = self.emit_split(&buf, emit);
        self.scratch = buf;
        res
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
mod tests;
