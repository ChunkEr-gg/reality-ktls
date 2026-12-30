//! HTTP/1 syntax for all that speak it here: the monitor, the fallback site,
//! the local proxy and the updater. Each chooses its own limits and routing.

/// RFC 9110 §5.6.2 HTTP token character (`tchar`).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

pub fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_tchar)
}

pub fn request_line(request_line: &str) -> Result<(&str, &str, &str), &'static str> {
    if request_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid control byte in HTTP request line");
    }
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or("missing HTTP method")?;
    let target = parts.next().ok_or("missing HTTP target")?;
    let version = parts.next().ok_or("missing HTTP version")?;
    if parts.next().is_some() {
        return Err("extra tokens in HTTP request line");
    }
    if !is_token(method) {
        return Err("invalid HTTP method");
    }
    if target.is_empty() || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid HTTP request target");
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err("unsupported HTTP version");
    }
    Ok((method, target, version))
}

/// Validate the whole field and return its name. Field values can contain
/// opaque bytes above 0x7f, even when a caller only needs the name.
pub fn header_name(line: &[u8]) -> Result<&str, &'static str> {
    let colon = line.iter().position(|&b| b == b':').ok_or("malformed HTTP header")?;
    let name = std::str::from_utf8(&line[..colon]).map_err(|_| "invalid HTTP header name")?;
    if !is_token(name) {
        return Err("invalid HTTP header name");
    }
    if line[colon + 1..].iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err("invalid HTTP header value");
    }
    Ok(name)
}

/// A line without its end, which some senders write as a bare LF.
pub fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// What is still to come of a message's body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    Fixed(u64),
    Chunked(Chunked),
}

impl Body {
    /// How much of `data` is part of the body, and whether that is the end of
    /// it. Before the end, only a line that is not complete is left over: the
    /// next call wants it again, with more. `Err` for a body that is malformed
    /// or too long.
    pub fn take(&mut self, data: &[u8]) -> Result<(usize, bool), ()> {
        match self {
            Body::Fixed(left) => {
                let taken = (*left).min(data.len() as u64);
                *left -= taken;
                Ok((taken as usize, *left == 0))
            }
            Body::Chunked(chunked) => chunked.take(data),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Size,
    Data(u64),
    DataEnd,
    Trailer,
}

/// Where in a chunked body its reader is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunked {
    phase: Phase,
    /// How many more bytes of data there may be.
    room: u64,
    trailers: usize,
}

impl Chunked {
    /// Longest line that is waited for.
    const MAX_LINE: usize = 4096;
    /// Longest trailers, all together.
    const MAX_TRAILERS: usize = 8 * 1024;

    pub fn up_to(room: u64) -> Self {
        Chunked {
            phase: Phase::Size,
            room,
            trailers: 0,
        }
    }

    fn take(&mut self, data: &[u8]) -> Result<(usize, bool), ()> {
        let mut at = 0;
        loop {
            let rest = &data[at..];
            match self.phase {
                Phase::Size | Phase::Trailer => {
                    let Some(end) = rest.iter().position(|&b| b == b'\n') else {
                        return if rest.len() > Self::MAX_LINE {
                            Err(())
                        } else {
                            Ok((at, false))
                        };
                    };
                    let line = trim_cr(&rest[..end]);
                    at += end + 1;
                    if self.phase == Phase::Size {
                        self.phase = self.chunk(line)?;
                    } else if line.is_empty() {
                        return Ok((at, true));
                    } else {
                        self.trailers = self.trailers.saturating_add(end + 1);
                        if self.trailers > Self::MAX_TRAILERS {
                            return Err(());
                        }
                    }
                }
                Phase::Data(n) => {
                    let taken = n.min(rest.len() as u64);
                    at += taken as usize;
                    if taken < n {
                        self.phase = Phase::Data(n - taken);
                        return Ok((at, false));
                    }
                    self.phase = Phase::DataEnd;
                }
                Phase::DataEnd => {
                    at += match rest {
                        [] | [b'\r'] => return Ok((at, false)),
                        [b'\n', ..] => 1,
                        [b'\r', b'\n', ..] => 2,
                        _ => return Err(()),
                    };
                    self.phase = Phase::Size;
                }
            }
        }
    }

    /// What follows the line with the size of a chunk.
    fn chunk(&mut self, line: &[u8]) -> Result<Phase, ()> {
        let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        let extension_ok = matches!(line.get(digits), None | Some(b';' | b' ' | b'\t'));
        if digits == 0 || digits > 15 || !extension_ok {
            return Err(());
        }
        let size = std::str::from_utf8(&line[..digits]).map_err(drop)?;
        let size = u64::from_str_radix(size, 16).map_err(drop)?;
        self.room = self.room.checked_sub(size).ok_or(())?;
        Ok(if size == 0 { Phase::Trailer } else { Phase::Data(size) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chunked_body_is_taken_across_reads() {
        let body = b"5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\n";
        // Fed a byte at a time, the reader must end exactly at the body's end.
        let mut chunked = Body::Chunked(Chunked::up_to(15));
        let (mut waiting, mut taken) = (Vec::new(), Vec::new());
        for (i, &b) in body.iter().enumerate() {
            waiting.push(b);
            let (n, ended) = chunked.take(&waiting).unwrap();
            taken.extend(waiting.drain(..n));
            assert_eq!(ended, i + 1 == body.len(), "after {} bytes", i + 1);
        }
        assert_eq!(taken, body);
        let more = [&body[..], b"NEXT"].concat();
        let take = |room, data: &[u8]| Body::Chunked(Chunked::up_to(room)).take(data);
        assert_eq!(take(15, &more), Ok((body.len(), true)));
        assert_eq!(take(14, &more), Err(()));
        for bad in [&b"zz\r\n"[..], b"5\r\nhelloX", b"\r\n", b"1000000000000000\r\n"] {
            assert_eq!(take(u64::MAX, bad), Err(()), "{bad:?}");
        }
        assert_eq!(take(u64::MAX, &[b'1'; 4097]), Err(()));
        let trailers = [&b"0\r\n"[..], &b"X: y\r\n".repeat(1400)].concat();
        assert_eq!(take(u64::MAX, &trailers), Err(()));
    }

    #[test]
    fn a_body_of_known_length_is_taken_across_reads() {
        let mut body = Body::Fixed(5);
        assert_eq!(body.take(b"hel"), Ok((3, false)));
        assert_eq!(body.take(b"loNEXT"), Ok((2, true)));
        assert_eq!(Body::Fixed(0).take(b"NEXT"), Ok((0, true)));
    }
}
