//! Where kTLS-domain connections that are not VLESS go: the
//! operator's web server (chosen by ALPN, optionally with PROXY v2), or a
//! built-in responder that answers like a default nginx.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::TcpStream;

use crate::net;
use crate::server::Shared;
use crate::session::ctx::Activity;
use crate::session::io::{PlainRead, PlainWrite};
use crate::session::stream::{Rx, Tx, write_all, write_pair_counted};
use crate::session::tcp;

#[allow(clippy::too_many_arguments)]
pub async fn serve(
    shared: &Shared,
    client: &TcpStream,
    rx: &mut Rx<'_>,
    tx: &mut Tx<'_>,
    first: Vec<u8>,
    alpn: Option<&[u8]>,
    peer: SocketAddr,
    local: SocketAddr,
    activity: &Activity,
) {
    let Some(k) = shared.config.ktls.as_ref() else { return };
    // Fallback has no VLESS prefix or Vision: move TX into the kernel right away
    // so even the very first HTTP response can splice zero-copy.
    tx.kernel_now();
    let upstream = if alpn == Some(b"h2") {
        k.fallback.h2c.as_ref()
    } else {
        k.fallback.http1.as_ref()
    };
    let idle = shared.config.idle_timeout;
    let result = match upstream {
        Some(addr) => {
            let dest = match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr.as_str())).await {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => {
                    crate::log!(3, "fallback_ended", error = e);
                    net::set_linger_zero(client);
                    return;
                }
                Err(_) => {
                    crate::log!(3, "fallback_ended", error = "fallback connect");
                    net::set_linger_zero(client);
                    return;
                }
            };
            crate::net::tune_stream(&dest);
            activity.touch();
            let r = async {
                if k.fallback.proxy_protocol {
                    let hdr = net::proxy_v2_header(peer, local);
                    write_pair_counted(&dest, &hdr, &first, |_| activity.touch()).await?;
                } else {
                    write_all(&dest, &first).await?;
                }
                drop(first);
                tcp::relay(
                    client,
                    rx,
                    tx,
                    &dest,
                    activity,
                    tcp::Peer::Stranger,
                    &tcp::Totals::default(),
                )
                .await
            };
            let res = tokio::select! {
                r = r => r,
                _ = activity.idle_expired(idle.min(Duration::from_secs(120))) => Err(io::ErrorKind::TimedOut.into()),
            };
            if res.is_err() {
                net::set_linger_zero(&dest);
            }
            res
        }
        None => {
            tokio::select! {
                r = builtin(rx, tx, first) => r,
                _ = activity.idle_expired(Duration::from_secs(75)) => Err(io::ErrorKind::TimedOut.into()),
            }
        }
    };
    if let Err(e) = result {
        crate::log!(3, "fallback_ended", error = e);
        net::set_linger_zero(client);
    }
}

/// Largest request head the decoy will wait for.
const MAX_HEAD: usize = 16 * 1024;
/// nginx's default `client_max_body_size`: a larger declared body gets 413.
const MAX_BODY: u64 = 1024 * 1024;
/// Maximum total bytes accepted in chunked trailers.
const MAX_TRAILERS: usize = 8 * 1024;
/// Overall deadline for receiving one HTTP request head in the decoy.
const HEAD_TIMEOUT: Duration = Duration::from_secs(60);
/// Overall deadline for draining a keep-alive request body in the decoy.
const BODY_TIMEOUT: Duration = Duration::from_secs(60);
/// nginx's `lingering_timeout` and `lingering_time` defaults: after a 413 it
/// keeps reading, and closes once the client has been quiet this long...
const LINGER_IDLE: Duration = Duration::from_secs(5);
/// ...or this long has passed in all.
const LINGER_MAX: Duration = Duration::from_secs(30);

/// The responses a default nginx with no matching file sends, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    NotFound,
    BadRequest,
    NotAllowed,
    TooLarge,
    NotImplemented,
    BadVersion,
}

impl Status {
    fn line(self) -> &'static str {
        match self {
            Status::NotFound => "404 Not Found",
            Status::BadRequest => "400 Bad Request",
            Status::NotAllowed => "405 Not Allowed",
            Status::TooLarge => "413 Request Entity Too Large",
            Status::NotImplemented => "501 Not Implemented",
            Status::BadVersion => "505 HTTP Version Not Supported",
        }
    }
}

/// nginx's built-in error page, with `server_tokens off`.
fn page(status: Status) -> String {
    let s = status.line();
    format!(
        "<html>\r\n<head><title>{s}</title></head>\r\n<body>\r\n<center><h1>{s}</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
    )
}

#[derive(Debug, PartialEq, Eq)]
enum Body {
    Fixed(u64),
    Chunked,
}

/// What to send for one request head, and what to do after.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: Status,
    /// Bytes of the head, terminator included.
    len: usize,
    /// HEAD: the status line and headers only.
    head_only: bool,
    keep_alive: bool,
    /// An HTTP/0.9 request: the page alone, without a status line or headers.
    http09: bool,
    body: Body,
}

impl Answer {
    /// A malformed request: nginx answers at once and closes.
    fn reject(status: Status, head_only: bool) -> Self {
        Answer {
            status,
            len: 0,
            head_only,
            keep_alive: false,
            http09: false,
            body: Body::Fixed(0),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let body = page(self.status);
        if self.http09 {
            return body.into_bytes();
        }
        let mut out = format!(
            "HTTP/1.1 {}\r\nServer: nginx\r\nDate: {}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            self.status.line(),
            http_date(SystemTime::now()),
            body.len(),
            if self.keep_alive { "keep-alive" } else { "close" }
        );
        if !self.head_only {
            out.push_str(&body);
        }
        out.into_bytes()
    }
}

/// Reads one request head the way nginx's parser does: a line at a time, and
/// deciding as soon as a line is conclusive. `None` means more bytes are needed.
///
/// What nginx rejects at once, this rejects at once: a byte outside `[A-Z_-]`
/// in the method, before any space has arrived; a bad request line; a bad
/// header line. Waiting for the whole head instead would hold a probe open
/// where nginx has already answered.
fn parse_head(buf: &[u8]) -> Option<Answer> {
    // nginx skips empty lines before a request.
    let mut i = buf.iter().position(|b| !matches!(b, b'\r' | b'\n'))?;
    let m0 = i;
    while i < buf.len() && matches!(buf[i], b'A'..=b'Z' | b'_' | b'-') {
        i += 1;
    }
    if i == buf.len() {
        return None;
    }
    if buf[i] != b' ' || i == m0 {
        return Some(Answer::reject(Status::BadRequest, false));
    }
    let method = &buf[m0..i];
    let head_only = method == b"HEAD";
    let bad = || Some(Answer::reject(Status::BadRequest, head_only));

    // The rest of the request line: SP+ target [SP+ version] SP*.
    let line_end = i + find(&buf[i..], b"\n")?;
    let line = trim_cr(&buf[i..line_end]);
    let line = trim_spaces(line);
    let (target, version) = match line.iter().position(|b| *b == b' ') {
        Some(sp) => (&line[..sp], trim_spaces(&line[sp..])),
        None => (line, &line[line.len()..]),
    };
    let scheme = target.iter().take_while(|b| b.is_ascii_alphabetic()).count();
    let target_ok = (target.first() == Some(&b'/') || (scheme > 0 && target[scheme..].starts_with(b"://")))
        && target.iter().all(|b| *b > b' ' && *b != 0x7f);
    if !target_ok {
        return bad();
    }
    if version.is_empty() {
        // HTTP/0.9: GET is the only method it has.
        let status = if method == b"GET" {
            Status::NotFound
        } else {
            Status::BadRequest
        };
        return Some(Answer {
            http09: true,
            ..Answer::reject(status, false)
        });
    }
    let (major, minor) = match parse_version(version) {
        Some(v) => v,
        None => return bad(),
    };
    if major == 0 {
        return bad();
    }
    if major > 1 {
        return Some(Answer::reject(Status::BadVersion, head_only));
    }
    let http10 = minor == 0;

    let mut p = line_end + 1;
    let (mut host, mut close, mut keep) = (false, false, false);
    let mut length: Option<u64> = None;
    let mut chunked: Option<bool> = None;
    loop {
        let nl = find(&buf[p..], b"\n")?;
        let field = trim_cr(&buf[p..p + nl]);
        p += nl + 1;
        if field.is_empty() {
            break;
        }
        // nginx takes a line without a colon as a name with no value, but a
        // name holding whitespace (a folded line, too) is an error.
        let (name, value) = match find(field, b":") {
            Some(c) => (&field[..c], trim_spaces(&field[c + 1..])),
            None => (field, &field[field.len()..]),
        };
        if name.is_empty() || name.iter().any(|b| matches!(b, b' ' | b'\t' | 0)) || value.contains(&0) {
            return bad();
        }
        if name.eq_ignore_ascii_case(b"host") {
            if host {
                return bad();
            }
            host = true;
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let n = std::str::from_utf8(value)
                .ok()
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<u64>().ok());
            match (length, n) {
                (None, Some(n)) => length = Some(n),
                _ => return bad(),
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            let is_chunked = value.eq_ignore_ascii_case(b"chunked");
            chunked = match chunked {
                None => Some(is_chunked),
                // Duplicate/conflicting Transfer-Encoding headers are rejected.
                Some(_) => Some(false),
            };
        } else if name.eq_ignore_ascii_case(b"connection") {
            close |= contains_ci(value, b"close");
            keep |= contains_ci(value, b"keep-alive");
        }
    }
    if (!http10 && !host) || (length.is_some() && chunked.is_some()) {
        return bad();
    }
    if chunked == Some(false) {
        return Some(Answer::reject(Status::NotImplemented, head_only));
    }
    let body = if chunked == Some(true) {
        Body::Chunked
    } else {
        Body::Fixed(length.unwrap_or(0))
    };
    if matches!(body, Body::Fixed(n) if n > MAX_BODY) {
        return Some(Answer::reject(Status::TooLarge, head_only));
    }
    // The static handler serves only these; everything else is 405.
    let status = if matches!(method, b"GET" | b"HEAD" | b"POST") {
        Status::NotFound
    } else {
        Status::NotAllowed
    };
    Some(Answer {
        status,
        len: p,
        head_only,
        keep_alive: if http10 { keep } else { !close },
        http09: false,
        body,
    })
}

/// `HTTP/<major>.<minor>`.
fn parse_version(v: &[u8]) -> Option<(u32, u32)> {
    let v = std::str::from_utf8(v.strip_prefix(b"HTTP/")?).ok()?;
    let (major, minor) = v.split_once('.')?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(major) || !digits(minor) {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn trim_spaces(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// Where a chunked body being discarded has got to.
#[derive(Debug, Default)]
enum ChunkedPhase {
    #[default]
    Size,
    Data(u64),
    DataEnd,
    Trailer,
}

#[derive(Debug, Default)]
struct Chunked {
    phase: ChunkedPhase,
    total_body: u64,
    trailer_bytes: usize,
}

impl Chunked {
    /// Consumes what it can of `buf`: `Ok(true)` once the body has ended,
    /// `Ok(false)` for more bytes, `Err` for a body nginx would not accept or
    /// one that exceeds `MAX_BODY` / `MAX_TRAILERS`.
    fn skip(&mut self, buf: &mut Vec<u8>) -> Result<bool, ()> {
        let mut i = 0;
        let r = loop {
            match self.phase {
                ChunkedPhase::Size | ChunkedPhase::Trailer => {
                    let Some(nl) = find(&buf[i..], b"\n") else {
                        break if buf.len() - i > 4096 { Err(()) } else { Ok(false) };
                    };
                    let line = trim_cr(&buf[i..i + nl]);
                    i += nl + 1;
                    if matches!(self.phase, ChunkedPhase::Trailer) {
                        if line.is_empty() {
                            break Ok(true);
                        }
                        self.trailer_bytes = self.trailer_bytes.saturating_add(nl + 1);
                        if self.trailer_bytes > MAX_TRAILERS {
                            break Err(());
                        }
                        continue;
                    }
                    let hex = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
                    let ext_ok = matches!(line.get(hex), None | Some(b';' | b' ' | b'\t'));
                    if hex == 0 || hex > 15 || !ext_ok {
                        break Err(());
                    }
                    let n = std::str::from_utf8(&line[..hex])
                        .ok()
                        .and_then(|h| u64::from_str_radix(h, 16).ok())
                        .ok_or(())?;
                    self.total_body = self.total_body.saturating_add(n);
                    if self.total_body > MAX_BODY {
                        break Err(());
                    }
                    self.phase = if n == 0 {
                        ChunkedPhase::Trailer
                    } else {
                        ChunkedPhase::Data(n)
                    };
                }
                ChunkedPhase::Data(n) => {
                    let take = n.min((buf.len() - i) as u64);
                    i += take as usize;
                    if take < n {
                        self.phase = ChunkedPhase::Data(n - take);
                        break Ok(false);
                    }
                    self.phase = ChunkedPhase::DataEnd;
                }
                ChunkedPhase::DataEnd => match buf.get(i..).unwrap_or_default() {
                    [] | [b'\r'] => break Ok(false),
                    [b'\n', ..] => {
                        i += 1;
                        self.phase = ChunkedPhase::Size;
                    }
                    [b'\r', b'\n', ..] => {
                        i += 2;
                        self.phase = ChunkedPhase::Size;
                    }
                    _ => break Err(()),
                },
            }
        };
        buf.drain(..i);
        r
    }
}

/// Answers HTTP/1.x the way a default nginx with nothing to serve does: 404
/// for GET, HEAD and POST, 405 for other methods, and its error statuses for
/// malformed requests.
async fn builtin<R: PlainRead, W: PlainWrite>(rx: &mut R, tx: &mut W, first: Vec<u8>) -> io::Result<()> {
    let mut buf = first;
    loop {
        let head_deadline = tokio::time::Instant::now() + HEAD_TIMEOUT;
        let answer = loop {
            match parse_head(&buf) {
                Some(a) => break a,
                None if buf.len() > MAX_HEAD => break Answer::reject(Status::BadRequest, false),
                None => match tokio::time::timeout_at(head_deadline, rx.read_chunk()).await {
                    Ok(Ok(Some(more))) => buf.extend_from_slice(more),
                    Ok(Ok(None)) => return tx.close().await,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return tx.close().await,
                },
            }
        };
        // nginx answers before the body arrives (no `100 Continue` either: the
        // response makes it moot), then reads the body only to discard it.
        tx.write_chunk(&answer.bytes()).await?;
        if answer.status == Status::TooLarge {
            return linger(rx, tx).await;
        }
        buf.drain(..answer.len);
        if !answer.keep_alive {
            // Closing with body bytes still unread makes the kernel reset the
            // connection, which can cost the client the response. Read the
            // body first, as nginx's lingering close does, but not for long.
            let _ = tokio::time::timeout(LINGER_MAX, discard_body(rx, &mut buf, answer.body, Some(LINGER_IDLE))).await;
            return tx.close().await;
        }
        let body_done = tokio::time::timeout(BODY_TIMEOUT, discard_body(rx, &mut buf, answer.body, None)).await;
        if !matches!(body_done, Ok(Ok(true))) {
            return tx.close().await;
        }
    }
}

/// Reads and drops a request body, starting with what is already in `buf`.
/// True once it has ended; false on EOF, a malformed chunked body, or a read
/// that waited longer than `idle`.
async fn discard_body<R: PlainRead>(
    rx: &mut R,
    buf: &mut Vec<u8>,
    body: Body,
    idle: Option<Duration>,
) -> io::Result<bool> {
    async fn more<R: PlainRead>(rx: &mut R, buf: &mut Vec<u8>, idle: Option<Duration>) -> io::Result<bool> {
        let read = async {
            Ok(match rx.read_chunk().await? {
                Some(more) => {
                    buf.extend_from_slice(more);
                    true
                }
                None => false,
            })
        };
        match idle {
            Some(idle) => tokio::time::timeout(idle, read).await.unwrap_or(Ok(false)),
            None => read.await,
        }
    }
    match body {
        Body::Fixed(mut left) => loop {
            let take = left.min(buf.len() as u64);
            buf.drain(..take as usize);
            left -= take;
            if left == 0 {
                return Ok(true);
            }
            if !more(rx, buf, idle).await? {
                return Ok(false);
            }
        },
        Body::Chunked => {
            let mut state = Chunked::default();
            loop {
                match state.skip(buf) {
                    Ok(true) => return Ok(true),
                    Ok(false) if more(rx, buf, idle).await? => {}
                    _ => return Ok(false),
                }
            }
        }
    }
}

/// After a 413, nginx goes on reading and discarding rather than closing on a
/// client that is still sending, which would reset the connection and lose the
/// response. It closes once the client is quiet for `LINGER_IDLE`.
async fn linger<R: PlainRead, W: PlainWrite>(rx: &mut R, tx: &mut W) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + LINGER_MAX;
    while let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) {
        if rem.is_zero() {
            break;
        }
        let wait = LINGER_IDLE.min(rem);
        match tokio::time::timeout(wait, rx.read_chunk()).await {
            Ok(Ok(Some(_))) => {}
            _ => break,
        }
    }
    tx.close().await
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

/// IMF-fixdate, e.g. `Sun, 06 Nov 1994 08:49:37 GMT`.
pub fn http_date(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days.rem_euclid(7)) as usize];
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    format!(
        "{weekday}, {day:02} {mon} {year} {:02}:{:02}:{:02} GMT",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_date_known_value() {
        let t = UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(http_date(t), "Sun, 06 Nov 1994 08:49:37 GMT");
    }

    /// (status, keep-alive) for a complete answer.
    fn verdict(buf: &[u8]) -> Option<(Status, bool)> {
        parse_head(buf).map(|a| (a.status, a.keep_alive))
    }

    /// Each row is what nginx 1.24 sent for that input (a default server
    /// whose root is missing), probed on a real instance.
    #[test]
    fn heads_get_the_status_nginx_sends() {
        use Status::*;
        let host = |s: &str| format!("{s}\r\nHost: a\r\n\r\n").into_bytes();
        type Row = (Vec<u8>, Option<(Status, bool)>);
        let rows: Vec<Row> = vec![
            // Method bytes outside [A-Z_-] are rejected at once, space or not.
            (host("get / HTTP/1.1"), Some((BadRequest, false))),
            (b"\x16\x03\x01\x02".to_vec(), Some((BadRequest, false))),
            (b"P@ST / HTTP/1.1\r\n".to_vec(), Some((BadRequest, false))),
            (host("G3T / HTTP/1.1"), Some((BadRequest, false))),
            (b" GET / HTTP/1.1\r\n".to_vec(), Some((BadRequest, false))),
            // A valid prefix is never conclusive.
            (b"".to_vec(), None),
            (b"\r\n".to_vec(), None),
            (b"GET".to_vec(), None),
            (b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(), None),
            // Methods the static handler does not serve.
            (host("G_T-X / HTTP/1.1"), Some((NotAllowed, true))),
            (host("PUT /x HTTP/1.1"), Some((NotAllowed, true))),
            (host("PROPPATCH / HTTP/1.1"), Some((NotAllowed, true))),
            (
                host(&format!("{} / HTTP/1.1", "A".repeat(42))),
                Some((NotAllowed, true)),
            ),
            (host("POST / HTTP/1.1"), Some((NotFound, true))),
            (host("HEAD / HTTP/1.1"), Some((NotFound, true))),
            // Request line.
            (
                b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec(),
                Some((NotFound, true)),
            ),
            (host("GET  / HTTP/1.1"), Some((NotFound, true))),
            (b"GET / HTTP/1.1\nHost: a\n\n".to_vec(), Some((NotFound, true))),
            (b"GET / HTTP/2.0\r\n".to_vec(), Some((BadVersion, false))),
            (host("GET / HTTP/1.2"), Some((NotFound, true))),
            (b"GET / HTTP/0.9\r\n\r\n".to_vec(), Some((BadRequest, false))),
            (b"GET / FOO/1.1\r\n".to_vec(), Some((BadRequest, false))),
            (host("GET /\x01 HTTP/1.1"), Some((BadRequest, false))),
            (host("GET /\x7f HTTP/1.1"), Some((BadRequest, false))),
            (host("GET /\u{ff} HTTP/1.1"), Some((NotFound, true))),
            // Versions and connection handling.
            (b"GET / HTTP/1.1\r\n\r\n".to_vec(), Some((BadRequest, false))),
            (b"GET / HTTP/1.0\r\n\r\n".to_vec(), Some((NotFound, false))),
            (
                b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n".to_vec(),
                Some((NotFound, true)),
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n".to_vec(),
                Some((NotFound, false)),
            ),
            // Header lines: decided when the line ends, not the head.
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nbad line\r\n".to_vec(),
                Some((BadRequest, false)),
            ),
            (b"GET / HTTP/1.1\r\nHost: a\r\nbad\r\n".to_vec(), None),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\n Folded: x\r\n\r\n".to_vec(),
                Some((BadRequest, false)),
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nX Y: z\r\n\r\n".to_vec(),
                Some((BadRequest, false)),
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\n: novalue\r\n\r\n".to_vec(),
                Some((BadRequest, false)),
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nX@Y: z\r\n\r\n".to_vec(),
                Some((NotFound, true)),
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x00b\r\n\r\n".to_vec(),
                Some((BadRequest, false)),
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nX:\x01\r\n\r\n".to_vec(),
                Some((NotFound, true)),
            ),
            // Bodies.
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n".to_vec(),
                Some((NotFound, true)),
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1048576\r\n\r\n".to_vec(),
                Some((NotFound, true)),
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n".to_vec(),
                Some((TooLarge, false)),
            ),
            (
                b"HEAD / HTTP/1.1\r\nHost: a\r\nContent-Length: 2000000\r\n\r\n".to_vec(),
                Some((TooLarge, false)),
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551616\r\n\r\n".to_vec(),
                Some((BadRequest, false)),
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: abc\r\n\r\n".to_vec(),
                Some((BadRequest, false)),
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n".to_vec(),
                Some((BadRequest, false)),
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
                Some((BadRequest, false)),
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n".to_vec(),
                Some((NotImplemented, false)),
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
                Some((NotFound, true)),
            ),
        ];
        for (input, want) in rows {
            assert_eq!(verdict(&input), want, "for {:?}", String::from_utf8_lossy(&input));
        }
    }

    #[test]
    fn http09_gets_the_bare_page_and_head_gets_no_body() {
        let get = parse_head(b"GET /\r\n").unwrap();
        assert!(get.http09);
        assert_eq!(get.bytes(), page(Status::NotFound).into_bytes());
        let post = parse_head(b"POST /\r\n").unwrap();
        assert_eq!(post.bytes(), page(Status::BadRequest).into_bytes());
        let head = parse_head(b"HEAD /x HTTP/1.1\r\nHost: a\r\n\r\n").unwrap().bytes();
        assert!(head.ends_with(b"\r\n\r\n"), "HEAD must get headers only");
        let len = format!("Content-Length: {}\r\n", page(Status::NotFound).len());
        assert!(contains_ci(&head, len.as_bytes()), "but the page's length");
        let teapot = parse_head(b"HEAD /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n").unwrap();
        assert!(teapot.head_only && teapot.bytes().ends_with(b"\r\n\r\n"));
    }

    #[test]
    fn a_chunked_body_is_skipped_across_reads() {
        let body = b"5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\nNEXT";
        // Fed a byte at a time, the skipper must end exactly at the body's end.
        let mut st = Chunked::default();
        let mut buf = Vec::new();
        let mut done = false;
        for &b in body.iter() {
            buf.push(b);
            if st.skip(&mut buf).unwrap() {
                done = true;
                break;
            }
        }
        assert!(done);
        assert!(buf.is_empty());
        let mut buf = body.to_vec();
        assert_eq!(Chunked::default().skip(&mut buf), Ok(true));
        assert_eq!(buf, b"NEXT");
        assert!(Chunked::default().skip(&mut b"zz\r\n".to_vec()).is_err());
        assert!(Chunked::default().skip(&mut b"5\r\nhelloX".to_vec()).is_err());
    }

    struct MockRx(tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>, Vec<u8>);
    impl PlainRead for MockRx {
        async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
            match self.0.recv().await {
                Some(v) => {
                    self.1 = v;
                    Ok(Some(&self.1))
                }
                None => Ok(None),
            }
        }
    }
    /// Sends what is written, then `None` on close.
    struct MockTx(tokio::sync::mpsc::UnboundedSender<Option<Vec<u8>>>);
    impl PlainWrite for MockTx {
        async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
            let _ = self.0.send(Some(data.to_vec()));
            Ok(())
        }
        async fn close(&mut self) -> io::Result<()> {
            let _ = self.0.send(None);
            Ok(())
        }
    }

    type Client = (
        tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        tokio::sync::mpsc::UnboundedReceiver<Option<Vec<u8>>>,
        tokio::task::JoinHandle<io::Result<()>>,
    );

    fn decoy(first: &[u8]) -> Client {
        let (up_tx, up_rx) = tokio::sync::mpsc::unbounded_channel();
        let (down_tx, down_rx) = tokio::sync::mpsc::unbounded_channel();
        let first = first.to_vec();
        let task =
            tokio::spawn(async move { builtin(&mut MockRx(up_rx, Vec::new()), &mut MockTx(down_tx), first).await });
        (up_tx, down_rx, task)
    }

    async fn status(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Option<Vec<u8>>>) -> Option<String> {
        let out = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap()?;
        Some(String::from_utf8_lossy(&out).lines().next().unwrap().to_owned())
    }

    /// nginx answers a POST at once, before its body, then discards the body
    /// and serves the next request on the same connection.
    #[tokio::test]
    async fn a_request_is_answered_before_its_body_and_the_body_discarded() {
        let (up, mut down, _task) = decoy(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n");
        assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 404 Not Found"));
        up.send(vec![b'x'; 600]).unwrap();
        let mut rest = vec![b'x'; 400];
        rest.extend_from_slice(
            b"PUT /y HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        );
        rest.extend_from_slice(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        up.send(rest).unwrap();
        assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 405 Not Allowed"));
        assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 404 Not Found"));
        assert!(down.try_recv().is_err(), "the connection stays open");
    }

    /// A `Connection: close` request still gets its body read before the
    /// close: closing over unread bytes would reset the connection.
    #[tokio::test]
    async fn a_closing_request_body_is_read_before_the_close() {
        let (up, mut down, task) =
            decoy(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 8192\r\n\r\nxxxx");
        assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 404 Not Found"));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(down.try_recv().is_err(), "not closed while the body is outstanding");
        up.send(vec![b'x'; 4096]).unwrap();
        up.send(vec![b'x'; 4092]).unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(1), down.recv()).await;
        assert_eq!(closed.unwrap(), Some(None), "closed once the body is in");
        task.await.unwrap().unwrap();
    }

    /// A real socket: the client must read the whole response and a clean
    /// end of stream, never a reset, even though the body follows the head
    /// in a later write.
    #[tokio::test]
    async fn a_closing_post_over_a_real_socket_ends_without_a_reset() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = s.into_split();
            let mut rx = SockRx(r, vec![0; 16 * 1024]);
            let mut tx = SockTx(w);
            let first = loop {
                if let Some(c) = rx.read_chunk().await.unwrap() {
                    break c.to_vec();
                }
            };
            builtin(&mut rx, &mut tx, first).await
        });
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 65536\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        for _ in 0..16 {
            c.write_all(&[b'x'; 4096]).await.unwrap();
        }
        let mut got = Vec::new();
        let r = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got))
            .await
            .unwrap();
        assert!(r.is_ok(), "the close must be clean, got {r:?}");
        assert!(got.starts_with(b"HTTP/1.1 404 Not Found"));
        server.await.unwrap().unwrap();
    }

    struct SockRx(tokio::net::tcp::OwnedReadHalf, Vec<u8>);
    impl PlainRead for SockRx {
        async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
            use tokio::io::AsyncReadExt;
            let n = self.0.read(&mut self.1).await?;
            Ok((n > 0).then(|| &self.1[..n]))
        }
    }
    struct SockTx(tokio::net::tcp::OwnedWriteHalf);
    impl PlainWrite for SockTx {
        async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
            use tokio::io::AsyncWriteExt;
            self.0.write_all(data).await
        }
        async fn close(&mut self) -> io::Result<()> {
            use tokio::io::AsyncWriteExt;
            self.0.shutdown().await
        }
    }

    #[tokio::test]
    async fn garbage_is_rejected_without_waiting_for_more() {
        let (_up, mut down, task) = decoy(b"\x16\x03\x01\x02");
        assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 400 Bad Request"));
        assert_eq!(status(&mut down).await, None, "and closed");
        task.await.unwrap().unwrap();
    }

    /// After a 413, nginx keeps reading until the client has been quiet for
    /// five seconds, and only then closes.
    #[tokio::test(start_paused = true)]
    async fn a_too_large_body_gets_413_and_a_lingering_close() {
        let (up, mut down, task) = decoy(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2000000\r\n\r\n");
        assert_eq!(
            status(&mut down).await.as_deref(),
            Some("HTTP/1.1 413 Request Entity Too Large")
        );
        let t0 = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_secs(3)).await;
        up.send(vec![0; 1000]).unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(60), down.recv())
            .await
            .unwrap();
        assert_eq!(closed, Some(None), "nothing more is sent before the close");
        let waited = t0.elapsed();
        assert!(
            waited >= Duration::from_secs(8) && waited < Duration::from_secs(9),
            "closes 5 s after the client's last bytes, took {waited:?}"
        );
        task.await.unwrap().unwrap();
    }
}
