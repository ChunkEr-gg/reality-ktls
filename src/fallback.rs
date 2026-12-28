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
            let relay = async {
                let dest = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr.as_str()))
                    .await
                    .unwrap_or_else(|_| Err(io::Error::other("fallback connect")))?;
                net::tune_stream(&dest);
                activity.touch();
                let relay = async {
                    if k.fallback.proxy_protocol {
                        let hdr = net::proxy_v2_header(peer, local);
                        write_pair_counted(&dest, &hdr, &first, |_| activity.touch()).await?;
                    } else {
                        write_all(&dest, &first).await?;
                    }
                    drop(first);
                    let (user, totals) = (tcp::Peer::Stranger, tcp::Totals::default());
                    tcp::relay(client, rx, tx, &dest, activity, user, &totals).await
                };
                let relayed = tokio::select! {
                    r = relay => r,
                    _ = activity.idle_expired(idle.min(Duration::from_secs(120))) => Err(io::ErrorKind::TimedOut.into()),
                };
                if relayed.is_err() {
                    net::set_linger_zero(&dest);
                }
                relayed
            };
            relay.await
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
fn http_date(t: SystemTime) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = crate::util::civil_from_days(days as i64);
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[(days % 7) as usize],
        MONTHS[month as usize - 1],
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests;
