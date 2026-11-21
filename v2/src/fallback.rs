//! OWNER: lead. Where kTLS-domain connections that are not VLESS go: the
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
use crate::session::stream::{Rx, Tx, write_all};
use crate::session::tcp;

#[allow(clippy::too_many_arguments)]
pub async fn serve(
    shared: &Shared,
    client: &TcpStream,
    mut rx: Rx<'_>,
    mut tx: Tx<'_>,
    first: Vec<u8>,
    alpn: Option<&[u8]>,
    peer: SocketAddr,
    local: SocketAddr,
    activity: &Activity,
) {
    let Some(k) = shared.config.ktls.as_ref() else { return };
    let upstream = if alpn == Some(b"h2") {
        k.fallback.h2c.as_ref()
    } else {
        k.fallback.http1.as_ref()
    };
    let idle = shared.config.idle_timeout;
    let result = match upstream {
        Some(addr) => {
            let r = async {
                let dest = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr.as_str()))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "fallback connect"))??;
                let _ = dest.set_nodelay(true);
                let mut head = Vec::with_capacity(first.len() + 28);
                if k.fallback.proxy_protocol {
                    head.extend_from_slice(&net::proxy_v2_header(peer, local));
                }
                head.extend_from_slice(&first);
                write_all(&dest, &head).await?;
                let r = tcp::relay(client, &mut rx, &mut tx, &dest, activity).await;
                if r.is_err() {
                    net::set_linger_zero(&dest);
                }
                r.map(|_| ())
            };
            tokio::select! {
                r = r => r,
                _ = activity.idle_expired(idle.min(Duration::from_secs(120))) => Err(io::ErrorKind::TimedOut.into()),
            }
        }
        None => {
            tokio::select! {
                r = builtin(&mut rx, &mut tx, first) => r,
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
/// Absurd method length. HTTP sets no limit, so this only rejects nonsense; the
/// token grammar is what decides. A 9-byte method like PROPPATCH is valid.
const MAX_METHOD: usize = 32;
/// Largest request body the decoy will drain.
const MAX_BODY: usize = 16 * 1024;

const NOT_FOUND_BODY: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";
const BAD_REQUEST_BODY: &str = "<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";

/// Whether the buffered bytes can no longer become a valid HTTP request line.
///
/// A head can arrive split across TLS records, so a short prefix is never
/// conclusive: `GET ` looks like "not uppercase" if you only test the first four
/// bytes, yet it starts the most common request. Only a complete, invalid method
/// token, or an over-long head, settles it.
fn not_http(buf: &[u8]) -> bool {
    let Some(space) = buf.iter().position(|b| *b == b' ') else {
        return false;
    };
    // `space == 0` is an empty method; otherwise the token must be a valid
    // HTTP method token (tchar), whatever its case or length.
    space == 0 || space > MAX_METHOD || !buf[..space].iter().all(|b| is_tchar(*b))
}

/// RFC 9110 token character.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// `Content-Length` of an HTTP/1 request head, when present and parseable.
fn content_length(head: &[u8]) -> Option<usize> {
    // Skip the request line; only header fields are interesting.
    let mut rest = &head[find(head, b"\r\n").map_or(head.len(), |i| i + 2)..];
    while !rest.is_empty() {
        let (line, next) = match find(rest, b"\r\n") {
            Some(i) => (&rest[..i], &rest[i + 2..]),
            None => (rest, &rest[rest.len()..]),
        };
        if let Some(colon) = find(line, b":") {
            if line[..colon].eq_ignore_ascii_case(b"content-length") {
                return std::str::from_utf8(&line[colon + 1..])
                    .ok()?
                    .trim()
                    .parse()
                    .ok();
            }
        }
        rest = next;
    }
    None
}

/// HTTP/1.1 only: every request gets nginx's default 404; anything that is
/// not HTTP gets its 400 and a close.
async fn builtin(rx: &mut Rx<'_>, tx: &mut Tx<'_>, first: Vec<u8>) -> io::Result<()> {
    let mut buf = first;
    // `end` of the head we already answered with 100 Continue, so a split body
    // does not get the interim status twice.
    let mut continue_for: Option<usize> = None;
    loop {
        while let Some(end) = find(&buf, b"\r\n\r\n") {
            // The head limit applies to the head; the body has its own.
            if end + 4 > MAX_HEAD {
                tx.write_chunk(&response("400 Bad Request", BAD_REQUEST_BODY, false))
                    .await?;
                return tx.close().await;
            }
            let head = &buf[..end];
            let line_end = find(head, b"\r\n").unwrap_or(head.len());
            let line = &head[..line_end];
            let well_formed = line.ends_with(b" HTTP/1.1") || line.ends_with(b" HTTP/1.0");
            if !well_formed || !line.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                tx.write_chunk(&response("400 Bad Request", BAD_REQUEST_BODY, false))
                    .await?;
                return tx.close().await;
            }
            // A chunked body cannot be skipped cheaply, so that connection ends
            // here. A fixed body must be consumed first: otherwise a keep-alive
            // POST's body would be parsed as the next request.
            let chunked = contains_ci(head, b"\r\ntransfer-encoding:");
            let body = if chunked { 0 } else { content_length(head).unwrap_or(0) };
            // A hostile Content-Length can exceed usize. Wrapping would make
            // `need` zero, so the same head would be re-parsed forever.
            let Some(need) = end.checked_add(4).and_then(|n| n.checked_add(body)) else {
                tx.write_chunk(&response("400 Bad Request", BAD_REQUEST_BODY, false))
                    .await?;
                return tx.close().await;
            };
            if body > MAX_BODY {
                tx.write_chunk(&response("400 Bad Request", BAD_REQUEST_BODY, false))
                    .await?;
                return tx.close().await;
            }
            if buf.len() < need {
                // Whole head is here, body is not. Clients using the HTTP/1.1
                // expectation mechanism will not send the body until they get a
                // status, so answer once before waiting.
                if continue_for != Some(end) && contains_ci(head, b"\r\nexpect: 100-continue") {
                    tx.write_chunk(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                    continue_for = Some(end);
                }
                break;
            }
            continue_for = None;
            let close = chunked || line.ends_with(b"HTTP/1.0") || contains_ci(head, b"\r\nconnection: close");
            let mut resp = response("404 Not Found", NOT_FOUND_BODY, !close);
            if line.starts_with(b"HEAD ") {
                let cut = find(&resp, b"\r\n\r\n").map_or(resp.len(), |i| i + 4);
                resp.truncate(cut);
            }
            tx.write_chunk(&resp).await?;
            if close {
                return tx.close().await;
            }
            buf.drain(..need);
        }
        // Only when no head terminator is buffered: then the buffer holds head
        // bytes alone, so the prefix heuristic and the head limit are both
        // meaningful. Recomputing rather than tracking a flag matters after a
        // drained request, where a pipelined invalid prefix must still 400.
        if find(&buf, b"\r\n\r\n").is_none() && (buf.len() > MAX_HEAD || not_http(&buf)) {
            tx.write_chunk(&response("400 Bad Request", BAD_REQUEST_BODY, false))
                .await?;
            return tx.close().await;
        }
        match rx.read_chunk().await? {
            Some(more) => buf.extend_from_slice(more),
            None => return tx.close().await,
        }
    }
}

fn response(status: &str, body: &str, keep_alive: bool) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nServer: nginx\r\nDate: {}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{body}",
        http_date(SystemTime::now()),
        body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    )
    .into_bytes()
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

    /// A head may arrive across several records; a short prefix is never
    /// conclusive. `GET ` must not be mistaken for garbage.
    #[test]
    fn a_split_request_line_is_not_rejected() {
        assert!(!not_http(b""));
        assert!(!not_http(b"G"));
        assert!(!not_http(b"GET"));
        assert!(!not_http(b"GET / HTTP/1.1\r\n"));
        assert!(!not_http(b"POST /x HTTP/1.1\r\nHost: a\r\n"));
    }

    #[test]
    fn a_conclusive_non_http_prefix_is_rejected() {
        // A long but well-formed token is a method, not garbage.
        assert!(!not_http(b"PROPPATCH "));
        assert!(!not_http(b"garbage "));
        assert!(not_http(b"P@ST /"));
        assert!(not_http(b" leading"));
        // An over-long run with no method terminator is not conclusive here;
        // `builtin` enforces MAX_HEAD on the buffer instead.
        assert!(!not_http(&vec![b'X'; MAX_HEAD + 1]));
    }

    #[test]
    fn content_length_is_parsed_and_a_hostile_value_is_bounded() {
        assert_eq!(
            content_length(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5"),
            Some(5)
        );
        assert_eq!(content_length(b"POST / HTTP/1.1\r\nHost: a"), None);
        // Parses, but far beyond anything the decoy will wait for; the caller
        // answers 400 instead of overflowing its wait computation.
        let huge = content_length(b"POST / HTTP/1.1\r\nContent-Length: 18446744073709551559");
        assert!(huge.is_some_and(|n| n > MAX_BODY));
    }
}
