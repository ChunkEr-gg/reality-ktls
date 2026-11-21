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

const NOT_FOUND_BODY: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";
const BAD_REQUEST_BODY: &str = "<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";

/// HTTP/1.1 only: every request gets nginx's default 404; anything that is
/// not HTTP gets its 400 and a close.
async fn builtin(rx: &mut Rx<'_>, tx: &mut Tx<'_>, first: Vec<u8>) -> io::Result<()> {
    let mut buf = first;
    loop {
        while let Some(end) = find(&buf, b"\r\n\r\n") {
            let head = &buf[..end];
            let line_end = find(head, b"\r\n").unwrap_or(head.len());
            let line = &head[..line_end];
            let well_formed = line.ends_with(b" HTTP/1.1") || line.ends_with(b" HTTP/1.0");
            if !well_formed || !line.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                tx.write_chunk(&response("400 Bad Request", BAD_REQUEST_BODY, false))
                    .await?;
                return tx.close().await;
            }
            let close = line.ends_with(b"HTTP/1.0") || contains_ci(head, b"\r\nconnection: close");
            let mut resp = response("404 Not Found", NOT_FOUND_BODY, !close);
            if line.starts_with(b"HEAD ") {
                let cut = find(&resp, b"\r\n\r\n").map_or(resp.len(), |i| i + 4);
                resp.truncate(cut);
            }
            tx.write_chunk(&resp).await?;
            if close {
                return tx.close().await;
            }
            buf.drain(..end + 4);
        }
        if buf.len() > 16 * 1024 || (buf.len() >= 4 && !buf[..4].iter().all(u8::is_ascii_uppercase)) {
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
}
