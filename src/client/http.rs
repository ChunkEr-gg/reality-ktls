//! Local HTTP/1.1 proxy (CONNECT tunneling + plain HTTP request forwarding)
//! sharing the same VLESS tunnel fast path as SOCKS5.

use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::spawn_local;

use super::profile::{ClientOptions, Profile};
use super::socks::{Event, Reporter};
use super::tunnel::{self, Job, TcpReply};
use crate::config::split_host_port;
use crate::session::vless::Address;

const MAX_HEAD: usize = 16 * 1024;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn serve(
    profile: Rc<Profile>,
    opts: ClientOptions,
    listener: TcpListener,
    limit: Arc<Semaphore>,
    report: Reporter,
) -> io::Result<()> {
    loop {
        let (sock, _) = match listener.accept().await {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                report(Event::SessionError(format!("HTTP proxy accept: {e}")));
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let permit = Arc::clone(&limit).acquire_owned().await.map_err(io::Error::other)?;
        let profile = Rc::clone(&profile);
        let report = Rc::clone(&report);
        spawn_local(async move {
            let _permit = permit;
            if let Err(e) = session(sock, profile, opts).await {
                report(Event::SessionError(format!("HTTP proxy session: {e}")));
            }
        });
    }
}

enum ParsedRequest {
    Connect { dest: (Address, u16), initial: Vec<u8> },
    Forward { dest: (Address, u16), rewritten: Vec<u8> },
}

async fn session(mut local: TcpStream, profile: Rc<Profile>, opts: ClientOptions) -> io::Result<()> {
    crate::net::tune_stream(&local);
    let parsed = match tokio::time::timeout(NEGOTIATION_TIMEOUT, read_http_request(&mut local)).await {
        Ok(Ok(Some(req))) => req,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
            let _ = local
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "HTTP proxy request timed out")),
    };
    match parsed {
        ParsedRequest::Connect { dest, initial } => {
            tunnel::run(
                &profile,
                opts,
                Job::Tcp {
                    local,
                    initial,
                    reply: TcpReply::HttpConnect,
                },
                &dest,
            )
            .await
        }
        ParsedRequest::Forward { dest, rewritten } => {
            tunnel::run(
                &profile,
                opts,
                Job::Tcp {
                    local,
                    initial: rewritten,
                    reply: TcpReply::HttpForward,
                },
                &dest,
            )
            .await
        }
    }
}

/// RFC 9110 §5.6.2 HTTP token character (`tchar`).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_hop_by_hop(name: &str, nominated: &[String]) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("upgrade")
        || nominated.iter().any(|n| name.eq_ignore_ascii_case(n))
}

async fn read_http_request(local: &mut TcpStream) -> io::Result<Option<ParsedRequest>> {
    let invalid = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidData, msg);
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let mut scan_from = 0_usize;
    let head_end = loop {
        if let Some(pos) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = scan_from + pos + 4;
            if end > MAX_HEAD {
                return Err(invalid("HTTP header too large"));
            }
            break end;
        }
        if buf.len() >= MAX_HEAD {
            return Err(invalid("HTTP header too large"));
        }
        scan_from = buf.len().saturating_sub(3);
        let n = local.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end - 4]).map_err(|_| invalid("non-UTF8 HTTP header"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| invalid("empty HTTP request"))?;
    if request_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(invalid("invalid control byte in HTTP request line"));
    }
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or_else(|| invalid("missing HTTP method"))?;
    let target = parts.next().ok_or_else(|| invalid("missing HTTP target"))?;
    let version = parts.next().ok_or_else(|| invalid("missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(invalid("extra tokens in HTTP request line"));
    }
    if method.is_empty() || !method.bytes().all(is_tchar) {
        return Err(invalid("invalid HTTP method"));
    }
    if target.is_empty() || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(invalid("invalid HTTP request target"));
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(invalid("unsupported HTTP version"));
    }

    // Validate every header line for both CONNECT and Forward requests, and
    // gather any header names nominated in Connection headers.
    let mut headers: Vec<(&str, &str)> = Vec::new();
    let mut nominated: Vec<String> = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(|| invalid("malformed HTTP header"))?;
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(invalid("invalid HTTP header name"));
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(invalid("invalid HTTP header value"));
        }
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let t = token.trim();
                if !t.is_empty() && t.bytes().all(is_tchar) {
                    nominated.push(t.to_ascii_lowercase());
                }
            }
        }
        headers.push((name, line));
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let dest = parse_authority(target, None)?;
        return Ok(Some(ParsedRequest::Connect {
            dest,
            initial: buf[head_end..].to_vec(),
        }));
    }

    // Plain HTTP proxy request: `METHOD http://host[:port]/path HTTP/1.1`
    if target.len() < 7 || !target[..7].eq_ignore_ascii_case("http://") {
        return Err(invalid("expected http:// URI"));
    }
    let after_scheme = &target[7..];
    let without_frag = after_scheme.split('#').next().unwrap_or(after_scheme);
    let (authority, path_prefix, path_rest) = match without_frag.find(['/', '?']) {
        Some(idx) if without_frag.as_bytes()[idx] == b'?' => (&without_frag[..idx], "/", &without_frag[idx..]),
        Some(idx) => (&without_frag[..idx], "", &without_frag[idx..]),
        None => (without_frag, "/", ""),
    };
    if authority.contains('@') {
        return Err(invalid("userinfo not supported in HTTP proxy URI"));
    }
    let dest = parse_authority(authority, Some(80))?;

    let mut rewritten = Vec::with_capacity(buf.len() + 32);
    rewritten.extend_from_slice(method.as_bytes());
    rewritten.push(b' ');
    rewritten.extend_from_slice(path_prefix.as_bytes());
    rewritten.extend_from_slice(path_rest.as_bytes());
    rewritten.push(b' ');
    rewritten.extend_from_slice(version.as_bytes());
    rewritten.extend_from_slice(b"\r\n");

    let mut has_host = false;
    for (name, line) in headers {
        if is_hop_by_hop(name, &nominated) {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        rewritten.extend_from_slice(line.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    if !has_host {
        rewritten.extend_from_slice(b"Host: ");
        rewritten.extend_from_slice(authority.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    // Single-request tunnel: instruct the origin to close after the response so
    // the connection does not sit open until idle_timeout.
    rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
    rewritten.extend_from_slice(&buf[head_end..]);
    Ok(Some(ParsedRequest::Forward { dest, rewritten }))
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> io::Result<(Address, u16)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP proxy destination");
    let (host, port) = match split_host_port(authority) {
        Some((h, p)) => (h, p),
        None => {
            let port = default_port.ok_or_else(invalid)?;
            if let Some(rest) = authority.strip_prefix('[') {
                let inner = rest.strip_suffix(']').ok_or_else(invalid)?;
                inner.parse::<Ipv6Addr>().map_err(|_| invalid())?;
                (inner, port)
            } else {
                if authority.contains([':', '[', ']']) {
                    return Err(invalid());
                }
                (authority, port)
            }
        }
    };
    if host.is_empty() || port == 0 {
        return Err(invalid());
    }
    let addr = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Address::V4(ip),
        Ok(IpAddr::V6(ip)) => Address::V6(ip),
        Err(_) => {
            if host.len() > 255
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(invalid());
            }
            Address::Domain(host.to_owned())
        }
    };
    Ok((addr, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn authority_parses_v4_v6_and_domains() {
        assert_eq!(
            parse_authority("127.0.0.1:8080", None).unwrap(),
            (Address::V4(Ipv4Addr::LOCALHOST), 8080)
        );
        assert_eq!(
            parse_authority("[::1]:443", None).unwrap(),
            (Address::V6(Ipv6Addr::LOCALHOST), 443)
        );
        assert_eq!(
            parse_authority("example.com", Some(80)).unwrap(),
            (Address::Domain("example.com".into()), 80)
        );
        assert_eq!(
            parse_authority("[::1]", Some(80)).unwrap(),
            (Address::V6(Ipv6Addr::LOCALHOST), 80)
        );
        assert!(parse_authority("example.com", None).is_err());
        assert!(parse_authority("example.com:0", None).is_err());
        assert!(parse_authority("bad host:80", None).is_err());
        assert!(parse_authority("[127.0.0.1]", Some(80)).is_err());
        assert!(parse_authority("[example.com]", Some(80)).is_err());
        assert!(parse_authority("::1", Some(80)).is_err());
    }

    #[tokio::test]
    async fn forward_strips_hop_by_hop_adds_close_and_rejects_smuggling() {
        use tokio::io::AsyncWriteExt;

        async fn parse_raw(raw: &[u8]) -> io::Result<Option<ParsedRequest>> {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let data = raw.to_vec();
            let client = tokio::spawn(async move {
                let mut s = TcpStream::connect(addr).await.unwrap();
                s.write_all(&data).await.unwrap();
                s.shutdown().await.unwrap();
            });
            let (mut srv, _) = l.accept().await.unwrap();
            let res = read_http_request(&mut srv).await;
            client.await.unwrap();
            res
        }

        // Case-insensitive scheme, query-only path, fragment stripped, hop-by-hop + Connection-nominated headers stripped, Connection: close added.
        let req = b"GET HTTP://example.com?a=1#frag HTTP/1.1\r\n\
            Host: example.com\r\n\
            Connection: keep-alive, X-Custom-Hop\r\n\
            X-Custom-Hop: secret\r\n\
            Proxy-Authorization: Basic Zm9v\r\n\
            Keep-Alive: timeout=5\r\n\
            X-Keep: ok\r\n\r\n";
        let Some(ParsedRequest::Forward { dest, rewritten }) = parse_raw(req).await.unwrap() else {
            panic!("expected Forward");
        };
        assert_eq!(dest, (Address::Domain("example.com".into()), 80));
        let text = String::from_utf8(rewritten).unwrap();
        assert!(text.starts_with("GET /?a=1 HTTP/1.1\r\n"), "{text}");
        assert!(!text.contains("frag"), "{text}");
        assert!(!text.contains("X-Custom-Hop"), "{text}");
        assert!(!text.contains("Proxy-Authorization"), "{text}");
        assert!(!text.contains("Keep-Alive"), "{text}");
        assert!(text.contains("X-Keep: ok\r\n"), "{text}");
        assert!(text.ends_with("Connection: close\r\n\r\n"), "{text}");

        // Reject space before colon, extra request-line tokens, bare CR/LF, bad version.
        for bad in [
            &b"GET http://example.com/ HTTP/1.1\r\nBad Header: x\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1 extra\r\nHost: example.com\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.9\r\nHost: example.com\r\n\r\n"[..],
            &b"CONNECT example.com:443 HTTP/1.1\r\nMalformedHeader\r\n\r\n"[..],
            &b"GET http://user@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        ] {
            assert!(
                parse_raw(bad).await.is_err(),
                "should reject {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
