//! Local HTTP/1.1 proxy (CONNECT tunneling + plain HTTP request forwarding)
//! sharing the same VLESS tunnel fast path as SOCKS5.

use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::rc::Rc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::profile::{ClientOptions, Profile};
use super::tunnel::{self, Job, TcpReply};
use crate::config::split_host_port;
use crate::session::vless::Address;

const MAX_HEAD: usize = 16 * 1024;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

enum ParsedRequest {
    Connect { dest: (Address, u16), initial: Vec<u8> },
    Forward { dest: (Address, u16), rewritten: Vec<u8> },
}

pub(super) async fn session(mut local: TcpStream, profile: Rc<Profile>, opts: ClientOptions) -> io::Result<()> {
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

async fn read_http_request(local: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<Option<ParsedRequest>> {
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
    let Some((_, after_scheme)) = target
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("http"))
    else {
        return Err(invalid("expected http:// URI"));
    };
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

    let mut content_length = None;
    let mut transfer_encoding = false;
    for (name, line) in headers {
        // The stream forwards body bytes unchanged. Dropping a framing
        // field here would give the recipient a different message length.
        let skip = is_hop_by_hop(name, &nominated);
        if name.eq_ignore_ascii_case("content-length") {
            let value = line[name.len() + 1..].trim_matches([' ', '\t']);
            if skip || transfer_encoding || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid("invalid Content-Length"));
            }
            let n = value.parse::<u64>().map_err(|_| invalid("invalid Content-Length"))?;
            if let Some(old) = content_length {
                if old != n {
                    return Err(invalid("conflicting Content-Length"));
                }
                continue;
            }
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if skip || content_length.is_some() {
                return Err(invalid("ambiguous Transfer-Encoding"));
            }
            transfer_encoding = true;
        } else if skip || name.eq_ignore_ascii_case("host") {
            continue;
        }
        rewritten.extend_from_slice(line.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    // The absolute URI determines both the tunnel destination and Host.
    rewritten.extend_from_slice(b"Host: ");
    rewritten.extend_from_slice(authority.as_bytes());
    rewritten.extend_from_slice(b"\r\n");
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

    async fn parse_raw(mut raw: &[u8]) -> io::Result<Option<ParsedRequest>> {
        read_http_request(&mut raw).await
    }

    #[tokio::test]
    async fn malformed_schemes_return_an_error_at_any_utf8_boundary() {
        for prefix in 0..8 {
            let request = format!("GET {}λ.invalid/ HTTP/1.1\r\n\r\n", "a".repeat(prefix));
            assert!(matches!(parse_raw(request.as_bytes()).await, Err(e) if e.kind() == io::ErrorKind::InvalidData));
        }
    }

    #[tokio::test]
    async fn forward_uses_the_uri_authority_and_keeps_the_body() {
        let req = b"POST http://[::1]:8181/upload HTTP/1.1\r\n\
            Host: stale.example\r\n\
            Content-Length: 4\r\n\r\n\xffxyz";
        let Some(ParsedRequest::Forward { dest, rewritten }) = parse_raw(req).await.unwrap() else {
            panic!("expected Forward");
        };
        assert_eq!(dest, (Address::V6(Ipv6Addr::LOCALHOST), 8181));
        assert_eq!(
            rewritten,
            b"POST /upload HTTP/1.1\r\nContent-Length: 4\r\nHost: [::1]:8181\r\nConnection: close\r\n\r\n\xffxyz"
        );
    }

    #[tokio::test]
    async fn forwarding_preserves_unambiguous_body_lengths() {
        let request = |headers: &str| format!("POST http://example.org HTTP/1.1\r\n{headers}\r\n\r\n");
        for fields in [
            "Content-Length: -1",
            "Content-Length: 2\r\nContent-Length: 3",
            "Content-Length: 2\r\nTransfer-Encoding: chunked",
            "Connection: content-length\r\nContent-Length: 4",
            "Connection: transfer-encoding\r\nTransfer-Encoding: chunked",
        ] {
            assert!(parse_raw(request(fields).as_bytes()).await.is_err(), "{fields}");
        }
        for fields in ["Content-Length: 0", "Transfer-Encoding: chunked"] {
            let Some(ParsedRequest::Forward { rewritten, .. }) = parse_raw(request(fields).as_bytes()).await.unwrap()
            else {
                panic!("expected Forward");
            };
            assert!(String::from_utf8(rewritten).unwrap().contains(fields));
        }
        let repeated = request("Content-Length: 0\r\ncontent-length: 0");
        let Some(ParsedRequest::Forward { rewritten, .. }) = parse_raw(repeated.as_bytes()).await.unwrap() else {
            panic!("expected Forward");
        };
        let head = String::from_utf8(rewritten).unwrap().to_ascii_lowercase();
        assert_eq!(head.matches("content-length:").count(), 1);
    }

    #[tokio::test]
    async fn connect_keeps_initial_bytes_and_bounds_only_the_header() {
        let mut req = b"CONNECT example.org:443 HTTP/1.1\r\nX-Fill: ".to_vec();
        req.resize(MAX_HEAD - 4, b'a');
        req.extend_from_slice(b"\r\n\r\n");
        let Some(ParsedRequest::Connect { dest, .. }) = parse_raw(&req).await.unwrap() else {
            panic!("expected CONNECT");
        };
        assert_eq!(dest, (Address::Domain("example.org".into()), 443));
        req.insert(MAX_HEAD - 4, b'a');
        assert!(parse_raw(&req).await.is_err());

        let req = b"CONNECT example.org:443 HTTP/1.1\r\n\r\n\x16\x03\x01\xff";
        let Some(ParsedRequest::Connect { initial, .. }) = parse_raw(req).await.unwrap() else {
            panic!("expected CONNECT");
        };
        assert_eq!(initial, [0x16, 3, 1, 0xff]);
    }

    #[tokio::test]
    async fn forward_strips_hop_by_hop_adds_close_and_rejects_smuggling() {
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
