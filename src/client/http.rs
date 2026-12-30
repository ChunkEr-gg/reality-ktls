//! Local HTTP/1.1 proxy (CONNECT tunneling + plain HTTP request forwarding)
//! sharing the same VLESS tunnel fast path as SOCKS5.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::LocalProxy;
use super::socks::host_name;
use super::tunnel::{self, TcpReply};
use crate::config::split_host_port;
use crate::http1::{Body, Chunked};
use crate::session::vless::{Address, Destination};

const MAX_HEAD: usize = 16 * 1024;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

/// Where a request goes, what to send there first, and how to tell the app.
type Request = (Destination, Vec<u8>, TcpReply);

pub(super) async fn session(mut local: TcpStream, peer: SocketAddr, proxy: &LocalProxy) -> io::Result<()> {
    let (dest, initial, reply) = match tokio::time::timeout(NEGOTIATION_TIMEOUT, read_http_request(&mut local)).await {
        Ok(Ok(Some(request))) => request,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
            let _ = local
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        Ok(Err(e)) if tunnel::hung_up(&e) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "HTTP proxy request timed out")),
    };
    proxy.connect(local, peer, initial, reply, dest).await
}

/// The fields between two hops that are so without being nominated.
const ALWAYS: [&str; 6] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "upgrade",
];

/// Most requests have at most a couple of Connection tokens. With many
/// tokens and fields, sort the borrowed tokens once to avoid a quadratic scan.
fn hop_by_hop(mut nominated: Vec<&str>, fields: usize) -> impl Fn(&str) -> bool {
    fn compare(a: &str, b: &str) -> std::cmp::Ordering {
        let lower = |c: u8| c.to_ascii_lowercase();
        a.len()
            .cmp(&b.len())
            .then_with(|| a.bytes().map(lower).cmp(b.bytes().map(lower)))
    }
    let sorted = nominated.len() >= 16 && fields >= 16;
    if sorted {
        nominated.sort_unstable_by(|a, b| compare(a, b));
    }
    let is_in = |list: &[&str], name: &str| list.iter().any(|n| name.eq_ignore_ascii_case(n));
    move |name| {
        is_in(&ALWAYS, name)
            || if sorted {
                nominated.binary_search_by(|n| compare(n, name)).is_ok()
            } else {
                is_in(&nominated, name)
            }
    }
}

async fn read_http_request(local: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<Option<Request>> {
    let invalid = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidData, msg);
    let mut buf = Vec::with_capacity(2048);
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
        if local.read_buf(&mut buf).await? == 0 {
            return Ok(None);
        }
    };
    let head = std::str::from_utf8(&buf[..head_end - 4]).map_err(|_| invalid("non-UTF8 HTTP header"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| invalid("empty HTTP request"))?;
    let (method, target, version) = crate::http1::request_line(request_line).map_err(invalid)?;

    // CONNECT terminates here. Validate every field but don't build a list
    // of fields to forward or collect Connection tokens.
    if method.eq_ignore_ascii_case("CONNECT") {
        for line in lines {
            crate::http1::header_name(line.as_bytes()).map_err(invalid)?;
        }
        let dest = parse_authority(target, None)?;
        return Ok(Some((dest, buf[head_end..].to_vec(), TcpReply::HttpConnect)));
    }

    // Connection may nominate a field that appeared earlier in the request.
    let mut headers: Vec<(&str, &str)> = Vec::new();
    let mut nominated = Vec::new();
    for line in lines {
        let name = crate::http1::header_name(line.as_bytes()).map_err(invalid)?;
        if name.eq_ignore_ascii_case("connection") {
            for token in line[name.len() + 1..].split(',') {
                let t = token.trim();
                if crate::http1::is_token(t) {
                    nominated.push(t);
                }
            }
        }
        headers.push((name, line));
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

    let mut rewritten = String::with_capacity(buf.len() + 32);
    rewritten.extend([method, " ", path_prefix, path_rest, " ", version, "\r\n"]);

    let mut content_length = None;
    let mut transfer_encoding = false;
    let is_hop_by_hop = hop_by_hop(nominated, headers.len());
    for (name, line) in headers {
        // The stream forwards body bytes unchanged. Dropping a framing
        // field here would give the recipient a different message length.
        let skip = is_hop_by_hop(name);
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
            // Without this at the end, nobody could tell where the body ends.
            let last = line[name.len() + 1..].rsplit(',').next().unwrap_or_default();
            if !last.trim().eq_ignore_ascii_case("chunked") {
                return Err(invalid("unsupported Transfer-Encoding"));
            }
            transfer_encoding = true;
        } else if skip || name.eq_ignore_ascii_case("host") {
            continue;
        }
        rewritten.extend([line, "\r\n"]);
    }
    // The absolute URI determines both the tunnel destination and Host.
    // Single-request tunnel: instruct the origin to close after the response so
    // the connection does not sit open until idle_timeout.
    rewritten.extend(["Host: ", authority, "\r\nConnection: close\r\n\r\n"]);
    let mut rewritten = rewritten.into_bytes();
    let mut body = if transfer_encoding {
        Body::Chunked(Chunked::up_to(u64::MAX))
    } else {
        Body::Fixed(content_length.unwrap_or(0))
    };
    // What came along is part of the body, or of another request.
    let mut buf = buf[head_end..].to_vec();
    loop {
        let malformed = |()| invalid("malformed request body");
        let (taken, ended) = body.take(&buf).map_err(malformed)?;
        rewritten.extend(buf.drain(..taken));
        if ended {
            body = Body::Fixed(0);
        }
        if ended || buf.is_empty() {
            return Ok(Some((dest, rewritten, TcpReply::HttpForward(body))));
        }
        // The rest of a line of a chunked body, which the app is writing.
        if local.read_buf(&mut buf).await? == 0 {
            return Ok(None);
        }
    }
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> io::Result<Destination> {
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
        Ok(ip) => ip.into(),
        Err(_) if host.len() > 255 => return Err(invalid()),
        Err(_) => Address::Domain(host_name(host.as_bytes()).ok_or_else(invalid)?.to_owned()),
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

    async fn parse_raw(mut raw: &[u8]) -> io::Result<Option<Request>> {
        read_http_request(&mut raw).await
    }

    /// Where a plain request goes, and what is left of it.
    async fn forwarded(raw: &[u8]) -> (Destination, Vec<u8>) {
        match parse_raw(raw).await.unwrap() {
            Some((dest, rewritten, TcpReply::HttpForward(_))) => (dest, rewritten),
            _ => panic!("expected a request to forward"),
        }
    }

    /// Where a CONNECT goes, and what came after it.
    async fn connected(mut raw: &[u8]) -> (Destination, Vec<u8>) {
        match read_http_request(&mut raw).await.unwrap() {
            Some((dest, mut initial, TcpReply::HttpConnect)) => {
                initial.extend_from_slice(raw);
                (dest, initial)
            }
            _ => panic!("expected CONNECT"),
        }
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
        let (dest, rewritten) = forwarded(req).await;
        assert_eq!(dest, (Address::V6(Ipv6Addr::LOCALHOST), 8181));
        assert_eq!(
            rewritten,
            b"POST /upload HTTP/1.1\r\nContent-Length: 4\r\nHost: [::1]:8181\r\nConnection: close\r\n\r\n\xffxyz"
        );
    }

    #[tokio::test]
    async fn what_comes_after_the_request_is_not_forwarded() {
        let next = "GET http://other.test/ HTTP/1.1\r\nCookie: secret\r\n\r\n";
        for (field, body) in [
            ("X: y", ""),
            ("Content-Length: 0", ""),
            ("Content-Length: 4", "body"),
            ("Transfer-Encoding: chunked", "4\r\nbody\r\n0\r\n\r\n"),
        ] {
            let request = format!("POST http://example.org/ HTTP/1.1\r\n{field}\r\n\r\n{body}{next}");
            let (_, rewritten) = forwarded(request.as_bytes()).await;
            let end = format!("\r\nConnection: close\r\n\r\n{body}");
            assert!(rewritten.ends_with(end.as_bytes()), "{field}");
        }
    }

    #[tokio::test]
    async fn long_connection_lists_filter_mixed_case_and_still_protect_framing() {
        let mut headers = String::from("POST http://example.org/ HTTP/1.1\r\n");
        for i in 0..80 {
            headers.push_str(&format!("X-Test-{i}: value\r\n"));
        }
        for start in [0, 40] {
            let tokens: Vec<_> = (start..start + 40)
                .step_by(2)
                .rev()
                .map(|i| format!("x-TeST-{i}"))
                .collect();
            headers.push_str(&format!("Connection: {}, X-TEST-0\r\n", tokens.join(", ")));
        }
        let req = format!("{headers}Content-Length: 0\r\n\r\n");
        let (_, rewritten) = forwarded(req.as_bytes()).await;
        let head = String::from_utf8(rewritten).unwrap();
        for i in 0..80 {
            assert_eq!(head.contains(&format!("X-Test-{i}: value\r\n")), i % 2 != 0);
        }
        assert!(head.contains("Content-Length: 0\r\n"));
        for (token, field) in [
            ("CONTENT-length", "Content-Length: 0"),
            ("TRANSFER-encoding", "Transfer-Encoding: chunked"),
        ] {
            let req = format!("{headers}{field}\r\nConnection: {token}\r\n\r\n");
            assert!(parse_raw(req.as_bytes()).await.is_err());
        }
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
            "Transfer-Encoding: gzip",
            "Transfer-Encoding: chunked, gzip",
            "Transfer-Encoding: chunked\r\n\r\nno size",
        ] {
            assert!(parse_raw(request(fields).as_bytes()).await.is_err(), "{fields}");
        }
        for fields in ["Content-Length: 0", "Transfer-Encoding: chunked"] {
            let (_, rewritten) = forwarded(request(fields).as_bytes()).await;
            assert!(String::from_utf8(rewritten).unwrap().contains(fields));
        }
        let repeated = request("Content-Length: 0\r\ncontent-length: 0");
        let (_, rewritten) = forwarded(repeated.as_bytes()).await;
        let head = String::from_utf8(rewritten).unwrap().to_ascii_lowercase();
        assert_eq!(head.matches("content-length:").count(), 1);
    }

    #[tokio::test]
    async fn connect_keeps_initial_bytes_and_bounds_only_the_header() {
        let mut req = b"CONNECT example.org:443 HTTP/1.1\r\nX-Fill: ".to_vec();
        req.resize(MAX_HEAD - 4, b'a');
        req.extend_from_slice(b"\r\n\r\n");
        let (dest, _) = connected(&req).await;
        assert_eq!(dest, (Address::Domain("example.org".into()), 443));
        req.insert(MAX_HEAD - 4, b'a');
        assert!(parse_raw(&req).await.is_err());

        let req = b"CONNECT example.org:443 HTTP/1.1\r\n\r\n\x16\x03\x01\xff";
        let (_, initial) = connected(req).await;
        assert_eq!(initial, [0x16, 3, 1, 0xff]);
    }

    #[tokio::test]
    async fn connect_validates_all_fields_across_buffer_growth_and_keeps_the_tunnel_bytes() {
        let mut head = b"CONNECT example.org:443 HTTP/1.1\r\nConnection: Other\r\nOther: ".to_vec();
        head.resize(2046, b'a');
        let mut invalid = head.clone();
        invalid.extend_from_slice(b"\r\nBad Field: value\r\n\r\n");
        assert!(parse_raw(&invalid).await.is_err());

        head.extend_from_slice(b"\r\n\r\n");
        let body = [0xff; 4096];
        head.extend_from_slice(&body);
        let (_, initial) = connected(&head).await;
        assert_eq!(initial, body);
    }

    #[tokio::test]
    async fn forward_strips_hop_by_hop_adds_close_and_rejects_smuggling() {
        // Case-insensitive scheme, query-only path, fragment stripped, hop-by-hop + Connection-nominated headers stripped, Connection: close added.
        let req = b"GET HTTP://example.com?a=1#frag HTTP/1.1\r\n\
            Host: example.com\r\n\
            X-Custom-Hop: secret\r\n\
            Connection: keep-alive, x-CUSTOM-hop\r\n\
            Proxy-Authorization: Basic Zm9v\r\n\
            Keep-Alive: timeout=5\r\n\
            X-Keep: ok\r\n\r\n";
        let (dest, rewritten) = forwarded(req).await;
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
