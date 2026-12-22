//! HTTP/1 request syntax shared by the local proxy and the monitor.
//! Each listener chooses its own size limit, routing and body handling.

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
