//! Syntax rules for individual configuration values.
//!
//! These are pure predicates over one string: is this a UUID, a DNS name, a
//! `host:port` endpoint, a routing matcher, a 32-byte key. They own the rule
//! *and* the wording of the failure, so a message an operator learns to
//! recognise means the same thing wherever it appears. Attaching that failure
//! to a configuration path is the caller's job.
//!
//! Nothing here reads the file system, resolves a name, or opens a socket:
//! `check` must stay offline, and these rules are what makes that possible.

use std::net::IpAddr;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use zeroize::Zeroizing;

/// Length of every key the configuration accepts, in bytes.
pub(super) const KEY_BYTES: usize = 32;

/// Returns whether `value` is a canonical hyphenated UUID.
pub(super) fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// Returns whether `value` is a valid ASCII DNS name.
pub(super) fn is_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Returns whether `value` is a DNS name or an IP address literal.
pub(super) fn is_hostname_or_ip(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok() || is_hostname(value)
}

/// Returns whether `value` is a REALITY short ID.
///
/// Two to sixteen hexadecimal characters, an even number of them, because the
/// value is carried on the wire as bytes.
pub(super) fn is_short_id(value: &str) -> bool {
    (2..=16).contains(&value.len())
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Decodes a [`KEY_BYTES`]-byte key from URL-safe unpadded base64.
///
/// The decoded material is zeroed on drop. Returns `None` for anything that is
/// not exactly one key, without saying which way it was wrong: the caller
/// reports the rule, not the observation, so the message cannot leak the shape
/// of a secret.
pub(super) fn decode_key(value: &str) -> Option<Zeroizing<Vec<u8>>> {
    let decoded = Zeroizing::new(BASE64_URL_SAFE_NO_PAD.decode(value).ok()?);
    (decoded.len() == KEY_BYTES).then_some(decoded)
}

/// The rule a key must satisfy, for use in a diagnostic.
pub(super) const KEY_RULE: &str = "must be URL-safe unpadded base64 decoding to exactly 32 bytes";

/// Checks a `host:port` endpoint.
///
/// # Errors
///
/// Returns the rule that was broken.
pub(super) fn check_endpoint(value: &str) -> Result<(), &'static str> {
    if value.parse::<std::net::SocketAddr>().is_ok() {
        return Ok(());
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return Err("must be host:port");
    };
    if host.contains(':') {
        return Err("IPv6 addresses must use bracketed host:port syntax");
    }
    if !is_hostname_or_ip(host) {
        return Err("host must be a valid ASCII DNS name or IP address");
    }
    check_port(port)
}

/// Checks one port written as text.
///
/// # Errors
///
/// Returns the rule that was broken.
pub(super) fn check_port(value: &str) -> Result<(), &'static str> {
    value
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .map(|_| ())
        .ok_or("port must be between 1 and 65535")
}

#[cfg(test)]
mod tests {
    use super::{
        KEY_BYTES, check_endpoint, decode_key, is_hostname, is_hostname_or_ip, is_short_id, is_uuid,
    };
    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};

    #[test]
    fn uuids_must_be_canonical_and_hyphenated() {
        assert!(is_uuid("11111111-1111-4111-8111-111111111111"));
        assert!(is_uuid("AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"));
        assert!(!is_uuid("11111111111141118111111111111111"));
        assert!(!is_uuid("11111111-1111-4111-8111-11111111111"));
        assert!(!is_uuid("11111111-1111-4111-8111-11111111111g"));
        assert!(!is_uuid(""));
    }

    #[test]
    fn hostnames_follow_dns_label_rules() {
        assert!(is_hostname("www.example.com"));
        assert!(is_hostname("a"));
        assert!(is_hostname("xn--80ak6aa92e.com"));
        assert!(!is_hostname(""));
        assert!(!is_hostname("example..com"));
        assert!(!is_hostname("-example.com"));
        assert!(!is_hostname("example-.com"));
        assert!(!is_hostname(&"a".repeat(64)));
        assert!(!is_hostname("under_score.com"));
        assert!(is_hostname_or_ip("2001:db8::1"));
        assert!(is_hostname_or_ip("10.0.0.1"));
    }

    #[test]
    fn short_ids_are_even_length_hex_within_bounds() {
        assert!(is_short_id("ab"));
        assert!(is_short_id("0123456789abcdef"));
        assert!(!is_short_id("a"), "odd length");
        assert!(!is_short_id("abc"), "odd length");
        assert!(!is_short_id("0123456789abcdef0"), "too long");
        assert!(!is_short_id("gg"), "not hex");
        assert!(!is_short_id(""));
    }

    #[test]
    fn keys_decode_only_at_exactly_the_key_length() {
        let key = BASE64_URL_SAFE_NO_PAD.encode([7u8; KEY_BYTES]);
        let decoded = decode_key(&key).expect("a 32-byte key must decode");
        assert_eq!(decoded.len(), KEY_BYTES);

        assert!(decode_key(&BASE64_URL_SAFE_NO_PAD.encode([7u8; 31])).is_none());
        assert!(decode_key(&BASE64_URL_SAFE_NO_PAD.encode([7u8; 33])).is_none());
        assert!(decode_key("not base64!").is_none());
        assert!(decode_key("").is_none());
        assert!(
            decode_key(&base64::prelude::BASE64_STANDARD.encode([255u8; KEY_BYTES])).is_none(),
            "standard-alphabet base64 with padding is not the accepted encoding"
        );
    }

    #[test]
    fn endpoints_require_a_host_and_a_usable_port() {
        assert!(check_endpoint("www.example.com:443").is_ok());
        assert!(check_endpoint("10.0.0.1:443").is_ok());
        assert!(check_endpoint("[2001:db8::1]:443").is_ok());
        assert_eq!(check_endpoint("www.example.com"), Err("must be host:port"));
        assert_eq!(
            check_endpoint("2001:db8::1:443"),
            Err("IPv6 addresses must use bracketed host:port syntax")
        );
        assert!(check_endpoint("www.example.com:0").is_err());
        assert!(check_endpoint("www.example.com:70000").is_err());
        assert!(check_endpoint("-bad-.example.com:443").is_err());
    }

}
