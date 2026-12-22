use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::time::Instant;

use crate::config::split_host_port;
use crate::ktls::sol::KernelCaps;
use crate::util;

const SERVER_DNS_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
pub struct ClientOptions {
    pub kernel_tls: KernelCaps,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_connections: usize,
    pub xudp: bool,
    /// Most tunnels to keep open ahead of use; 0 turns that off.
    pub spare_tunnels: usize,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            kernel_tls: KernelCaps::NONE,
            connect_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(300),
            max_connections: 1024,
            xudp: false,
            spare_tunnels: 16,
        }
    }
}

struct ServerDns {
    addrs: Arc<[SocketAddr]>,
    expires: Instant,
}

pub struct Profile {
    pub host: String,
    pub port: u16,
    pub uuid: [u8; 16],
    pub transport: Transport,
    /// A single in-flight lookup serves all concurrent dials on a miss.
    server_dns: tokio::sync::Mutex<Option<ServerDns>>,
}

pub enum Transport {
    Reality {
        sni: String,
        public_key: [u8; 32],
        short_id: [u8; 8],
        vision: bool,
    },
    Tls {
        name: ServerName<'static>,
        config: Arc<rustls::ClientConfig>,
    },
}

/// A validated share link, independent of native TLS roots, DNS and sockets.
/// The desktop core owns its own transport and certificate store.
pub(super) struct ShareLink {
    pub host: String,
    pub port: u16,
    pub uuid: [u8; 16],
    pub name: ServerName<'static>,
    pub security: Security,
    // Keep editor input (including extension fields) without parsing it again.
    #[cfg(feature = "desktop")]
    pub query: BTreeMap<String, String>,
    #[cfg(feature = "desktop")]
    pub fragment: String,
    #[cfg(feature = "desktop")]
    pub uuid_text: String,
}

pub(super) enum Security {
    Reality {
        public_key: [u8; 32],
        short_id: Vec<u8>,
        vision: bool,
    },
    Tls {
        alpn: Vec<String>,
        pin: Option<[u8; 32]>,
    },
}

impl ShareLink {
    pub fn parse(link: &str, pin: Option<&str>) -> Result<Self, String> {
        let link = link.trim();
        if link.chars().any(char::is_whitespace) {
            return Err("expected one VLESS share link".into());
        }
        let link = link.strip_prefix("vless://").ok_or("expected a vless:// share link")?;
        let (link, _fragment) = link.split_once('#').unwrap_or((link, ""));
        let (authority, query) = link
            .split_once('?')
            .ok_or("VLESS link is missing its transport parameters")?;
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (uuid_text, authority) = authority.split_once('@').ok_or("VLESS link is missing its UUID")?;
        let uuid = util::parse_uuid(uuid_text).ok_or("invalid VLESS UUID")?;
        let (host, port) = split_host_port(authority).ok_or("VLESS link needs a server host and port")?;
        if port == 0
            || ServerName::try_from(host).is_err()
            || (authority.starts_with('[') && !matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_))))
        {
            return Err("invalid VLESS server address".into());
        }

        let mut params = BTreeMap::new();
        for (key, value) in form_urlencoded::parse(query.as_bytes()).into_owned() {
            if params.insert(key, value).is_some() {
                return Err("duplicate VLESS link parameter".into());
            }
        }
        let param = |name, default| params.get(name).map_or(default, String::as_str);
        if !matches!(param("type", "tcp"), "tcp" | "raw")
            || param("encryption", "none") != "none"
            || param("headerType", "none") != "none"
        {
            return Err("the VLESS link must use unencrypted VLESS over raw TCP".into());
        }
        let sni = params
            .get("sni")
            .map(String::as_str)
            .filter(|v| !v.is_empty())
            .unwrap_or(host);
        let name = ServerName::try_from(sni.to_owned()).map_err(|_| "invalid VLESS server name")?;
        if !matches!(name, ServerName::DnsName(_)) {
            return Err("this backend requires a DNS name for TLS SNI".into());
        }
        let flow = param("flow", "");
        let pin = pin.filter(|v| !v.is_empty()).or_else(|| {
            params
                .get("pinnedPeerCertSha256")
                .map(String::as_str)
                .filter(|v| !v.is_empty())
        });
        let security = match param("security", "") {
            "reality" => {
                if pin.is_some() {
                    return Err("use the REALITY public key to authenticate a REALITY link".into());
                }
                let vision = match flow {
                    "" => false,
                    "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => true,
                    _ => return Err("unsupported REALITY flow".into()),
                };
                let public_key: [u8; 32] = util::base64_decode(param("pbk", ""))
                    .and_then(|bytes| bytes.try_into().ok())
                    .filter(|key| *key != [0; 32])
                    .ok_or("invalid REALITY public key")?;
                let short_id = util::unhex(param("sid", ""))
                    .filter(|id| id.len() <= 8)
                    .ok_or("invalid REALITY short ID")?;
                Security::Reality {
                    public_key,
                    short_id,
                    vision,
                }
            }
            "tls" if flow.is_empty() => {
                let pin = pin
                    .map(|raw| {
                        util::unhex(raw)
                            .and_then(|bytes| bytes.try_into().ok())
                            .ok_or("TLS pin must be a 64-digit hexadecimal SHA-256 fingerprint")
                    })
                    .transpose()?;
                let mut alpn = Vec::new();
                let protocols = param("alpn", "");
                if !protocols.is_empty() {
                    for protocol in protocols.split(',') {
                        if protocol.is_empty() || protocol.len() > 255 {
                            return Err("invalid TLS ALPN".into());
                        }
                        alpn.push(protocol.to_owned());
                    }
                }
                Security::Tls { alpn, pin }
            }
            "tls" => return Err("the TLS server path requires an empty VLESS flow".into()),
            _ => return Err("VLESS link security must be reality or tls".into()),
        };
        #[cfg(feature = "desktop")]
        let query = {
            let mut query = params;
            // The editor has a separate field for the effective pin.
            query.remove("pinnedPeerCertSha256");
            query.insert("sni".into(), name.to_str().into_owned());
            query
        };
        Ok(Self {
            host: host.to_owned(),
            port,
            uuid,
            name,
            security,
            #[cfg(feature = "desktop")]
            query,
            #[cfg(feature = "desktop")]
            fragment: _fragment.to_owned(),
            #[cfg(feature = "desktop")]
            uuid_text: uuid_text.to_owned(),
        })
    }
}

impl Profile {
    pub fn parse(link: &str, pin: Option<&str>) -> Result<Self, String> {
        let parsed = ShareLink::parse(link, pin)?;
        let transport = match parsed.security {
            Security::Reality {
                public_key,
                short_id,
                vision,
            } => {
                let mut padded = [0; 8];
                padded[..short_id.len()].copy_from_slice(&short_id);
                Transport::Reality {
                    sni: parsed.name.to_str().into_owned(),
                    public_key,
                    short_id: padded,
                    vision,
                }
            }
            Security::Tls { alpn, pin } => Transport::Tls {
                name: parsed.name,
                config: tls_config(alpn, pin)?,
            },
        };
        Ok(Self {
            host: parsed.host,
            port: parsed.port,
            uuid: parsed.uuid,
            transport,
            server_dns: tokio::sync::Mutex::new(None),
        })
    }

    /// The shared address list also identifies the exact lookup a dial used.
    /// A fresh result can contain the same IPs as an expired one.
    pub(super) async fn resolve_server(&self, deadline: Instant) -> std::io::Result<(Arc<[SocketAddr]>, bool)> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Ok((Arc::from([SocketAddr::new(ip, self.port)]), false));
        }
        let timed_out = |_| std::io::Error::new(std::io::ErrorKind::TimedOut, "server DNS lookup timed out");
        let mut cache = tokio::time::timeout_at(deadline, self.server_dns.lock())
            .await
            .map_err(timed_out)?;
        if let Some(entry) = cache.as_ref()
            && entry.expires > Instant::now()
        {
            return Ok((Arc::clone(&entry.addrs), true));
        }
        let addrs: Arc<[SocketAddr]> =
            tokio::time::timeout_at(deadline, tokio::net::lookup_host((self.host.as_str(), self.port)))
                .await
                .map_err(timed_out)??
                .collect();
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "server DNS returned no addresses",
            ));
        }
        *cache = Some(ServerDns {
            addrs: Arc::clone(&addrs),
            expires: Instant::now() + SERVER_DNS_TTL,
        });
        Ok((addrs, false))
    }

    pub(super) fn invalidate_server_dns(&self, used: &Arc<[SocketAddr]>) {
        // The client runs on one LocalSet. Only a refresh of an already
        // expired or missing entry can hold this lock across a yield.
        if let Ok(mut cache) = self.server_dns.try_lock() {
            cache.take_if(|entry| Arc::ptr_eq(&entry.addrs, used));
        }
    }
}

/// Whether the CPU has instructions for AES-GCM.
pub(super) fn has_aes() -> bool {
    #[cfg(target_arch = "x86_64")]
    return is_x86_feature_detected!("aes") && is_x86_feature_detected!("pclmulqdq");
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("aes") && std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    false
}

/// Cipher suites in the order to ask for them, which most servers follow.
/// AES-128 is first, as in browsers: its handshake hashes with SHA-256, which
/// CPUs have instructions for, and SHA-384 costs both ends about 7% more.
/// Without AES instructions ChaCha20 is several times faster than either.
fn cipher_suites(aes: bool) -> Vec<rustls::SupportedCipherSuite> {
    use rustls::crypto::aws_lc_rs::cipher_suite;
    let mut suites = vec![
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    if !aes {
        suites.rotate_right(1);
    }
    suites
}

fn tls_config(alpn: Vec<String>, pin: Option<[u8; 32]>) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = rustls::crypto::CryptoProvider {
        cipher_suites: cipher_suites(has_aes()),
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let algorithms = provider.signature_verification_algorithms;
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?;
    let builder = if let Some(sha256) = pin {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCert { sha256, algorithms }))
    } else {
        let native = rustls_native_certs::load_native_certs();
        let mut store = rustls::RootCertStore::empty();
        store.add_parsable_certificates(native.certs);
        if store.is_empty() {
            return Err(format!("no trusted TLS roots found: {:?}", native.errors));
        }
        builder.with_root_certificates(store)
    };
    let mut config = builder.with_no_client_auth();
    config.enable_secret_extraction = true;
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = alpn.into_iter().map(String::into_bytes).collect();
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct PinnedCert {
    sha256: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if digest(&SHA256, leaf.as_ref()).as_ref() != self.sha256 {
            return Err(rustls::Error::General("server certificate pin mismatch".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, sig, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, sig, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::CipherSuite;

    #[test]
    fn the_cheapest_cipher_comes_first() {
        let names = |aes| cipher_suites(aes).iter().map(|s| s.suite()).collect::<Vec<_>>();
        let (aes128, aes256, chacha) = (
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        );
        assert_eq!(names(true), [aes128, aes256, chacha]);
        assert_eq!(names(false), [chacha, aes128, aes256]);
    }

    const AUTHORITY: &str = "vless://eeeeeeee-1111-4111-8111-111111111111@[::1]:443/";

    #[tokio::test]
    async fn concurrent_dials_share_a_lookup_and_late_errors_leave_its_replacement_intact() {
        let link = format!(
            "{}?security=tls&sni=server.test",
            AUTHORITY.replace("[::1]", "localhost")
        );
        let profile = Profile::parse(&link, Some(&"cd".repeat(32))).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (a, b) = tokio::try_join!(profile.resolve_server(deadline), profile.resolve_server(deadline)).unwrap();
        assert_ne!(a.1, b.1, "only one dial should have refreshed DNS");
        assert!(Arc::ptr_eq(&a.0, &b.0));
        profile.invalidate_server_dns(&a.0);
        let (replacement, cached) = profile.resolve_server(deadline).await.unwrap();
        assert!(!cached);
        assert!(!Arc::ptr_eq(&replacement, &a.0));
        profile.invalidate_server_dns(&b.0);
        let (current, cached) = profile.resolve_server(deadline).await.unwrap();
        assert!(cached);
        assert!(Arc::ptr_eq(&current, &replacement));
    }

    #[tokio::test]
    async fn literal_server_addresses_do_not_enter_the_dns_cache() {
        let profile = Profile::parse(
            &format!("{AUTHORITY}?security=tls&sni=server.test"),
            Some(&"cd".repeat(32)),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        for _ in 0..2 {
            let (addrs, cached) = profile.resolve_server(deadline).await.unwrap();
            assert!(!cached);
            assert_eq!(&*addrs, &["[::1]:443".parse::<SocketAddr>().unwrap()]);
        }
    }

    #[test]
    fn server_share_links_parse_without_runtime_tls_setup() {
        let input = r#"
[reality]
private_key = "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY"
covers = ["127.0.0.1:443"]
server_names = ["edge.example.org"]

[ktls]
domains = ["server.example.org"]
cert = "unused.pem"
key = "unused.key"

[[users]]
name = "alice"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
"#;
        let config = crate::config::parse(input, std::path::Path::new("/")).unwrap();
        let links = crate::share::links(
            &config,
            "alice",
            &crate::share::Opts {
                address: Some("[2001:db8::1]"),
                port: Some(8443),
                sni: None,
                format: "uri",
            },
        )
        .unwrap();
        assert_eq!(links.lines.len(), 2);
        for (path, link) in links.lines {
            let parsed = ShareLink::parse(&link, None).unwrap();
            assert_eq!(parsed.host, "2001:db8::1");
            assert_eq!(parsed.port, 8443);
            assert_eq!(parsed.uuid, config.users[0].uuid);
            match parsed.security {
                Security::Tls { pin: None, .. } => assert_eq!(path, "ktls"),
                Security::Reality { .. } => assert_eq!(path, "reality"),
                _ => panic!("unexpected transport"),
            }
        }
    }

    #[test]
    fn raw_links_reject_duplicates_and_incompatible_transport_parameters() {
        for query in [
            "security=tls&security=tls",
            "security=tls&%73ecurity=tls",
            "security=tls&flow=xtls-rprx-vision",
            "security=tls&type=ws",
            "security=tls&alpn=h2,,http/1.1",
            "security=tls&alpn=,h2",
            "security=tls&encryption=other",
            "security=reality&pbk=bad",
        ] {
            assert!(
                Profile::parse(&format!("{AUTHORITY}?sni=server.test&{query}"), Some(&"AB".repeat(32))).is_err(),
                "{query}"
            );
        }
        let link = format!("{AUTHORITY}?security=tls&sni=server.test&alpn={}", "a".repeat(256));
        assert!(Profile::parse(&link, Some(&"ab".repeat(32))).is_err());
    }

    #[test]
    fn explicit_tls_pin_takes_precedence_over_the_link_pin() {
        let link =
            format!("{AUTHORITY}?sni=server.test&security=tls&alpn=h2%2Chttp%2F1.1&pinnedPeerCertSha256=bad#Label");
        assert!(Profile::parse(&link, None).is_err());
        let profile = Profile::parse(&link, Some(&"CD".repeat(32))).unwrap();
        let Transport::Tls { name, config } = profile.transport else {
            panic!()
        };
        assert_eq!(name.to_str(), "server.test");
        assert_eq!(config.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn reality_preserves_vision_aliases_and_pads_short_ids_on_the_wire() {
        let key = util::base64url_encode(&[23; 32]);
        for (flow, expected) in [
            ("", false),
            ("xtls-rprx-vision", true),
            ("xtls-rprx-vision-udp443", true),
        ] {
            let link = format!("{AUTHORITY}?sni=server.test&security=reality&pbk={key}&flow={flow}&sid=FE01");
            let profile = Profile::parse(&link, None).unwrap();
            let Transport::Reality {
                sni,
                public_key,
                short_id,
                vision,
            } = profile.transport
            else {
                panic!()
            };
            assert_eq!(sni, "server.test");
            assert_eq!(public_key, [23; 32]);
            assert_eq!(short_id, [254, 1, 0, 0, 0, 0, 0, 0]);
            assert_eq!(vision, expected);
            assert!(Profile::parse(&link, Some(&"ab".repeat(32))).is_err());
        }
    }
}
