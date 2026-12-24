use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use super::hello::Browser;
use crate::check_cover::not_after;
use crate::config::split_host_port;
use crate::host::HostAddrs;
use crate::ktls::sol::KernelCaps;
use crate::util;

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

pub struct Profile {
    pub(super) addrs: HostAddrs,
    pub uuid: [u8; 16],
    pub transport: Transport,
}

pub enum Transport {
    Reality {
        browser: Browser,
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
pub(super) struct ShareLink {
    pub host: String,
    pub port: u16,
    pub uuid: [u8; 16],
    pub name: ServerName<'static>,
    pub security: Security,
    /// Every parameter as decoded, also those this client has no use for.
    #[cfg(feature = "tui")]
    pub query: BTreeMap<String, String>,
    /// The name of the link, still encoded.
    #[cfg(feature = "tui")]
    pub fragment: String,
}

pub(super) enum Security {
    Reality {
        /// None if the link leaves it open.
        browser: Option<Browser>,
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
                    browser: Browser::named(param("fp", "")),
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
        #[cfg(feature = "tui")]
        let query = {
            // The pin in force and the server name, however they were given.
            let mut query = params;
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
            #[cfg(feature = "tui")]
            query,
            #[cfg(feature = "tui")]
            fragment: _fragment.to_owned(),
        })
    }
}

impl Profile {
    pub fn parse(link: &str, pin: Option<&str>) -> Result<Self, String> {
        let parsed = ShareLink::parse(link, pin)?;
        let transport = match parsed.security {
            Security::Reality {
                browser,
                public_key,
                short_id,
                vision,
            } => {
                let mut padded = [0; 8];
                padded[..short_id.len()].copy_from_slice(&short_id);
                Transport::Reality {
                    browser: browser.unwrap_or_else(Browser::any),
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
            addrs: HostAddrs::new(&parsed.host, parsed.port),
            uuid: parsed.uuid,
            transport,
        })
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
    let provider = CryptoProvider {
        cipher_suites: cipher_suites(has_aes()),
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let algorithms = provider.signature_verification_algorithms;
    let provider = Arc::new(provider);
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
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
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider)
            .build()
            .map_err(|e| e.to_string())?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(KnownChain::new(verifier)))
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

/// Keeps the last certificate chain a verifier accepted and does not have it
/// verified again: checking the signatures of a public CA costs a client as
/// much as all the rest of a connection. The verifier's roots never change, so
/// the answer could only change by a certificate running out. That the server
/// holds the certificate's key is still checked for each connection.
#[derive(Debug)]
struct KnownChain {
    verifier: Arc<dyn ServerCertVerifier>,
    accepted: Mutex<Option<Accepted>>,
}

#[derive(Debug)]
struct Accepted {
    leaf: CertificateDer<'static>,
    intermediates: Vec<CertificateDer<'static>>,
    name: ServerName<'static>,
    /// When it was verified, and the last second all of it is valid.
    valid: RangeInclusive<u64>,
}

impl KnownChain {
    fn new(verifier: Arc<dyn ServerCertVerifier>) -> Self {
        KnownChain {
            verifier,
            accepted: Mutex::new(None),
        }
    }

    fn accepted(&self) -> MutexGuard<'_, Option<Accepted>> {
        self.accepted.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ServerCertVerifier for KnownChain {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let known = self.accepted().as_ref().is_some_and(|known| {
            known.valid.contains(&now.as_secs())
                && known.name == *name
                && known.leaf == *leaf
                && known.intermediates == intermediates
        });
        if known {
            return Ok(ServerCertVerified::assertion());
        }
        let verified = self.verifier.verify_server_cert(leaf, intermediates, name, ocsp, now)?;
        // `None` is the least: with one unreadable date nothing is kept.
        let end = std::iter::once(leaf)
            .chain(intermediates)
            .map(|cert| u64::try_from(not_after(cert)?).ok())
            .min()
            .flatten();
        if let Some(end) = end {
            *self.accepted() = Some(Accepted {
                leaf: leaf.clone().into_owned(),
                intermediates: intermediates.iter().map(|c| c.clone().into_owned()).collect(),
                name: name.to_owned(),
                valid: now.as_secs()..=end,
            });
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls12_signature(message, cert, sig)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls13_signature(message, cert, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::CipherSuite;
    use rustls::pki_types::pem::PemObject;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
                ..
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

    #[test]
    fn the_link_chooses_the_browser_to_look_like() {
        let key = util::base64url_encode(&[23; 32]);
        let browser = |fp: &str| {
            let link = format!("{AUTHORITY}?sni=server.test&security=reality&pbk={key}&sid=01{fp}");
            match Profile::parse(&link, None).unwrap().transport {
                Transport::Reality { browser, .. } => browser,
                Transport::Tls { .. } => panic!(),
            }
        };
        assert_eq!(browser(""), Browser::Chrome);
        assert_eq!(browser("&fp=chrome"), Browser::Chrome);
        assert_eq!(browser("&fp=firefox"), Browser::Firefox);
        assert_eq!(browser("&fp=safari"), Browser::Safari);
        // One of them for as long as the profile is in use.
        let seen: HashSet<_> = (0..200).map(|_| browser("&fp=random")).collect();
        assert_eq!(seen.len(), 3);
    }

    // CN=Root -> CN=Issuer -> server.test, and a second leaf that expires long
    // after its issuer.
    const ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIBdTCCARugAwIBAgIUOEcJ2UpAbohrlx3kM381tA08TskwCgYIKoZIzj0EAwIw
DzENMAsGA1UEAwwEUm9vdDAgFw0yNjEyMjMyMTM2NDlaGA8yMTI2MTEyOTIxMzY0
OVowDzENMAsGA1UEAwwEUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABL/+
azjN7pkMS+ooo1fcUHCMJAAe/QhTeTY5PMDXEq7Uca0vxN1Tjkt7lBj9c1PAmDrp
PlmrutxSoJEHKw88IYCjUzBRMB0GA1UdDgQWBBSrrImvBqIYVWudnZgBHemjB5gG
KjAfBgNVHSMEGDAWgBSrrImvBqIYVWudnZgBHemjB5gGKjAPBgNVHRMBAf8EBTAD
AQH/MAoGCCqGSM49BAMCA0gAMEUCIEWi6gHHPSBfRjr+Y8UhhtEh1g9A15gIlSto
lqxCUmWNAiEAnf9ZNLnFSteC4KsNmRC6k1NRq4RWJUltYVUds0yFoMo=
-----END CERTIFICATE-----";
    const ISSUER: &str = "-----BEGIN CERTIFICATE-----
MIIBYjCCAQigAwIBAgIBAjAKBggqhkjOPQQDAjAPMQ0wCwYDVQQDDARSb290MB4X
DTI2MTIyMzIxNDU0MFoXDTI3MDMyMzIxNDU0MFowETEPMA0GA1UEAwwGSXNzdWVy
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEArf9x5SyJzZ2o1uBmHtA5MHOVZ50
UyjOt781+/iBnHHSQamB/xrOk7CvTo1v3bghifWP1Jo5ZkrPFgcY/DYqQ6NTMFEw
DwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQU3naPNNIR7/0P4nMbm3C7atUohcQw
HwYDVR0jBBgwFoAUq6yJrwaiGFVrnZ2YAR3poweYBiowCgYIKoZIzj0EAwIDSAAw
RQIhAIp1k8cDMbzDcVQDBoKF3QzCo9jGmdPJVBxp8+6pSaxJAiBhE38EjLhTYIe4
TAMKMorf7oe1FSH6FMZotJ7OnHxLMw==
-----END CERTIFICATE-----";
    const LEAF: &str = "-----BEGIN CERTIFICATE-----
MIIBcDCCARagAwIBAgIBAzAKBggqhkjOPQQDAjARMQ8wDQYDVQQDDAZJc3N1ZXIw
HhcNMjYxMjIzMjE0NTQwWhcNMjcwMjIxMjE0NTQwWjAWMRQwEgYDVQQDDAtzZXJ2
ZXIudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPmEeikDHOEEHj5G1XpB
2+IPpAD2wMPBxGyH1VajK1GDNP965+QgsXgDR3ExSYVnb25SqYawGl0+hbdV//GV
FQajWjBYMBYGA1UdEQQPMA2CC3NlcnZlci50ZXN0MB0GA1UdDgQWBBQJu0YOaXkk
MVagfaDqVETEfQwDezAfBgNVHSMEGDAWgBTedo800hHv/Q/icxubcLtq1SiFxDAK
BggqhkjOPQQDAgNIADBFAiB8Me7+dzo9oLs9ui6BQz5SAwM6mXZLQOpcx0HAdgML
kwIhAM3fX4s9GDEgUeN+jIqiRQgbgrQt8Sc1YO140NEtygHD
-----END CERTIFICATE-----";
    const LONG_LEAF: &str = "-----BEGIN CERTIFICATE-----
MIIBcjCCARigAwIBAgIBBDAKBggqhkjOPQQDAjARMQ8wDQYDVQQDDAZJc3N1ZXIw
IBcNMjYxMjIzMjE0NTQwWhgPMjEyNjExMjkyMTQ1NDBaMBYxFDASBgNVBAMMC3Nl
cnZlci50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+YR6KQMc4QQePkbV
ekHb4g+kAPbAw8HEbIfVVqMrUYM0/3rn5CCxeANHcTFJhWdvblKphrAaXT6Ft1X/
8ZUVBqNaMFgwFgYDVR0RBA8wDYILc2VydmVyLnRlc3QwHQYDVR0OBBYEFAm7Rg5p
eSQxVqB9oOpURMR9DAN7MB8GA1UdIwQYMBaAFN52jzTSEe/9D+JzG5twu2rVKIXE
MAoGCCqGSM49BAMCA0gAMEUCICckjLOvnBGpNkXTzcazDz9QOcQZjwl6V2xQLwwZ
S+9eAiEAm+ytz0Au8uh2kcxJ6XedqTGbzf7rroi2edbGWr20sn0=
-----END CERTIFICATE-----";
    const LEAF_ENDS: u64 = 1_803_246_340;
    const ISSUER_ENDS: u64 = 1_805_838_340;

    /// Verifies like the client does without a pin, and counts how often.
    #[derive(Debug)]
    struct Counted(Arc<WebPkiServerVerifier>, AtomicUsize);

    impl ServerCertVerifier for Counted {
        fn verify_server_cert(
            &self,
            leaf: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            name: &ServerName<'_>,
            ocsp: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            self.1.fetch_add(1, Ordering::Relaxed);
            self.0.verify_server_cert(leaf, intermediates, name, ocsp, now)
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            sig: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.0.verify_tls12_signature(message, cert, sig)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            sig: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.0.verify_tls13_signature(message, cert, sig)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    /// Asks a `KnownChain` about chains; tells whether each was accepted and
    /// whether it had to be verified for that.
    fn chain_check() -> impl Fn(&[&str], &str, u64) -> (bool, bool) {
        let der = |pem: &str| CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der(ROOT)).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let real = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        let counted = Arc::new(Counted(real, AtomicUsize::new(0)));
        let known = KnownChain::new(Arc::clone(&counted) as Arc<dyn ServerCertVerifier>);
        move |chain, name, now| {
            let chain: Vec<_> = chain.iter().map(|pem| der(pem)).collect();
            let name = ServerName::try_from(name).unwrap();
            let now = UnixTime::since_unix_epoch(Duration::from_secs(now));
            let before = counted.1.load(Ordering::Relaxed);
            let accepted = known
                .verify_server_cert(&chain[0], &chain[1..], &name, &[], now)
                .is_ok();
            (accepted, counted.1.load(Ordering::Relaxed) > before)
        }
    }

    const ACCEPTED: (bool, bool) = (true, true);
    const KNOWN: (bool, bool) = (true, false);
    const REFUSED: (bool, bool) = (false, true);

    #[test]
    fn an_accepted_chain_is_known_until_a_certificate_in_it_expires() {
        for (leaf, ends) in [(LEAF, LEAF_ENDS), (LONG_LEAF, ISSUER_ENDS)] {
            let check = chain_check();
            assert_eq!(check(&[leaf, ISSUER], "server.test", ends - 86_400), ACCEPTED);
            assert_eq!(check(&[leaf, ISSUER], "server.test", ends - 1), KNOWN);
            assert_eq!(check(&[leaf, ISSUER], "server.test", ends), KNOWN);
            assert_eq!(check(&[leaf, ISSUER], "server.test", ends + 1), REFUSED);
        }
    }

    #[test]
    fn only_the_very_chain_that_was_accepted_is_known() {
        let check = chain_check();
        let now = LEAF_ENDS - 86_400;
        assert_eq!(check(&[LEAF, ISSUER], "server.test", LEAF_ENDS + 1), REFUSED);
        assert_eq!(
            check(&[LEAF, ISSUER], "server.test", now),
            ACCEPTED,
            "a refusal is not kept"
        );
        assert_eq!(check(&[LEAF, ISSUER], "other.test", now), REFUSED);
        assert_eq!(check(&[LEAF], "server.test", now), REFUSED);
        assert_eq!(check(&[LEAF, ROOT], "server.test", now), REFUSED);
        assert_eq!(check(&[ISSUER, ISSUER], "server.test", now), REFUSED);
        assert_eq!(
            check(&[LEAF, ISSUER], "server.test", now),
            KNOWN,
            "refusals change nothing"
        );
        // Set back, the clock may be before a certificate's first day.
        assert_eq!(check(&[LEAF, ISSUER], "server.test", now - 86_400 * 365), REFUSED);
        assert_eq!(
            check(&[LONG_LEAF, ISSUER], "server.test", now),
            ACCEPTED,
            "a renewed leaf"
        );
        assert_eq!(check(&[LONG_LEAF, ISSUER], "server.test", now), KNOWN);
    }
}
