use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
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
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            kernel_tls: KernelCaps::NONE,
            connect_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(300),
            max_connections: 1024,
            xudp: false,
        }
    }
}

pub struct Profile {
    pub host: String,
    pub port: u16,
    pub uuid: [u8; 16],
    pub transport: Transport,
    /// Cached resolved addresses for `host:port`, avoiding per-connection DNS.
    cached_addrs: RwLock<Option<(Vec<SocketAddr>, Instant)>>,
    /// Serializes DNS refreshes on cache miss/expiry so concurrent dials do not
    /// trigger a thundering herd of duplicate lookups.
    dns_lock: tokio::sync::Mutex<()>,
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

impl Profile {
    pub fn parse(link: &str, pin: Option<&str>) -> Result<Self, String> {
        let link = link.trim();
        if link.chars().any(char::is_whitespace) {
            return Err("expected one VLESS share link".into());
        }
        let link = link.strip_prefix("vless://").ok_or("expected a vless:// share link")?;
        let (authority, query) = link
            .split('#')
            .next()
            .and_then(|link| link.split_once('?'))
            .ok_or("VLESS link is missing its transport parameters")?;
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (uuid, authority) = authority.split_once('@').ok_or("VLESS link is missing its UUID")?;
        let uuid = util::parse_uuid(uuid).ok_or("invalid VLESS UUID")?;
        let (host, port) = split_host_port(authority).ok_or("VLESS link needs a server host and port")?;
        if port == 0
            || ServerName::try_from(host).is_err()
            || (authority.starts_with('[') && !matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_))))
        {
            return Err("invalid VLESS server address".into());
        }

        let mut params = HashMap::new();
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            if params.insert(key, value).is_some() {
                return Err("duplicate VLESS link parameter".into());
            }
        }
        let param = |name, default| params.get(name).map_or(default, |value| value.as_ref());
        if !matches!(param("type", "tcp"), "tcp" | "raw")
            || param("encryption", "none") != "none"
            || param("headerType", "none") != "none"
        {
            return Err("the VLESS link must use unencrypted VLESS over raw TCP".into());
        }
        let sni = params
            .get("sni")
            .map(|v| v.as_ref())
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
                .map(|v| v.as_ref())
                .filter(|v| !v.is_empty())
        });
        let transport = match param("security", "") {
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
                let id = util::unhex(param("sid", ""))
                    .filter(|id| id.len() <= 8)
                    .ok_or("invalid REALITY short ID")?;
                let mut short_id = [0; 8];
                short_id[..id.len()].copy_from_slice(&id);
                Transport::Reality {
                    sni: sni.to_owned(),
                    public_key,
                    short_id,
                    vision,
                }
            }
            "tls" if flow.is_empty() => Transport::Tls {
                name,
                config: tls_config(param("alpn", ""), pin)?,
            },
            "tls" => return Err("the TLS server path requires an empty VLESS flow".into()),
            _ => return Err("VLESS link security must be reality or tls".into()),
        };
        Ok(Self {
            host: host.to_owned(),
            port,
            uuid,
            transport,
            cached_addrs: RwLock::new(None),
            dns_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Resolves `self.host:self.port` using a short-lived cache, returning
    /// `(addrs, from_cache)`. IP literals bypass DNS completely.
    pub async fn resolve_server(&self, deadline: Instant) -> std::io::Result<(Vec<SocketAddr>, bool)> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Ok((vec![SocketAddr::new(ip, self.port)], false));
        }
        let now = Instant::now();
        if let Ok(guard) = self.cached_addrs.read()
            && let Some((addrs, expires)) = guard.as_ref()
            && *expires > now
            && !addrs.is_empty()
        {
            return Ok((addrs.clone(), true));
        }
        let _refresh = tokio::time::timeout_at(deadline, self.dns_lock.lock())
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "server DNS lookup timed out"))?;
        let now = Instant::now();
        if let Ok(guard) = self.cached_addrs.read()
            && let Some((addrs, expires)) = guard.as_ref()
            && *expires > now
            && !addrs.is_empty()
        {
            return Ok((addrs.clone(), true));
        }
        let resolved: Vec<SocketAddr> =
            tokio::time::timeout_at(deadline, tokio::net::lookup_host((self.host.as_str(), self.port)))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "server DNS lookup timed out"))??
                .collect();
        if resolved.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "server DNS returned no addresses",
            ));
        }
        if let Ok(mut guard) = self.cached_addrs.write() {
            *guard = Some((resolved.clone(), Instant::now() + SERVER_DNS_TTL));
        }
        Ok((resolved, false))
    }

    pub fn invalidate_server_dns(&self) {
        if let Ok(mut guard) = self.cached_addrs.write() {
            *guard = None;
        }
    }
}

fn tls_config(alpn: &str, pin: Option<&str>) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let algorithms = provider.signature_verification_algorithms;
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?;
    let builder = if let Some(pin) = pin {
        let sha256 = util::unhex(pin)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("TLS pin must be a 64-digit hexadecimal SHA-256 fingerprint")?;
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
    if !alpn.is_empty() {
        for protocol in alpn.split(',') {
            if protocol.is_empty() || protocol.len() > 255 {
                return Err("invalid TLS ALPN".into());
            }
            config.alpn_protocols.push(protocol.as_bytes().to_vec());
        }
    }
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
