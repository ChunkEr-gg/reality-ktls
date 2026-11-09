//! The `ktls` listener: VLESS over ordinary TLS 1.3, flow none.
//!
//! The operator supplies the certificate. After a rustls handshake the record
//! layer moves into Linux kernel TLS when the kernel supports the negotiated
//! suite, and TCP sessions are then relayed with `splice(2)`. The mechanics
//! live in the `rr-ktls` crate. This module is the protocol side:
//!
//! - the VLESS request, decoded by the same decoder the REALITY listener uses;
//! - the user check (constant time over this listener's own users);
//! - the destination, dialed through the shared [`DirectOutbound`], so the dial
//!   barrier, descriptor budget, DNS resolver and `network.blockPrivate` are
//!   the same for both listener types;
//! - TCP, plain VLESS UDP (`0x02`), and Mux/XUDP for UDP, which is what stock
//!   Xray-core clients send for UDP to ports other than 53 and 443;
//! - the fallback: anything that is not a valid request for a known user is
//!   forwarded, bytes included, to the configured local web server.
//!
//! The global connection limit applies here too: the listener supervisor holds
//! one `Connection` admission permit for the life of every accepted socket,
//! whatever its listener type.

use std::{
    error::Error,
    fmt, io,
    net::SocketAddr,
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use rr_ktls::{
    Established, Support, TlsAcceptor,
    relay::RelayEnd,
    splice::Strategy,
    stream::ServerStream,
    udp,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::Instant,
};

use crate::{
    config::node::listener::ListenerConfig,
    io_activity::SESSION_IDLE_WINDOW,
    protocol::vless::{Addons, Command, DecodeError, Destination, UserId, decode_request_ref},
    runtime::{AdmissionDenied, AdmissionKind, ResourceGovernor},
    server::{
        connector::{DestinationConnectError, DestinationConnector},
        outbound::{DirectOutbound, OutboundConnectError},
        xudp::{
            XUDP_ASSOCIATION_IDLE, XUDP_FD_UNITS, XUDP_RECV_BUF, XudpDirectAssociation,
            XudpSessionError, drain_xudp_frames, process_xudp_global_map,
        },
    },
    transport::{UNITS_OUTBOUND_SOCKET, UNITS_SPLICE_DIRECTION},
};

/// Largest VLESS request header (version, UUID, addons, command, address).
const MAX_REQUEST_HEADER_SIZE: usize = 533;

/// The VLESS response header: version 0, no addons.
const RESPONSE: [u8; 2] = [0, 0];

static KERNEL_TLS_DISABLED: AtomicBool = AtomicBool::new(false);
static SUPPORT: OnceLock<Support> = OnceLock::new();

/// Keeps every ktls listener in userspace rustls (`run --no-ktls`).
///
/// Must be called before the first listener is compiled.
pub fn disable_kernel_tls() {
    KERNEL_TLS_DISABLED.store(true, Ordering::Relaxed);
}

/// What the kernel offers, probed once per process.
#[must_use]
pub fn kernel_tls_support() -> &'static Support {
    SUPPORT.get_or_init(|| {
        if KERNEL_TLS_DISABLED.load(Ordering::Relaxed) {
            Support {
                error: Some("disabled by --no-ktls".into()),
                ..Support::default()
            }
        } else {
            rr_ktls::probe()
        }
    })
}

/// A `ktls` listener could not be built from its configuration.
#[derive(Debug)]
pub enum KtlsConfigError {
    /// The certificate or key could not be loaded.
    Tls(rr_ktls::tls::TlsConfigError),
    /// A user id is not a UUID (validation was bypassed).
    InvalidUserId,
    /// A required field is missing (validation was bypassed).
    Missing(&'static str),
}

impl fmt::Display for KtlsConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => write!(formatter, "ktls listener: {error}"),
            Self::InvalidUserId => formatter.write_str("ktls listener: invalid user id"),
            Self::Missing(field) => write!(formatter, "ktls listener: `{field}` is required"),
        }
    }
}

impl Error for KtlsConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
            Self::InvalidUserId | Self::Missing(_) => None,
        }
    }
}

/// One compiled `ktls` listener.
pub struct KtlsHandler {
    acceptor: TlsAcceptor,
    support: &'static Support,
    users: Vec<UserId>,
    fallback: Option<String>,
    outbound: DirectOutbound,
    fallback_connector: DestinationConnector,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    alpn: Vec<String>,
    governor: ResourceGovernor,
}

impl fmt::Debug for KtlsHandler {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KtlsHandler")
            .field("users", &self.users.len())
            .field("fallback", &self.fallback)
            .field("alpn", &self.alpn)
            .finish_non_exhaustive()
    }
}

impl KtlsHandler {
    /// Loads the certificate and key and compiles one listener.
    ///
    /// # Errors
    ///
    /// Returns an error when the certificate or key cannot be loaded.
    pub fn from_listener(
        listener: &ListenerConfig,
        outbound: DirectOutbound,
        handshake_timeout: Duration,
        governor: ResourceGovernor,
    ) -> Result<Self, KtlsConfigError> {
        let cert = listener.cert.as_deref().ok_or(KtlsConfigError::Missing("cert"))?;
        let key = listener.key.as_deref().ok_or(KtlsConfigError::Missing("key"))?;
        let alpn = listener.ktls_alpn();
        let config = rr_ktls::tls::server_config(cert, key, &alpn).map_err(KtlsConfigError::Tls)?;
        let users = listener
            .users
            .as_deref()
            .ok_or(KtlsConfigError::Missing("users"))?
            .iter()
            .map(|user| {
                uuid::Uuid::parse_str(&user.id)
                    .map(|uuid| UserId::new(*uuid.as_bytes()))
                    .map_err(|_| KtlsConfigError::InvalidUserId)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let fallback_connector =
            DestinationConnector::new(outbound.connector().connect_timeout());
        Ok(Self {
            acceptor: TlsAcceptor::from(config),
            support: kernel_tls_support(),
            users,
            fallback: listener.fallback.clone(),
            outbound,
            fallback_connector,
            handshake_timeout,
            idle_timeout: SESSION_IDLE_WINDOW,
            alpn,
            governor,
        })
    }

    /// Whether certificate and key files load, for `doctor`.
    ///
    /// # Errors
    ///
    /// Returns the load error.
    pub fn check_files(cert: &Path, key: &Path, alpn: &[String]) -> Result<(), KtlsConfigError> {
        rr_ktls::tls::server_config(cert, key, alpn)
            .map(|_| ())
            .map_err(KtlsConfigError::Tls)
    }

    /// The kernel TLS support every ktls listener shares.
    #[must_use]
    pub const fn support(&self) -> &'static Support {
        self.support
    }

    /// Number of configured users.
    #[must_use]
    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    /// The configured fallback, if any.
    #[must_use]
    pub fn fallback(&self) -> Option<&str> {
        self.fallback.as_deref()
    }

    /// The ALPN protocols offered.
    #[must_use]
    pub fn alpn(&self) -> &[String] {
        &self.alpn
    }

    /// Serves one accepted socket to completion.
    ///
    /// # Errors
    ///
    /// Returns the handshake, request, outbound or relay failure. A rejected
    /// request that was forwarded to the fallback is not an error.
    pub async fn handle(&self, tcp: TcpStream) -> Result<KtlsSessionReport, KtlsSessionError> {
        // reality-ktls: the TLS handshake and request read share the REALITY
        // handshake pool, released once the request is decided.
        let handshake_permit = self
            .governor
            .try_acquire(AdmissionKind::Handshake)
            .map_err(KtlsSessionError::Admission)?;
        let (mut client, established) = tokio::time::timeout(
            self.handshake_timeout,
            rr_ktls::accept(&self.acceptor, self.support, tcp),
        )
        .await
        .map_err(|_| KtlsSessionError::HandshakeTimeout)?
        .map_err(KtlsSessionError::Handshake)?;

        let deadline = Instant::now() + self.handshake_timeout;
        let mut buffer = Vec::with_capacity(MAX_REQUEST_HEADER_SIZE);
        let request = loop {
            match decode_request_ref(&buffer) {
                Ok(decoded) => {
                    let consumed = buffer.len() - decoded.payload().len();
                    break Ok(ParsedRequest {
                        user_id: decoded.user_id(),
                        flow_none: addons_are_flow_none(decoded.addons()),
                        command: decoded.command(),
                        destination: decoded.destination().map(|d| d.into_owned()),
                        consumed,
                    });
                }
                Err(DecodeError::UnexpectedEnd { .. }) if buffer.len() < MAX_REQUEST_HEADER_SIZE => {}
                Err(_) => break Err(Rejection::Malformed),
            }
            // reality-ktls: refuse an unknown UUID as soon as its 16 bytes are
            // in, and hand a request that stalls or ends early to the fallback,
            // so a short probe sees the web server rather than a timed close.
            if let Some(id) = buffer.get(1..17).and_then(|id| <[u8; 16]>::try_from(id).ok())
                && !self.is_user(UserId::new(id))
            {
                break Err(Rejection::UnknownUser);
            }
            buffer.reserve(MAX_REQUEST_HEADER_SIZE);
            match tokio::time::timeout_at(deadline, client.read_buf(&mut buffer)).await {
                Ok(Ok(0)) | Err(_) => break Err(Rejection::Incomplete),
                Ok(Ok(_)) => {}
                Ok(Err(error)) => return Err(KtlsSessionError::Io(error)),
            }
        };

        let request = match request {
            Ok(request) if !self.is_user(request.user_id) => Err(Rejection::UnknownUser),
            Ok(request) if !request.flow_none => Err(Rejection::Flow),
            other => other,
        };
        drop(handshake_permit);
        let request = match request {
            Ok(request) => request,
            Err(rejection) => {
                return self.reject(client, buffer, established, rejection).await;
            }
        };

        let mut report = KtlsSessionReport::new(established);
        match request.command {
            Command::Tcp => {
                let destination = request.destination.ok_or(KtlsSessionError::MissingDestination)?;
                report.command = "tcp";
                self.serve_tcp(client, &buffer[request.consumed..], &destination, &mut report)
                    .await?;
            }
            Command::Udp => {
                let destination = request.destination.ok_or(KtlsSessionError::MissingDestination)?;
                report.command = "udp";
                let initial = buffer.split_off(request.consumed);
                drop(buffer);
                self.serve_udp(&mut client, &initial, &destination, &mut report)
                    .await?;
            }
            Command::Mux => {
                report.command = "xudp";
                let initial = buffer.split_off(request.consumed);
                drop(buffer);
                self.serve_xudp(&mut client, initial, request.user_id, &mut report)
                    .await?;
            }
            _ => {
                let _ = client.shutdown().await;
                return Err(KtlsSessionError::UnsupportedCommand);
            }
        }
        Ok(report)
    }

    fn is_user(&self, user_id: UserId) -> bool {
        // Compare against every user so timing does not reveal which matched.
        let mut found = subtle::Choice::from(0);
        for user in &self.users {
            found |= user.as_bytes().ct_eq(user_id.as_bytes());
        }
        found.into()
    }

    async fn serve_tcp(
        &self,
        mut client: ServerStream,
        payload: &[u8],
        destination: &Destination,
        report: &mut KtlsSessionReport,
    ) -> Result<(), KtlsSessionError> {
        let connection = match self.outbound.connect(destination).await {
            Ok(connection) => connection,
            Err(error) => {
                let _ = client.shutdown().await;
                return Err(KtlsSessionError::Outbound(error));
            }
        };
        // The descriptor permit rides the destination socket to the end.
        let (mut upstream, _permit) = connection.into_parts();
        client.write_all(&RESPONSE).await.map_err(KtlsSessionError::Io)?;
        client.flush().await.map_err(KtlsSessionError::Io)?;
        if !payload.is_empty() {
            upstream.write_all(payload).await.map_err(KtlsSessionError::Relay)?;
        }
        let end = match client {
            ServerStream::Ktls(stream) => {
                // The splice pipe holds two descriptors for the whole relay.
                // Without budget for them, relay in userspace instead.
                if let Some(_pipe) = self.outbound.fd_budget().try_acquire(UNITS_SPLICE_DIRECTION) {
                    report.relay = "splice";
                    rr_ktls::splice::copy(stream, upstream, self.idle_timeout, Strategy::Down).await
                } else {
                    report.relay = "copy";
                    let client = ServerStream::Ktls(stream);
                    rr_ktls::relay::copy(client, upstream, self.idle_timeout).await
                }
            }
            client => {
                report.relay = "copy";
                rr_ktls::relay::copy(client, upstream, self.idle_timeout).await
            }
        }
        .map_err(KtlsSessionError::Relay)?;
        if let RelayEnd::Done(up, down) = end {
            report.uplink_bytes = up.saturating_add(payload.len() as u64);
            report.downlink_bytes = down;
        }
        Ok(())
    }

    async fn serve_udp(
        &self,
        client: &mut ServerStream,
        initial: &[u8],
        destination: &Destination,
        report: &mut KtlsSessionReport,
    ) -> Result<(), KtlsSessionError> {
        let resolved =
            match super::vision::resolve_xudp_destination(self.outbound.connector(), destination)
                .await
            {
                Ok(resolved) => resolved,
                Err(error) => {
                    let _ = client.shutdown().await;
                    return Err(KtlsSessionError::Resolve(error));
                }
            };
        let address = crate::server::xudp::destination_to_socket_addr(&resolved)
            .map_err(KtlsSessionError::Xudp)?;
        let bind: SocketAddr = if address.is_ipv6() {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        };
        // reality-ktls: the UDP socket is charged to the descriptor budget.
        let _udp_permit = self
            .outbound
            .fd_budget()
            .try_acquire(XUDP_FD_UNITS)
            .ok_or(KtlsSessionError::Xudp(XudpSessionError::FdBudgetExhausted))?;
        let socket = UdpSocket::bind(bind).await.map_err(KtlsSessionError::Io)?;
        socket.connect(address).await.map_err(KtlsSessionError::Io)?;
        client.write_all(&RESPONSE).await.map_err(KtlsSessionError::Io)?;
        client.flush().await.map_err(KtlsSessionError::Io)?;
        let end = udp::relay(client, initial, &socket, XUDP_ASSOCIATION_IDLE)
            .await
            .map_err(KtlsSessionError::Relay)?;
        let (udp::End::Done(stats) | udp::End::Idle(stats)) = end;
        report.uplink_bytes = stats.up_bytes;
        report.downlink_bytes = stats.down_bytes;
        Ok(())
    }

    async fn serve_xudp(
        &self,
        client: &mut ServerStream,
        mut plaintext: Vec<u8>,
        user_id: UserId,
        report: &mut KtlsSessionReport,
    ) -> Result<(), KtlsSessionError> {
        let globals = process_xudp_global_map();
        let mut association = None::<XudpDirectAssociation<'_>>;
        // reality-ktls: up to two UDP sockets (IPv4 and IPv6), charged to the
        // descriptor budget for the whole session.
        let _udp_permit = self
            .outbound
            .fd_budget()
            .try_acquire(2 * XUDP_FD_UNITS)
            .ok_or(KtlsSessionError::Xudp(XudpSessionError::FdBudgetExhausted))?;
        let mut read_buffer = vec![0_u8; 64 * 1024];
        let deadline = Instant::now() + self.handshake_timeout;

        // Open the association on the first New frame. The response header is
        // sent only after the first destination is authorized and opened, so
        // a refused destination never shows the client a success.
        let opening: Result<(), KtlsSessionError> = async {
            loop {
                for packet in drain_xudp_frames(&mut plaintext).map_err(KtlsSessionError::Xudp)? {
                    let authorized = self.authorize(packet.destination.as_ref()).await?;
                    if association.is_none() {
                        let bind = authorized
                            .clone()
                            .ok_or(KtlsSessionError::Xudp(XudpSessionError::MissingNewDestination))?;
                        let opened = XudpDirectAssociation::open(
                            &bind,
                            packet.global_id,
                            *user_id.as_bytes(),
                            globals,
                            std::time::Instant::now(),
                            None,
                        )
                        .await
                        .map_err(KtlsSessionError::Xudp)?;
                        association = Some(opened);
                        client.write_all(&RESPONSE).await.map_err(KtlsSessionError::Io)?;
                        client.flush().await.map_err(KtlsSessionError::Io)?;
                    }
                    if let Some(open) = association.as_mut() {
                        open.handle_uplink_packet(
                            &packet,
                            authorized.as_ref(),
                            std::time::Instant::now(),
                        )
                        .await
                        .map_err(KtlsSessionError::Xudp)?;
                        report.uplink_bytes =
                            report.uplink_bytes.saturating_add(packet.payload.len() as u64);
                    }
                }
                if association.is_some() {
                    return Ok(());
                }
                let read = tokio::time::timeout_at(deadline, client.read(&mut read_buffer))
                    .await
                    .map_err(|_| KtlsSessionError::RequestTimeout)?
                    .map_err(KtlsSessionError::Io)?;
                if read == 0 {
                    return Err(KtlsSessionError::Io(io::ErrorKind::UnexpectedEof.into()));
                }
                plaintext.extend_from_slice(&read_buffer[..read]);
            }
        }
        .await;
        if let Err(error) = opening {
            if let Some(open) = association.take() {
                open.close(std::time::Instant::now());
            }
            let _ = client.shutdown().await;
            return Err(error);
        }
        let mut open = association.ok_or(KtlsSessionError::Xudp(
            XudpSessionError::MissingNewDestination,
        ))?;

        let mut datagram = vec![0_u8; XUDP_RECV_BUF];
        let mut frame = Vec::new();
        let idle = tokio::time::sleep(XUDP_ASSOCIATION_IDLE);
        tokio::pin!(idle);
        let outcome: Result<(), KtlsSessionError> = async {
            loop {
                tokio::select! {
                    read = client.read(&mut read_buffer) => {
                        let read = read.map_err(KtlsSessionError::Io)?;
                        if read == 0 {
                            return Ok(());
                        }
                        plaintext.extend_from_slice(&read_buffer[..read]);
                        for packet in drain_xudp_frames(&mut plaintext).map_err(KtlsSessionError::Xudp)? {
                            let authorized = self.authorize(packet.destination.as_ref()).await?;
                            open.handle_uplink_packet(&packet, authorized.as_ref(), std::time::Instant::now())
                                .await
                                .map_err(KtlsSessionError::Xudp)?;
                            report.uplink_bytes =
                                report.uplink_bytes.saturating_add(packet.payload.len() as u64);
                        }
                        idle.as_mut().reset(Instant::now() + XUDP_ASSOCIATION_IDLE);
                    }
                    received = open.recv_downlink_frame(&mut datagram, &mut frame, std::time::Instant::now()) => {
                        let payload = received.map_err(KtlsSessionError::Xudp)?;
                        // reality-ktls: a client that stops reading must not
                        // park this loop past the idle timer.
                        tokio::time::timeout(XUDP_ASSOCIATION_IDLE, async {
                            client.write_all(&frame).await?;
                            client.flush().await
                        })
                        .await
                        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                        .map_err(KtlsSessionError::Io)?;
                        report.downlink_bytes = report.downlink_bytes.saturating_add(payload as u64);
                        idle.as_mut().reset(Instant::now() + XUDP_ASSOCIATION_IDLE);
                    }
                    () = &mut idle => return Ok(()),
                }
            }
        }
        .await;
        open.close(std::time::Instant::now());
        let _ = client.shutdown().await;
        outcome
    }

    async fn authorize(
        &self,
        destination: Option<&Destination>,
    ) -> Result<Option<Destination>, KtlsSessionError> {
        match destination {
            Some(destination) => {
                super::vision::resolve_xudp_destination(self.outbound.connector(), destination)
                    .await
                    .map(Some)
                    .map_err(KtlsSessionError::Resolve)
            }
            None => Ok(None),
        }
    }

    /// Not a valid request for a known user: hand the connection, and every
    /// byte it sent, to the fallback web server. Without a fallback, close.
    async fn reject(
        &self,
        mut client: ServerStream,
        buffered: Vec<u8>,
        established: Established,
        rejection: Rejection,
    ) -> Result<KtlsSessionReport, KtlsSessionError> {
        let mut report = KtlsSessionReport::new(established);
        report.command = "fallback";
        report.rejection = Some(rejection.as_str());
        // Fallback connections share the REALITY cover's admission pool, and
        // the outbound socket is charged to the descriptor budget.
        let admitted = self.governor.try_acquire(AdmissionKind::Fallback).ok();
        let descriptor = self.outbound.fd_budget().try_acquire(UNITS_OUTBOUND_SOCKET);
        let (Some(fallback), Some(_admission), Some(_descriptor)) =
            (&self.fallback, admitted, descriptor)
        else {
            let _ = client.shutdown().await;
            return Ok(report);
        };
        let mut upstream = self
            .fallback_connector
            .connect_target(fallback)
            .await
            .map_err(KtlsSessionError::Fallback)?;
        upstream
            .write_all(&buffered)
            .await
            .map_err(KtlsSessionError::Relay)?;
        report.relay = "copy";
        match rr_ktls::relay::copy(client, upstream, self.idle_timeout).await {
            Ok(RelayEnd::Done(up, down)) => {
                report.uplink_bytes = up.saturating_add(buffered.len() as u64);
                report.downlink_bytes = down;
            }
            Ok(_) => {}
            // The web server answering a probe usually rejects the request
            // and hangs up while the client is still sending, and the client
            // often hangs up on a response it did not expect. Either is the
            // normal end of a fallback session, not a failure worth a warning.
            Err(error) if peer_hung_up(&error) => {}
            Err(error) => return Err(KtlsSessionError::Relay(error)),
        }
        Ok(report)
    }
}

/// Whether a relay error only says that one side closed the connection.
fn peer_hung_up(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

/// Empty addons, or addons whose flow is empty: anything else (Vision) is not
/// a request this listener serves.
fn addons_are_flow_none(addons: &[u8]) -> bool {
    addons.is_empty() || Addons::parse(addons).is_ok_and(|parsed| parsed.flow().is_none_or(str::is_empty))
}

struct ParsedRequest {
    user_id: UserId,
    flow_none: bool,
    command: Command,
    destination: Option<Destination>,
    consumed: usize,
}

#[derive(Debug)]
enum Rejection {
    Malformed,
    UnknownUser,
    Flow,
    Incomplete,
}

impl Rejection {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed_request",
            Self::UnknownUser => "unknown_user",
            Self::Flow => "unsupported_flow",
            Self::Incomplete => "incomplete_request",
        }
    }
}

/// What one ktls session did, for the closing log line.
#[derive(Clone, Debug)]
pub struct KtlsSessionReport {
    /// `ktls`, `rustls`, or `rustls-fallback`.
    pub mode: &'static str,
    /// The negotiated cipher suite.
    pub suite: &'static str,
    /// The negotiated ALPN protocol.
    pub alpn: String,
    /// Why kTLS was not used, if it was not.
    pub ktls_unavailable: Option<String>,
    /// `tcp`, `udp`, `xudp`, or `fallback`.
    pub command: &'static str,
    /// `splice` or `copy`; empty for UDP.
    pub relay: &'static str,
    /// Why the request went to the fallback.
    pub rejection: Option<&'static str>,
    /// Client to destination bytes.
    pub uplink_bytes: u64,
    /// Destination to client bytes.
    pub downlink_bytes: u64,
}

impl KtlsSessionReport {
    fn new(established: Established) -> Self {
        Self {
            mode: established.mode,
            suite: established.suite,
            alpn: established.alpn,
            ktls_unavailable: established.fallback_reason,
            command: "",
            relay: "",
            rejection: None,
            uplink_bytes: 0,
            downlink_bytes: 0,
        }
    }
}

/// Why a ktls session failed.
#[derive(Debug)]
pub enum KtlsSessionError {
    /// The handshake admission pool is full.
    Admission(AdmissionDenied),
    /// The TLS handshake did not finish in time.
    HandshakeTimeout,
    /// The TLS handshake (or the move into the kernel) failed.
    Handshake(io::Error),
    /// The VLESS request did not arrive in time.
    RequestTimeout,
    /// A TCP or UDP request without a destination.
    MissingDestination,
    /// A command other than TCP, UDP or Mux.
    UnsupportedCommand,
    /// Dialing the destination failed.
    Outbound(OutboundConnectError),
    /// Resolving or authorizing a UDP destination failed.
    Resolve(DestinationConnectError),
    /// The XUDP session failed.
    Xudp(XudpSessionError),
    /// The fallback web server could not be reached.
    Fallback(DestinationConnectError),
    /// Client-side I/O before the relay started.
    Io(io::Error),
    /// The relay failed.
    Relay(io::Error),
}

impl fmt::Display for KtlsSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(denied) => write!(formatter, "handshake admission denied: {denied}"),
            Self::HandshakeTimeout => formatter.write_str("TLS handshake timed out"),
            Self::Handshake(error) => write!(formatter, "TLS handshake failed: {error}"),
            Self::RequestTimeout => formatter.write_str("VLESS request timed out"),
            Self::MissingDestination => formatter.write_str("VLESS request has no destination"),
            Self::UnsupportedCommand => formatter.write_str("unsupported VLESS command"),
            Self::Outbound(error) => write!(formatter, "outbound connect failed: {error}"),
            Self::Resolve(error) => write!(formatter, "UDP destination refused: {error}"),
            Self::Xudp(error) => write!(formatter, "XUDP session failed: {error}"),
            Self::Fallback(error) => write!(formatter, "fallback connect failed: {error}"),
            Self::Io(error) => write!(formatter, "client I/O failed: {error}"),
            Self::Relay(error) => write!(formatter, "relay failed: {error}"),
        }
    }
}

impl Error for KtlsSessionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Handshake(error) | Self::Io(error) | Self::Relay(error) => Some(error),
            Self::Outbound(error) => Some(error),
            Self::Resolve(error) | Self::Fallback(error) => Some(error),
            Self::Xudp(error) => Some(error),
            Self::Admission(_)
            | Self::HandshakeTimeout
            | Self::RequestTimeout
            | Self::MissingDestination
            | Self::UnsupportedCommand => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{addons_are_flow_none, peer_hung_up};

    #[test]
    fn a_hang_up_ends_a_fallback_session_quietly() {
        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
        ] {
            assert!(peer_hung_up(&io::Error::from(kind)));
        }
        assert!(!peer_hung_up(&io::Error::from(io::ErrorKind::TimedOut)));
        assert!(!peer_hung_up(&io::Error::from(io::ErrorKind::InvalidData)));
    }

    #[test]
    fn only_an_empty_flow_is_served() {
        assert!(addons_are_flow_none(&[]));
        // Protobuf field 1 (flow), length 16, "xtls-rprx-vision".
        let mut vision = vec![0x0a, 16];
        vision.extend_from_slice(b"xtls-rprx-vision");
        assert!(!addons_are_flow_none(&vision));
        // An explicitly empty flow string.
        assert!(addons_are_flow_none(&[0x0a, 0]));
        // Garbage addons are refused.
        assert!(!addons_are_flow_none(&[0xff, 0xff, 0xff]));
    }
}
