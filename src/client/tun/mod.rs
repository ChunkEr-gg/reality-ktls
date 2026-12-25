//! The whole system through the client: a TUN device gets what apps send.
//!
//! The system's own TCP brings connections to a listener here, see [`nat`].
//! Datagrams go the same ways as those of the SOCKS5 proxy, and questions
//! about names are answered here, see [`names`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;

use super::around::Look;

mod device;
pub mod helper;
mod names;
mod nat;
mod network;
mod packet;
mod services;
mod takeover;

pub use names::is_placeholder;

/// The addresses of the device, and the ones next to them that the client
/// answers for: name lookups go there, and connections seem to come from there.
/// IPv4 is from a range that nobody uses (RFC 2544), as the placeholders are.
pub const OWN: [IpAddr; 2] = [IpAddr::V4(V4), IpAddr::V6(V6)];
pub const PEERS: [IpAddr; 2] = [IpAddr::V4(PEER_V4), IpAddr::V6(PEER_V6)];
const V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const PEER_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const V6: Ipv6Addr = Ipv6Addr::new(0xfd6e, 0x6f72, 0x7468, 0, 0, 0, 0, 1);
const PEER_V6: Ipv6Addr = Ipv6Addr::new(0xfd6e, 0x6f72, 0x7468, 0, 0, 0, 0, 2);

/// Whether an address belongs to the device or stands for a name.
pub fn is_own(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] == 198 && ip.octets()[1] & !1 == 18,
        IpAddr::V6(ip) => ip.segments()[..4] == V6.segments()[..4],
    }
}

/// A device to serve.
pub struct Setup {
    pub device: OwnedFd,
    pub name: String,
    /// Tells what the network is without the device.
    pub look: Look,
    /// Has the system send everything there. Called once that can be served.
    pub ready: Box<dyn FnOnce() -> Result<(), String> + Send>,
}
