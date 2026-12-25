//! The whole system through the client: a TUN device gets what apps send.
//!
//! The system's own TCP brings connections to a listener here, see [`nat`].
//! Datagrams go the same ways as those of the SOCKS5 proxy, and questions
//! about names are answered here, see [`names`].

mod names;
mod nat;
mod packet;
