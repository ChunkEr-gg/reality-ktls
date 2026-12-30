//! The resolver that the device seems to have.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::PEERS;
use crate::client::around::{self, PUBLIC};
use crate::client::socks::Destination;

pub const DNS: u16 = 53;
/// How many questions wait for the resolvers of the network at a time.
pub const MAX_QUESTIONS: usize = 64;
/// How long an app waits for the answer to a question, more or less.
pub const PATIENCE: Duration = Duration::from_secs(5);
/// How long a resolver has until the next one is asked, too.
const NEXT_RESOLVER: Duration = Duration::from_secs(1);

pub fn is_resolver(site: SocketAddr) -> bool {
    PEERS.contains(&site.ip()) && site.port() == DNS
}

/// The resolver for what only the server should ask.
pub fn public() -> Destination {
    (PUBLIC.ip().into(), PUBLIC.port())
}

/// Asks the resolvers of the network what an app wants to know. If they cannot
/// be asked and a public one knows as well, that one is.
pub async fn ask_network(question: Vec<u8>, is_public: bool) -> io::Result<Vec<u8>> {
    let around = around::current().ok_or(io::ErrorKind::NetworkDown)?;
    let servers = around.outside().network.servers.clone();
    let question: Arc<[u8]> = question.into();
    let ask = |server: SocketAddr| {
        let question = Arc::clone(&question);
        async move {
            let socket = crate::dns::send(server, &question).await?;
            let mut answer = vec![0; 1 << 16];
            loop {
                let n = socket.recv(&mut answer).await?;
                // They have the same number.
                if n >= 12 && answer[..2] == question[..2] {
                    answer.truncate(n);
                    return Ok(answer);
                }
            }
        }
    };
    let deadline = tokio::time::Instant::now() + PATIENCE;
    match crate::net::race_addresses(&servers, deadline, NEXT_RESOLVER, ask).await {
        Err(e) if is_public && e.kind() == io::ErrorKind::HostUnreachable => {
            crate::net::race_addresses(&[PUBLIC], deadline, NEXT_RESOLVER, ask).await
        }
        answer => answer,
    }
}
