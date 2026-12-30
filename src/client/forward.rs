//! A plain HTTP request that the proxy passes on, and its answer.
//!
//! An app may use one connection to a proxy for all sites. What is behind it
//! goes to a single one, so nothing after the first request may get there, and
//! the app is told that the connection ends with the answer. A site is asked
//! for that too, but not every site cares.

use std::io;

use tokio::net::TcpStream;

use crate::http1::{Body, trim_cr};
use crate::session::io::PlainRead;
use crate::session::stream::{read_some, write_all};

/// Sends the rest of a request, then waits for the app to hang up. What else
/// it sends until then is for nobody.
pub async fn rest(
    app: &TcpStream,
    mut body: Body,
    mut send: impl AsyncFnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut waiting = 0;
    let (_, mut ended) = take(&mut body, &[])?;
    let mut buf = vec![0; if ended { 0 } else { 16 * 1024 }];
    while !ended {
        let n = read_some(app, &mut buf[waiting..]).await?;
        if n == 0 {
            // The site notices that something is missing.
            return send(&buf[..waiting]).await;
        }
        waiting += n;
        let taken;
        (taken, ended) = take(&mut body, &buf[..waiting])?;
        send(&buf[..taken]).await?;
        buf.copy_within(taken..waiting, 0);
        waiting -= taken;
    }
    buf = vec![0; 512];
    while read_some(app, &mut buf).await? > 0 {}
    Ok(())
}

fn take(body: &mut Body, data: &[u8]) -> io::Result<(usize, bool)> {
    let bad = |()| io::Error::new(io::ErrorKind::InvalidData, "the app sent a malformed request body");
    body.take(data).map_err(bad)
}

/// Passes on what comes from a site up to the end of the answer's head, `first`
/// being there already. Whether there can be more.
pub async fn head(
    site: &mut impl PlainRead,
    first: &[u8],
    app: &TcpStream,
    received: impl Fn(usize),
) -> io::Result<bool> {
    let mut head = Head::default();
    let (mut out, mut ended) = head.take(first);
    received(first.len());
    loop {
        write_all(app, &out).await?;
        if ended {
            return Ok(true);
        }
        let Some(data) = site.read_chunk().await? else {
            write_all(app, &head.held).await?;
            return Ok(false);
        };
        received(data.len());
        (out, ended) = head.take(data);
    }
}

/// The part of an answer that says whether the connection stays.
#[derive(Default)]
struct Head {
    held: Vec<u8>,
    /// Where the first line starts that has not come in full.
    line: usize,
}

impl Head {
    /// Longer than any app would take.
    const MAX: usize = 256 * 1024;
    const START: &[u8] = b"HTTP/1.";

    /// What can go to the app after `data`, and whether the head was in it.
    fn take(&mut self, data: &[u8]) -> (Vec<u8>, bool) {
        self.held.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            let start = self.held.len().min(Self::START.len());
            let known = self.held[..start] == Self::START[..start] && self.held.len() <= Self::MAX;
            if !known {
                // Something else, which the app may understand.
                out.append(&mut self.held);
                return (out, true);
            }
            let Some(end) = self.end() else {
                return (out, false);
            };
            self.line = 0;
            // "HTTP/1.1 100 Continue": the answer is yet to come.
            let interim = self.held.get(9) == Some(&b'1') && !self.held[9..].starts_with(b"101");
            if interim {
                out.extend(self.held.drain(..end));
                continue;
            }
            closing(&self.held[..end], &mut out);
            out.extend_from_slice(&self.held[end..]);
            self.held = Vec::new();
            return (out, true);
        }
    }

    /// Where the empty line ends that comes after the fields.
    fn end(&mut self) -> Option<usize> {
        while let Some(n) = self.held[self.line..].iter().position(|&b| b == b'\n') {
            let line = trim_cr(&self.held[self.line..self.line + n]);
            self.line += n + 1;
            if line.is_empty() {
                return Some(self.line);
            }
        }
        None
    }
}

/// Copies a head, but for what it says about the connection.
fn closing(head: &[u8], out: &mut Vec<u8>) {
    let mut skipped = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let text = trim_cr(&line[..line.len() - 1]);
        if text.is_empty() {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        // A line that starts with a space continues the last one.
        if !matches!(line[0], b' ' | b'\t') {
            let name = text.split(|&b| b == b':').next().unwrap_or_default();
            skipped = [&b"connection"[..], b"keep-alive", b"proxy-connection"]
                .iter()
                .any(|field| name.trim_ascii_end().eq_ignore_ascii_case(field));
        }
        if !skipped {
            out.extend_from_slice(line);
        }
    }
}

#[cfg(test)]
mod tests;
