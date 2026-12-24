//! The self-test: a small web request through the client and the server.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Answers everybody with nothing, close to wherever the server is.
pub const HOST: &str = "cp.cloudflare.com";
pub const PORT: u16 = 80;

const LIMIT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Report {
    /// Until the first answer, with everything that has to open before it.
    pub first: Duration,
    /// The best of the next ones, on the connection that is open by then.
    pub rtt: Option<Duration>,
}

/// Asks `host` through the SOCKS5 proxy at `socks`.
pub fn run(socks: SocketAddr, host: &str, port: u16) -> Result<Report, String> {
    let started = Instant::now();
    let deadline = started + LIMIT;
    let mut sock =
        TcpStream::connect_timeout(&socks, LIMIT).map_err(|e| format!("The local proxy does not answer: {e}"))?;
    let _ = sock.set_nodelay(true);
    let through = |e: io::Error| match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "No answer from the server.".to_string(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => {
            "The server could not be reached. The log (l) may say why.".to_string()
        }
        _ => format!("The connection through the server failed: {e}"),
    };
    connect(&mut sock, host, port, deadline).map_err(through)?;
    // The agent string is no secret, but there is no need to stand out.
    let request = format!("GET /generate_204 HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\n\r\n");
    let mut ask = || {
        sock.write_all(request.as_bytes())?;
        read_head(&mut sock, deadline)
    };
    let head = ask().map_err(through)?;
    let first = started.elapsed();
    if !head.starts_with(b"HTTP/1.") {
        return Err("The test got an unexpected answer.".into());
    }
    let mut rtt = None;
    for _ in 0..3 {
        let asked = Instant::now();
        if ask().is_err() {
            break;
        }
        rtt = Some(rtt.map_or(asked.elapsed(), |best: Duration| best.min(asked.elapsed())));
    }
    Ok(Report { first, rtt })
}

/// Connects to `host` through the SOCKS5 proxy at `socks`.
pub fn dial(socks: SocketAddr, host: &str, port: u16, deadline: Instant) -> io::Result<TcpStream> {
    let mut sock = TcpStream::connect_timeout(&socks, LIMIT)?;
    connect(&mut sock, host, port, deadline)?;
    Ok(sock)
}

fn connect(sock: &mut TcpStream, host: &str, port: u16, deadline: Instant) -> io::Result<()> {
    let refused = || io::Error::from(io::ErrorKind::ConnectionReset);
    sock.write_all(&[5, 1, 0])?;
    let mut method = [0; 2];
    read(sock, &mut method, deadline)?;
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    sock.write_all(&request)?;
    let mut reply = [0; 4];
    read(sock, &mut reply, deadline)?;
    if method != [5, 0] || reply[..2] != [5, 0] {
        return Err(refused());
    }
    let mut address = [0; 18];
    let len = if reply[3] == 4 { 18 } else { 6 };
    read(sock, &mut address[..len], deadline)
}

fn read(sock: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    sock.set_read_timeout(Some(left))?;
    sock.read_exact(buf)
}

/// The answer has no body, so its head is all of it.
fn read_head(sock: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 {
            return Err(io::Error::other("the answer is too long"));
        }
        let mut byte = [0];
        read(sock, &mut byte, deadline)?;
        head.push(byte[0]);
    }
    Ok(head)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Serves one connection: the same answer to each of `count` requests.
    pub fn answer(web: TcpListener, text: &'static str, count: usize) {
        std::thread::spawn(move || {
            let (mut sock, _) = web.accept().unwrap();
            for _ in 0..count {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if sock.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    request.push(byte[0]);
                }
                sock.write_all(text.as_bytes()).unwrap();
            }
        });
    }

    /// A proxy that says yes, then acts as the web server itself.
    fn proxy(reply: &'static [u8], text: &'static str, count: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut greeting = [0; 3];
            sock.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            sock.write_all(&[5, 0]).unwrap();
            let mut request = [0; 7 + 8];
            sock.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"\x05\x01\0\x03\x08web.test\0\x50");
            sock.write_all(reply).unwrap();
            for _ in 0..count {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if sock.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    request.push(byte[0]);
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with("GET /generate_204 HTTP/1.1\r\nHost: web.test\r\n"));
                sock.write_all(text.as_bytes()).unwrap();
            }
        });
        addr
    }

    const YES: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

    #[test]
    fn it_measures_the_first_answer_and_the_next_ones() {
        let report = run(proxy(YES, "HTTP/1.1 204 No Content\r\nA: b\r\n\r\n", 4), "web.test", 80).unwrap();
        assert!(report.rtt.is_some());
        // An IPv6 address in the reply is longer.
        let v6 = &[5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let report = run(proxy(v6, "HTTP/1.1 204 No Content\r\n\r\n", 1), "web.test", 80).unwrap();
        assert_eq!(report.rtt, None, "closed after the first answer");
    }

    #[test]
    fn failures_say_where_it_stopped() {
        let nobody = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        for (at, hint) in [
            (nobody, "local proxy"),
            (proxy(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0], "", 0), "server"),
            (proxy(YES, "", 0), "server"),
            (proxy(YES, "SSH-2.0-x\r\n\r\n", 1), "unexpected"),
        ] {
            let error = run(at, "web.test", 80).unwrap_err();
            assert!(error.contains(hint), "{error}");
        }
    }
}
