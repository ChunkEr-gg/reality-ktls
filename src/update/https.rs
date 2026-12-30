//! One HTTPS request at a time. It blocks, so it has a thread to itself.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::RootCertStore;
use rustls::pki_types::ServerName;

/// For one of several addresses of a host.
const CONNECT: Duration = Duration::from_secs(5);
/// A server that sends nothing for so long has gone.
const STALL: Duration = Duration::from_secs(20);
const PORT: u16 = 443;
const REDIRECTS: usize = 5;
/// For the status and the headers. GitHub sends about 5 KiB.
const HEAD: usize = 64 * 1024;

/// Connects to a host and a port until a point in time.
pub type Dial = Box<dyn Fn(&str, u16, Instant) -> io::Result<TcpStream> + Send + Sync>;

pub struct Client {
    config: Arc<rustls::ClientConfig>,
    dial: Dial,
}

#[derive(Debug, PartialEq)]
pub struct Answer {
    pub status: u16,
    /// Only with status 200.
    pub body: Vec<u8>,
}

enum Reply {
    Answer(Answer),
    Moved(String),
}

fn left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time"));
    }
    Ok(left)
}

fn broken(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("unexpected answer: {why}"))
}

fn resolve_by(host: &str, port: u16, deadline: Instant) -> io::Result<Vec<std::net::SocketAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    let wait = left(deadline)?;
    let target = (host.to_owned(), port);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("update-dns".into())
        .spawn(move || {
            let res = target.to_socket_addrs().map(Iterator::collect);
            let _ = tx.send(res);
        })
        .map_err(io::Error::other)?;
    match rx.recv_timeout(wait) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time"))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other("DNS lookup failed")),
    }
}

pub fn direct(host: &str, port: u16, deadline: Instant) -> io::Result<TcpStream> {
    let mut failed = io::Error::new(io::ErrorKind::NotFound, "the name has no address");
    for addr in resolve_by(host, port, deadline)? {
        match TcpStream::connect_timeout(&addr, left(deadline)?.min(CONNECT)) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => failed = e,
        }
    }
    Err(failed)
}

impl Client {
    pub fn new(roots: RootCertStore, dial: Dial) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the provider has suites for them")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Client {
            config: Arc::new(config),
            dial,
        }
    }

    /// Takes at most `most` bytes and `time`, over all redirects.
    pub fn get(&self, url: &str, accept: &str, most: usize, time: Duration) -> Result<Answer, String> {
        let deadline = Instant::now() + time;
        let mut url = url.to_owned();
        for _ in 0..=REDIRECTS {
            let (host, path) = split(&url).ok_or("the server points to an address that is not HTTPS")?;
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: reality-ktls\r\nAccept: {accept}\r\n\
                 Connection: close\r\n\r\n"
            );
            match self.ask(host, &request, most, deadline) {
                Ok(Reply::Answer(answer)) => return Ok(answer),
                Ok(Reply::Moved(to)) if to.starts_with('/') => url = format!("https://{host}{to}"),
                Ok(Reply::Moved(to)) => url = to,
                Err(e) => return Err(format!("{host}: {e}")),
            }
        }
        Err("too many redirects".into())
    }

    fn ask(&self, host: &str, request: &str, most: usize, deadline: Instant) -> io::Result<Reply> {
        let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
        let conn = rustls::ClientConnection::new(Arc::clone(&self.config), name).map_err(io::Error::other)?;
        let tcp = (self.dial)(host, PORT, deadline)?;
        let _ = tcp.set_nodelay(true);
        let mut tls = rustls::StreamOwned::new(conn, Timed { tcp, deadline });
        tls.write_all(request.as_bytes())?;
        tls.flush()?;
        reply(&mut BufReader::new(tls), most)
    }
}

/// The host and the path of an HTTPS address.
fn split(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = rest.split_at(rest.find('/')?);
    let named = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b));
    let plain = path.bytes().all(|b| b.is_ascii_graphic() && b != b'#');
    (named && plain).then_some((host, path))
}

/// Waits no longer than the request may take.
struct Timed {
    tcp: TcpStream,
    deadline: Instant,
}

impl Timed {
    fn wait(&self) -> io::Result<Option<Duration>> {
        Ok(Some(left(self.deadline)?.min(STALL)))
    }
}

/// A socket with a timeout reports it as one that would block.
fn timely<T>(result: io::Result<T>) -> io::Result<T> {
    result.map_err(|e| match e.kind() {
        io::ErrorKind::WouldBlock => io::Error::new(io::ErrorKind::TimedOut, "no answer in time"),
        _ => e,
    })
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(self.wait()?)?;
        timely(self.tcp.read(buf))
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.set_write_timeout(self.wait()?)?;
        timely(self.tcp.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A line without its end. `most` shrinks by what was read.
fn line(from: &mut impl BufRead, most: &mut usize) -> io::Result<String> {
    let mut line = Vec::new();
    let read = from.by_ref().take(*most as u64).read_until(b'\n', &mut line)?;
    *most -= read;
    let line = line
        .strip_suffix(b"\r\n")
        .ok_or_else(|| broken("a line does not end"))?;
    String::from_utf8(line.to_vec()).map_err(|_| broken("a line is not text"))
}

fn exactly(from: &mut impl BufRead, size: usize, body: &mut Vec<u8>) -> io::Result<()> {
    if from.by_ref().take(size as u64).read_to_end(body)? < size {
        return Err(broken("it ends early"));
    }
    Ok(())
}

fn reply(from: &mut impl BufRead, most: usize) -> io::Result<Reply> {
    let mut head = HEAD;
    let status = line(from, &mut head)?;
    let status = status
        .strip_prefix("HTTP/1.")
        .and_then(|rest| rest.split(' ').nth(1)?.parse::<u16>().ok())
        .ok_or_else(|| broken("no HTTP status"))?;
    let (mut length, mut chunked, mut location) = (None, false, None);
    loop {
        let field = line(from, &mut head)?;
        if field.is_empty() {
            break;
        }
        let name = crate::http1::header_name(field.as_bytes()).map_err(broken)?;
        let value = field[name.len() + 1..].trim();
        if name.eq_ignore_ascii_case("content-length") {
            let size: usize = value.parse().map_err(|_| broken("a length is no number"))?;
            if length.is_some_and(|length| length != size) {
                return Err(broken("two lengths"));
            }
            length = Some(size);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(broken("an unknown encoding"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("location") {
            location = Some(value.to_owned());
        }
    }
    if let (301 | 302 | 303 | 307 | 308, Some(to)) = (status, location) {
        return Ok(Reply::Moved(to));
    }
    let mut body = Vec::new();
    if status == 200 {
        let room = |size: usize, body: &Vec<u8>| {
            let fits = size <= most - body.len();
            fits.then_some(size).ok_or_else(|| broken("it is too large"))
        };
        if chunked {
            loop {
                let size = line(from, &mut head)?;
                let size = size.split(';').next().unwrap_or_default().trim();
                let size = usize::from_str_radix(size, 16).map_err(|_| broken("a chunk without a size"))?;
                if size == 0 {
                    break;
                }
                exactly(from, room(size, &body)?, &mut body)?;
                if !line(from, &mut head)?.is_empty() {
                    return Err(broken("a chunk is longer than its size"));
                }
                // Many small chunks are not a long head.
                head = HEAD;
            }
        } else {
            let size = length.ok_or_else(|| broken("no length"))?;
            exactly(from, room(size, &body)?, &mut body)?;
        }
    }
    Ok(Reply::Answer(Answer { status, body }))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::check_cover::tests::{CERT, KEY};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::net::{SocketAddr, TcpListener};

    const LONG: Duration = Duration::from_secs(20);

    fn certificate() -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap()
    }

    /// Serves what `answer` makes of the head of each request.
    pub fn serve(answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> SocketAddr {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate()], key)
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp.unwrap());
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if tls.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                if head.is_empty() {
                    continue;
                }
                let _ = tls.write_all(&answer(std::str::from_utf8(&head).unwrap()));
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        addr
    }

    /// Finds every host at `addr` and trusts the test server.
    pub fn client(addr: SocketAddr) -> Client {
        let mut roots = RootCertStore::empty();
        roots.add(certificate()).unwrap();
        Client::new(roots, Box::new(move |_, _, _| TcpStream::connect(addr)))
    }

    fn get(answer: &str) -> Result<Answer, String> {
        let answer = answer.as_bytes().to_vec();
        client(serve(move |_| answer.clone())).get("https://cover.test/", "*/*", 20, LONG)
    }

    fn ok(body: &str) -> Result<Answer, String> {
        Ok(Answer {
            status: 200,
            body: body.into(),
        })
    }

    #[test]
    fn a_request_names_the_host_and_gets_the_body() {
        let addr = serve(|head| {
            let mut lines = head.split("\r\n");
            assert_eq!(lines.next(), Some("GET /a/b?c=d HTTP/1.1"));
            let lines: Vec<_> = lines.collect();
            assert!(lines.contains(&"Host: cover.test"), "{head}");
            assert!(lines.contains(&"Accept: text/x"), "{head}");
            assert!(lines.contains(&"Connection: close"), "{head}");
            // GitHub refuses requests without one.
            assert!(lines.iter().any(|line| line.starts_with("User-Agent: ")), "{head}");
            b"HTTP/1.1 200 OK\r\ncontent-LENGTH: 5\r\nX: y\r\n\r\nhello".to_vec()
        });
        let answer = client(addr).get("https://cover.test/a/b?c=d", "text/x", 5, LONG);
        assert_eq!(answer, ok("hello"));
    }

    #[test]
    fn bodies_end_where_the_server_says() {
        assert_eq!(get("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), ok(""));
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            get(&format!(
                "{chunked}5\r\nhello\r\nA;x=y\r\n, world!!!\r\n0\r\nTrailer: z\r\n\r\n"
            )),
            ok("hello, world!!!")
        );
        for broken in [
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 4\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nno header\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Le",
            "SSH-2.0-x\r\n\r\n",
            "",
            &format!("{chunked}5\r\nhello\r\n"),
            &format!("{chunked}5\r\nhelloo\r\n0\r\n\r\n"),
            &format!("{chunked}x\r\n"),
            &format!("{chunked}ffffffffffffffff\r\nhello\r\n0\r\n\r\n"),
        ] {
            let result = get(broken);
            assert!(result.is_err(), "{broken:?}: {result:?}");
        }
    }

    #[test]
    fn nothing_grows_without_bound() {
        let long = "x".repeat(21);
        assert!(get(&format!("HTTP/1.1 200 OK\r\nContent-Length: 21\r\n\r\n{long}")).is_err());
        let chunk = "b\r\nhello world\r\n";
        let chunked = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}{chunk}0\r\n\r\n");
        assert!(get(&chunked).is_err());
        assert!(get(&format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(1 << 20))).is_err());
    }

    #[test]
    fn redirects_are_followed_only_over_https() {
        let moved =
            |to: &str| format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n").into_bytes();
        let addr = serve(move |head| match head.split(' ').nth(1).unwrap() {
            "/far" => moved("https://cover.test/path"),
            "/path" => moved("/end"),
            "/end" => b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nend".to_vec(),
            "/plain" => moved("http://cover.test/end"),
            "/other" => moved("https://other.test/end"),
            _ => moved("/loop"),
        });
        let client = client(addr);
        let get = |path| client.get(&format!("https://cover.test{path}"), "*/*", 20, LONG);
        assert_eq!(get("/far"), ok("end"));
        for path in ["/plain", "/loop"] {
            assert!(get(path).is_err(), "{path}");
        }
        // Each host has to prove who it is.
        assert!(get("/other").unwrap_err().contains("other.test"));
    }

    #[test]
    fn other_statuses_are_told_without_a_body() {
        let answer = get("HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nhello").unwrap();
        assert_eq!((answer.status, answer.body.len()), (404, 0));
    }

    #[test]
    fn unknown_certificates_and_silent_servers_fail() {
        let addr = serve(|_| Vec::new());
        let client = Client::new(
            RootCertStore::empty(),
            Box::new(move |_, _, _| TcpStream::connect(addr)),
        );
        assert!(client.get("https://cover.test/", "*/*", 20, LONG).is_err());

        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let started = Instant::now();
        let limit = Duration::from_millis(200);
        assert!(
            tests::client(addr)
                .get("https://cover.test/", "*/*", 20, limit)
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn addresses_are_taken_apart_strictly() {
        assert_eq!(split("https://a.b/c?d"), Some(("a.b", "/c?d")));
        for bad in [
            "http://a.b/",
            "https://",
            "https:///x",
            "https://u@a.b/",
            "https://a.b",
            "https://a.b:8443/",
            "https://a.b/ x",
            "https://a.b/\r\nX: y",
            "https://a.b?x",
            "https://a.b/#x",
            "a.b",
            "",
        ] {
            assert_eq!(split(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_host_is_dialled_at_its_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let soon = || Instant::now() + LONG;
        direct("127.0.0.1", port, soon()).unwrap();
        drop(listener);
        assert!(direct("127.0.0.1", port, soon()).is_err());
        assert_eq!(
            direct("127.0.0.1", port, Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
