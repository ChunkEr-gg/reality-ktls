use super::*;

#[test]
fn http_date_known_value() {
    let t = UNIX_EPOCH + Duration::from_secs(784_111_777);
    assert_eq!(http_date(t), "Sun, 06 Nov 1994 08:49:37 GMT");
}

/// (status, keep-alive) for a complete answer.
fn verdict(buf: &[u8]) -> Option<(Status, bool)> {
    parse_head(buf).map(|a| (a.status, a.keep_alive))
}

/// Each row is what nginx 1.24 sent for that input (a default server
/// whose root is missing), probed on a real instance.
#[test]
fn heads_get_the_status_nginx_sends() {
    use Status::*;
    let host = |s: &str| format!("{s}\r\nHost: a\r\n\r\n").into_bytes();
    type Row = (Vec<u8>, Option<(Status, bool)>);
    let rows: Vec<Row> = vec![
        // Method bytes outside [A-Z_-] are rejected at once, space or not.
        (host("get / HTTP/1.1"), Some((BadRequest, false))),
        (b"\x16\x03\x01\x02".to_vec(), Some((BadRequest, false))),
        (b"P@ST / HTTP/1.1\r\n".to_vec(), Some((BadRequest, false))),
        (host("G3T / HTTP/1.1"), Some((BadRequest, false))),
        (b" GET / HTTP/1.1\r\n".to_vec(), Some((BadRequest, false))),
        // A valid prefix is never conclusive.
        (b"".to_vec(), None),
        (b"\r\n".to_vec(), None),
        (b"GET".to_vec(), None),
        (b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(), None),
        // Methods the static handler does not serve.
        (host("G_T-X / HTTP/1.1"), Some((NotAllowed, true))),
        (host("PUT /x HTTP/1.1"), Some((NotAllowed, true))),
        (host("PROPPATCH / HTTP/1.1"), Some((NotAllowed, true))),
        (
            host(&format!("{} / HTTP/1.1", "A".repeat(42))),
            Some((NotAllowed, true)),
        ),
        (host("POST / HTTP/1.1"), Some((NotFound, true))),
        (host("HEAD / HTTP/1.1"), Some((NotFound, true))),
        // Request line.
        (
            b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec(),
            Some((NotFound, true)),
        ),
        (host("GET  / HTTP/1.1"), Some((NotFound, true))),
        (b"GET / HTTP/1.1\nHost: a\n\n".to_vec(), Some((NotFound, true))),
        (b"GET / HTTP/2.0\r\n".to_vec(), Some((BadVersion, false))),
        (host("GET / HTTP/1.2"), Some((NotFound, true))),
        (b"GET / HTTP/0.9\r\n\r\n".to_vec(), Some((BadRequest, false))),
        (b"GET / FOO/1.1\r\n".to_vec(), Some((BadRequest, false))),
        (host("GET /\x01 HTTP/1.1"), Some((BadRequest, false))),
        (host("GET /\x7f HTTP/1.1"), Some((BadRequest, false))),
        (host("GET /\u{ff} HTTP/1.1"), Some((NotFound, true))),
        // Versions and connection handling.
        (b"GET / HTTP/1.1\r\n\r\n".to_vec(), Some((BadRequest, false))),
        (b"GET / HTTP/1.0\r\n\r\n".to_vec(), Some((NotFound, false))),
        (
            b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n".to_vec(),
            Some((NotFound, true)),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n".to_vec(),
            Some((NotFound, false)),
        ),
        // Header lines: decided when the line ends, not the head.
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nbad line\r\n".to_vec(),
            Some((BadRequest, false)),
        ),
        (b"GET / HTTP/1.1\r\nHost: a\r\nbad\r\n".to_vec(), None),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\n Folded: x\r\n\r\n".to_vec(),
            Some((BadRequest, false)),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX Y: z\r\n\r\n".to_vec(),
            Some((BadRequest, false)),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\n: novalue\r\n\r\n".to_vec(),
            Some((BadRequest, false)),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX@Y: z\r\n\r\n".to_vec(),
            Some((NotFound, true)),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x00b\r\n\r\n".to_vec(),
            Some((BadRequest, false)),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX:\x01\r\n\r\n".to_vec(),
            Some((NotFound, true)),
        ),
        // Bodies.
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n".to_vec(),
            Some((NotFound, true)),
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1048576\r\n\r\n".to_vec(),
            Some((NotFound, true)),
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n".to_vec(),
            Some((TooLarge, false)),
        ),
        (
            b"HEAD / HTTP/1.1\r\nHost: a\r\nContent-Length: 2000000\r\n\r\n".to_vec(),
            Some((TooLarge, false)),
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551616\r\n\r\n".to_vec(),
            Some((BadRequest, false)),
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: abc\r\n\r\n".to_vec(),
            Some((BadRequest, false)),
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n".to_vec(),
            Some((BadRequest, false)),
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
            Some((BadRequest, false)),
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n".to_vec(),
            Some((NotImplemented, false)),
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
            Some((NotFound, true)),
        ),
    ];
    for (input, want) in rows {
        assert_eq!(verdict(&input), want, "for {:?}", String::from_utf8_lossy(&input));
    }
}

#[test]
fn http09_gets_the_bare_page_and_head_gets_no_body() {
    let get = parse_head(b"GET /\r\n").unwrap();
    assert!(get.http09);
    assert_eq!(get.bytes(), page(Status::NotFound).into_bytes());
    let post = parse_head(b"POST /\r\n").unwrap();
    assert_eq!(post.bytes(), page(Status::BadRequest).into_bytes());
    let head = parse_head(b"HEAD /x HTTP/1.1\r\nHost: a\r\n\r\n").unwrap().bytes();
    assert!(head.ends_with(b"\r\n\r\n"), "HEAD must get headers only");
    let len = format!("Content-Length: {}\r\n", page(Status::NotFound).len());
    assert!(contains_ci(&head, len.as_bytes()), "but the page's length");
    let teapot = parse_head(b"HEAD /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n").unwrap();
    assert!(teapot.head_only && teapot.bytes().ends_with(b"\r\n\r\n"));
}

#[test]
fn a_chunked_body_is_skipped_across_reads() {
    let body = b"5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\nNEXT";
    // Fed a byte at a time, the skipper must end exactly at the body's end.
    let mut st = Chunked::default();
    let mut buf = Vec::new();
    let mut done = false;
    for &b in body.iter() {
        buf.push(b);
        if st.skip(&mut buf).unwrap() {
            done = true;
            break;
        }
    }
    assert!(done);
    assert!(buf.is_empty());
    let mut buf = body.to_vec();
    assert_eq!(Chunked::default().skip(&mut buf), Ok(true));
    assert_eq!(buf, b"NEXT");
    assert!(Chunked::default().skip(&mut b"zz\r\n".to_vec()).is_err());
    assert!(Chunked::default().skip(&mut b"5\r\nhelloX".to_vec()).is_err());
}

struct MockRx(tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>, Vec<u8>);
impl PlainRead for MockRx {
    async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
        match self.0.recv().await {
            Some(v) => {
                self.1 = v;
                Ok(Some(&self.1))
            }
            None => Ok(None),
        }
    }
}
/// Sends what is written, then `None` on close.
struct MockTx(tokio::sync::mpsc::UnboundedSender<Option<Vec<u8>>>);
impl PlainWrite for MockTx {
    async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        let _ = self.0.send(Some(data.to_vec()));
        Ok(())
    }
    async fn close(&mut self) -> io::Result<()> {
        let _ = self.0.send(None);
        Ok(())
    }
}

type Client = (
    tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    tokio::sync::mpsc::UnboundedReceiver<Option<Vec<u8>>>,
    tokio::task::JoinHandle<io::Result<()>>,
);

fn decoy(first: &[u8]) -> Client {
    let (up_tx, up_rx) = tokio::sync::mpsc::unbounded_channel();
    let (down_tx, down_rx) = tokio::sync::mpsc::unbounded_channel();
    let first = first.to_vec();
    let task = tokio::spawn(async move { builtin(&mut MockRx(up_rx, Vec::new()), &mut MockTx(down_tx), first).await });
    (up_tx, down_rx, task)
}

async fn status(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Option<Vec<u8>>>) -> Option<String> {
    let out = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap()?;
    Some(String::from_utf8_lossy(&out).lines().next().unwrap().to_owned())
}

/// nginx answers a POST at once, before its body, then discards the body
/// and serves the next request on the same connection.
#[tokio::test]
async fn a_request_is_answered_before_its_body_and_the_body_discarded() {
    let (up, mut down, _task) = decoy(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n");
    assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 404 Not Found"));
    up.send(vec![b'x'; 600]).unwrap();
    let mut rest = vec![b'x'; 400];
    rest.extend_from_slice(b"PUT /y HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    rest.extend_from_slice(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    up.send(rest).unwrap();
    assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 405 Not Allowed"));
    assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 404 Not Found"));
    assert!(down.try_recv().is_err(), "the connection stays open");
}

/// A `Connection: close` request still gets its body read before the
/// close: closing over unread bytes would reset the connection.
#[tokio::test]
async fn a_closing_request_body_is_read_before_the_close() {
    let (up, mut down, task) =
        decoy(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 8192\r\n\r\nxxxx");
    assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 404 Not Found"));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(down.try_recv().is_err(), "not closed while the body is outstanding");
    up.send(vec![b'x'; 4096]).unwrap();
    up.send(vec![b'x'; 4092]).unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(1), down.recv()).await;
    assert_eq!(closed.unwrap(), Some(None), "closed once the body is in");
    task.await.unwrap().unwrap();
}

/// A real socket: the client must read the whole response and a clean
/// end of stream, never a reset, even though the body follows the head
/// in a later write.
#[tokio::test]
async fn a_closing_post_over_a_real_socket_ends_without_a_reset() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let (r, w) = s.into_split();
        let mut rx = SockRx(r, vec![0; 16 * 1024]);
        let mut tx = SockTx(w);
        let first = loop {
            if let Some(c) = rx.read_chunk().await.unwrap() {
                break c.to_vec();
            }
        };
        builtin(&mut rx, &mut tx, first).await
    });
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 65536\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    for _ in 0..16 {
        c.write_all(&[b'x'; 4096]).await.unwrap();
    }
    let mut got = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got))
        .await
        .unwrap();
    assert!(r.is_ok(), "the close must be clean, got {r:?}");
    assert!(got.starts_with(b"HTTP/1.1 404 Not Found"));
    server.await.unwrap().unwrap();
}

struct SockRx(tokio::net::tcp::OwnedReadHalf, Vec<u8>);
impl PlainRead for SockRx {
    async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
        use tokio::io::AsyncReadExt;
        let n = self.0.read(&mut self.1).await?;
        Ok((n > 0).then(|| &self.1[..n]))
    }
}
struct SockTx(tokio::net::tcp::OwnedWriteHalf);
impl PlainWrite for SockTx {
    async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        self.0.write_all(data).await
    }
    async fn close(&mut self) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        self.0.shutdown().await
    }
}

#[tokio::test]
async fn garbage_is_rejected_without_waiting_for_more() {
    let (_up, mut down, task) = decoy(b"\x16\x03\x01\x02");
    assert_eq!(status(&mut down).await.as_deref(), Some("HTTP/1.1 400 Bad Request"));
    assert_eq!(status(&mut down).await, None, "and closed");
    task.await.unwrap().unwrap();
}

/// After a 413, nginx keeps reading until the client has been quiet for
/// five seconds, and only then closes.
#[tokio::test(start_paused = true)]
async fn a_too_large_body_gets_413_and_a_lingering_close() {
    let (up, mut down, task) = decoy(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2000000\r\n\r\n");
    assert_eq!(
        status(&mut down).await.as_deref(),
        Some("HTTP/1.1 413 Request Entity Too Large")
    );
    let t0 = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(3)).await;
    up.send(vec![0; 1000]).unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(60), down.recv())
        .await
        .unwrap();
    assert_eq!(closed, Some(None), "nothing more is sent before the close");
    let waited = t0.elapsed();
    assert!(
        waited >= Duration::from_secs(8) && waited < Duration::from_secs(9),
        "closes 5 s after the client's last bytes, took {waited:?}"
    );
    task.await.unwrap().unwrap();
}
