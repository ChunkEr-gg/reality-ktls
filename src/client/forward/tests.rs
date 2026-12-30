use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::Head;
use crate::client::LocalProxy;
use crate::client::profile::{ClientOptions, Profile};
use crate::client::route::{Routes, Routing};
use crate::client::tests::with_test_server;

/// Reads from `sock` until what came ends with `end`.
async fn read_until(sock: &mut TcpStream, end: &str) -> String {
    let mut got = Vec::new();
    while !got.ends_with(end.as_bytes()) {
        got.push(sock.read_u8().await.unwrap());
    }
    String::from_utf8(got).unwrap()
}

/// Without the server, and through it.
async fn both_ways(test: impl AsyncFn(SocketAddr)) {
    with_test_server(async |_, link, pin| {
        let direct = Routing {
            proxy_by_default: false,
            ..Routing::default()
        };
        for routes in [Routes::new(&direct, Path::new("/")).unwrap(), Routes::default()] {
            let profile = Profile::parse(&link, Some(&pin)).unwrap();
            let proxy = LocalProxy {
                routes: Arc::new(routes),
                ..LocalProxy::for_test(profile, ClientOptions::default())
            };
            proxy.during(async |_, http| test(http).await).await;
        }
    })
    .await;
}

const NO_BODY: (&str, &str) = ("", "");
const SIZED: (&str, &str) = ("Content-Length: 5\r\n", "hello");
const CHUNKED: (&str, &str) = ("Transfer-Encoding: chunked\r\n", "5;a=b\r\nhello\r\n0\r\nX: y\r\n\r\n");

#[tokio::test]
async fn a_second_request_never_reaches_the_first_site() {
    let web = &TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = web.local_addr().unwrap();
    both_ways(async |http| {
        for (field, body) in [NO_BODY, SIZED, CHUNKED] {
            // The body comes with the head, in two parts, or after it.
            for cut in [body.len(), body.len() / 2, 0] {
                let mut app = TcpStream::connect(http).await.unwrap();
                let head = format!("POST http://{at}/one HTTP/1.1\r\n{field}\r\n");
                app.write_all(&[head.as_bytes(), &body.as_bytes()[..cut]].concat())
                    .await
                    .unwrap();
                let (mut site, _) = web.accept().await.unwrap();
                app.write_all(&body.as_bytes()[cut..]).await.unwrap();
                let request = read_until(&mut site, &format!("\r\n\r\n{body}")).await;
                assert!(request.starts_with("POST /one HTTP/1.1\r\n"), "{request}");

                // Asked to close, it does not care.
                let answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                site.write_all(answer.as_bytes()).await.unwrap();
                read_until(&mut app, "\r\n\r\nok").await;
                app.write_all(b"GET http://other.test/two HTTP/1.1\r\nCookie: secret\r\n\r\n")
                    .await
                    .unwrap();
                app.shutdown().await.unwrap();
                let mut more = String::new();
                site.read_to_string(&mut more).await.unwrap();
                assert_eq!(more, "", "{field}{cut}");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn the_app_learns_that_the_connection_ends_with_the_answer() {
    let web = &TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = web.local_addr().unwrap();
    both_ways(async |http| {
        let mut app = TcpStream::connect(http).await.unwrap();
        let head = format!("POST http://{at}/ HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n");
        app.write_all(head.as_bytes()).await.unwrap();
        let (mut site, _) = web.accept().await.unwrap();
        read_until(&mut site, "\r\n\r\n").await;
        // The app sends the body only once it has this.
        site.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
        assert_eq!(read_until(&mut app, "\r\n\r\n").await, "HTTP/1.1 100 Continue\r\n\r\n");
        app.write_all(b"hi").await.unwrap();
        assert_eq!(read_until(&mut site, "hi").await, "hi");
        let mut long = "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n".to_owned();
        long.push_str(&"x".repeat(200_000));
        let mut got = String::new();
        let send = async {
            site.write_all(long.as_bytes()).await.unwrap();
            site.shutdown().await.unwrap();
        };
        let (_, read) = tokio::join!(send, app.read_to_string(&mut got));
        read.unwrap();
        let expected = long.replace(
            "Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n",
            "Connection: close\r\n",
        );
        assert!(got == expected, "{}", &got[..got.len().min(200)]);
    })
    .await;
}

#[test]
fn only_what_it_says_about_the_connection_changes_in_a_head() {
    let close = "HTTP/1.1 200 OK\r\nA: b\r\nConnection: close\r\n\r\nbody\r\n\r\n";
    let continues = format!("HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n{close}");
    for (from, to) in [
        ("HTTP/1.1 200 OK\r\nA: b\r\n\r\nbody\r\n\r\n", close),
        (
            "HTTP/1.1 200 OK\r\nconnection: X,\r\n\tkeep-alive\r\nProxy-Connection: x\r\nA: b\r\nKeep-Alive: 5\r\n\r\nbody\r\n\r\n",
            close,
        ),
        (
            "HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nA: b\r\n\r\nbody\r\n\r\n",
            &continues,
        ),
        (
            "HTTP/1.0 200\nA: b\n\nx",
            "HTTP/1.0 200\nA: b\nConnection: close\r\n\nx",
        ),
        // No HTTP, or an old one.
        (
            "ICY 200 OK\r\nConnection: x\r\n\r\n",
            "ICY 200 OK\r\nConnection: x\r\n\r\n",
        ),
        ("<html>", "<html>"),
    ] {
        // In one piece, and a byte at a time.
        for size in [from.len(), 1] {
            let (mut head, mut got, mut ended) = (Head::default(), Vec::new(), false);
            for data in from.as_bytes().chunks(size) {
                if ended {
                    got.extend_from_slice(data);
                } else {
                    let out;
                    (out, ended) = head.take(data);
                    got.extend(out);
                }
            }
            assert!(ended);
            assert_eq!(String::from_utf8(got).unwrap(), to);
        }
    }
    let endless = [b"HTTP/1.1 200 OK\r\nA: ", &[b'a'; Head::MAX][..]].concat();
    assert!(Head::default().take(&endless) == (endless.clone(), true));
}
