//! Headless desktop integration using the pinned, patched sing-box binary.
use std::io;
use std::path::Path;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::*;

const MESSAGE: &[u8] = b"desktop core echo";

async fn socks_echo(proxy: SocketAddr, port: u16) -> io::Result<()> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut auth = [0; 2];
    stream.read_exact(&mut auth).await?;
    assert_eq!(auth, [5, 0]);
    let [hi, lo] = port.to_be_bytes();
    stream.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo]).await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    assert_eq!(reply[0], 5);
    if reply[1] != 0 {
        return Err(io::Error::other("SOCKS connect failed"));
    }
    let length = match reply[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(stream.read_u8().await?),
        _ => panic!("unexpected SOCKS address kind"),
    };
    stream.read_exact(&mut vec![0; length + 2]).await?;
    stream.write_all(MESSAGE).await?;
    let mut echoed = [0; MESSAGE.len()];
    stream.read_exact(&mut echoed).await?;
    assert_eq!(echoed, MESSAGE);
    Ok(())
}

async fn exercise(binary: &Path, link: &str, pin: &str, valid: bool) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let profile = SavedProfile::new("", link, pin).unwrap();
    let listen = "127.0.0.1:0".parse().unwrap();
    let (stop, cancel) = oneshot::channel();
    let (tx, mut events) = mpsc::unbounded_channel();
    let core = run_core(binary, profile, listen, Settings::default(), cancel, move |event| {
        tx.send(event).unwrap();
    });
    tokio::pin!(core);
    let exercise = async {
        let addr = loop {
            match events.recv().await.unwrap() {
                Event::Listening(addr) => break addr,
                Event::Log(line, _) => eprintln!("{line}"),
                _ => (),
            }
        };
        if valid {
            let echo = async {
                let (mut socket, _) = origin.accept().await?;
                let mut buf = [0; MESSAGE.len()];
                socket.read_exact(&mut buf).await?;
                socket.write_all(&buf).await
            };
            tokio::try_join!(socks_echo(addr, port), echo).unwrap();
        } else {
            tokio::select! {
                _ = origin.accept() => panic!("a mismatched pin reached the origin"),
                result = socks_echo(addr, port) => result.unwrap_err(),
            };
        }
        loop {
            match events.recv().await.unwrap() {
                Event::Bytes(_, up, down) if valid && up >= MESSAGE.len() as u64 && down >= MESSAGE.len() as u64 => {
                    break;
                }
                Event::Log(line, _) if !valid && line.contains("pin mismatch") => break,
                Event::Log(line, _) => eprintln!("{line}"),
                _ => (),
            }
        }
    };
    tokio::select! {
        result = &mut core => panic!("core exited prematurely: {result:?}"),
        () = exercise => {},
    }
    stop.send(()).unwrap();
    core.await.unwrap();
}

#[tokio::test]
#[ignore = "set RK_DESKTOP_CORE to the binary built by desktop-core/build.sh"]
async fn desktop_core_pinned_tls_round_trip() {
    let binary = std::env::var_os("RK_DESKTOP_CORE").expect("set RK_DESKTOP_CORE");
    crate::client::tests::with_test_server(async |server, link, pin| {
        exercise(Path::new(&binary), &link, &pin, true).await;
        exercise(Path::new(&binary), &link, &"00".repeat(32), false).await;
        let local: Vec<_> = tokio::net::lookup_host(("localhost", server.port()))
            .await
            .unwrap()
            .collect();
        if local.contains(&server) && local.iter().all(|a| a.ip().is_loopback()) {
            // On dual-stack hosts localhost often lists ::1 first. The
            // fixture only listens on IPv4, and must still be reachable.
            let localhost = link.replace("@127.0.0.1:", "@localhost:");
            exercise(Path::new(&binary), &localhost, &pin, true).await;
        }
    })
    .await;
}
