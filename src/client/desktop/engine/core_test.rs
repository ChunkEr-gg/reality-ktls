//! Headless desktop integration using the pinned, patched sing-box binary.
use std::io;
use std::path::Path;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::*;

const MESSAGE: &[u8] = b"desktop core echo";

async fn socks_echo(proxy: SocketAddr, port: u16, domain: Option<&str>) -> io::Result<()> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut auth = [0; 2];
    stream.read_exact(&mut auth).await?;
    assert_eq!(auth, [5, 0]);
    let mut request = vec![5, 1, 0];
    if let Some(domain) = domain {
        request.extend([3, u8::try_from(domain.len()).unwrap()]);
        request.extend_from_slice(domain.as_bytes());
    } else {
        request.extend([1, 127, 0, 0, 1]);
    }
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;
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

async fn echo_once(origin: &TcpListener) -> io::Result<()> {
    let (mut socket, _) = origin.accept().await?;
    let mut buf = [0; MESSAGE.len()];
    socket.read_exact(&mut buf).await?;
    socket.write_all(&buf).await
}

async fn await_listener(events: &mut mpsc::UnboundedReceiver<Event>) -> SocketAddr {
    loop {
        match events.recv().await.expect("core exited before listening") {
            Event::Listening(addr) => return addr,
            Event::Log(line, _) => eprintln!("{line}"),
            _ => (),
        }
    }
}

async fn direct_domains(binary: &Path, link: &str, pin: &str) {
    let profile = SavedProfile::new("", link, pin).unwrap();
    let listen = "127.0.0.1:0".parse().unwrap();
    let settings = Settings {
        direct_domains: "Direct.Test.".into(),
        ..Settings::default()
    };
    let mut cfg = config(&profile, ["127.0.0.1".parse().unwrap()], listen, &settings).unwrap();
    // Keep the test offline, and make a missed rule fail locally.
    let resolver = cfg["dns"]["servers"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s["tag"] == "local-dns")
        .unwrap();
    *resolver = json!({
        "type":"hosts",
        "tag":"local-dns",
        "predefined":{"a.direct.test":["127.0.0.1"],"notdirect.test":["127.0.0.1"]}
    });
    cfg["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({"action":"reject"}));
    let payload = serde_json::to_vec(&cfg).unwrap();
    let (stop, cancel) = oneshot::channel();
    let (tx, mut events) = mpsc::unbounded_channel();
    let core = supervise(spawn_core(binary).unwrap(), &payload, listen, cancel, move |event| {
        let _ = tx.send(event);
    });
    let exercise = async {
        let addr = await_listener(&mut events).await;
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        for host in ["a.direct.test", "a.direct.test."] {
            tokio::try_join!(socks_echo(addr, port, Some(host)), echo_once(&origin)).unwrap();
        }
        tokio::select! {
            _ = origin.accept() => panic!("an unrelated suffix was routed directly"),
            result = socks_echo(addr, port, Some("notdirect.test")) => result.unwrap_err(),
        };
        stop.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(core, exercise);
    result.unwrap();
}

async fn exercise(binary: &Path, link: &str, pin: &str, valid: bool, fixed: Option<[IpAddr; 2]>) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let profile = SavedProfile::new("", link, pin).unwrap();
    let listen = "127.0.0.1:0".parse().unwrap();
    let (stop, cancel) = oneshot::channel();
    let (tx, mut events) = mpsc::unbounded_channel();
    let core = async move {
        let emit = move |event| tx.send(event).unwrap();
        if let Some(hosts) = fixed {
            let cfg = config(&profile, hosts, listen, &Settings::default())?;
            let payload = serde_json::to_vec(&cfg).unwrap();
            supervise(spawn_core(binary)?, &payload, listen, cancel, emit).await
        } else {
            run_core(binary, profile, listen, Settings::default(), cancel, emit).await
        }
    };
    tokio::pin!(core);
    let exercise = async {
        let addr = await_listener(&mut events).await;
        if valid {
            tokio::try_join!(socks_echo(addr, port, None), echo_once(&origin)).unwrap();
        } else {
            tokio::select! {
                _ = origin.accept() => panic!("a mismatched pin reached the origin"),
                result = socks_echo(addr, port, None) => result.unwrap_err(),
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
        exercise(Path::new(&binary), &link, &pin, true, None).await;
        exercise(Path::new(&binary), &link, &"00".repeat(32), false, None).await;
        direct_domains(Path::new(&binary), &link, &pin).await;
        // Exercise a fixed multi-address answer even on IPv4-only hosts. The
        // fixture listens on 127.0.0.1 only. No system DNS query is needed.
        let named = link.replace("@127.0.0.1:", "@Edge.Test.:");
        let hosts = ["127.0.0.2".parse().unwrap(), server.ip()];
        exercise(Path::new(&binary), &named, &pin, true, Some(hosts)).await;
        let local: Vec<_> = tokio::net::lookup_host(("localhost", server.port()))
            .await
            .unwrap()
            .collect();
        if local.contains(&server) && local.iter().all(|a| a.ip().is_loopback()) {
            // On dual-stack hosts localhost often lists ::1 first. The
            // fixture only listens on IPv4, and must still be reachable.
            let localhost = link.replace("@127.0.0.1:", "@localhost:");
            exercise(Path::new(&binary), &localhost, &pin, true, None).await;
        }
    })
    .await;
}
