//! Generate configuration for the pinned desktop build of sing-box.
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;

use super::super::profile::Security;
use super::{settings::Settings, store::SavedProfile};
use crate::util;

const MAX_LOG_LINE: usize = 16 * 1024;

pub(super) enum Event {
    Listening(SocketAddr),
    Log(String, bool),
    Bytes(Instant, u64, u64),
}

fn canonical_fp(raw: Option<&String>) -> &str {
    raw.map(|s| s.trim())
        .filter(|s| {
            !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .unwrap_or("chrome")
}

fn config(profile: &SavedProfile, host: &str, listen: SocketAddr, settings: &Settings) -> Value {
    let parsed = &profile.details.parsed;
    let mut tls = json!({"enabled":true,"server_name":parsed.name.to_str(),"min_version":"1.3"});
    let mut flow = "";
    match &parsed.security {
        Security::Reality {
            public_key,
            short_id,
            vision,
        } => {
            tls["reality"] = json!({
                "enabled": true,
                "public_key": util::base64url_encode(public_key),
                "short_id": util::hex(short_id),
            });
            tls["utls"] = json!({"enabled":true,"fingerprint":canonical_fp(parsed.query.get("fp"))});
            if *vision {
                flow = "xtls-rprx-vision";
            }
        }
        Security::Tls { pin, alpn } => {
            if let Some(pin) = pin {
                tls["certificate_leaf_sha256"] = json!(util::hex(pin));
            }
            if !alpn.is_empty() {
                tls["alpn"] = json!(alpn);
            }
        }
    }
    let mut inbounds = vec![json!({"type":"socks","tag":"local","listen":listen.ip(),"listen_port":listen.port()})];
    let mut rules = Vec::new();
    if settings.tun {
        inbounds.push(json!({"type":"tun","tag":"system","interface_name":"rk-vless0","address":["172.29.255.1/30","fd73:726b::1/126"],"auto_route":true,"strict_route":true,"dns_mode":"hijack","stack":"system"}));
        rules.push(json!({"inbound":"system","port":53,"action":"hijack-dns"}));
        if !settings.direct_domains.trim().is_empty() {
            rules.push(json!({"inbound":"system","action":"sniff"}));
        }
    }
    let domains: Vec<_> = settings.direct_domains.split_whitespace().collect();
    let mut dns_servers = vec![json!({"type":"tcp","tag":"tunnel-dns","server":settings.dns,"detour":"proxy"})];
    let mut dns_rules = Vec::new();
    let direct_resolver = if !domains.is_empty() {
        dns_servers.push(json!({"type":"local","tag":"local-dns"}));
        dns_rules.push(json!({"domain_suffix":domains,"server":"local-dns"}));
        rules.push(json!({"domain_suffix":domains,"action":"route","outbound":"direct"}));
        "local-dns"
    } else {
        "tunnel-dns"
    };
    if settings.resolve_domains {
        rules.push(json!({"inbound":"local","action":"resolve","server":"tunnel-dns"}));
    }
    if settings.bypass_lan {
        rules.push(json!({"ip_is_private":true,"action":"route","outbound":"direct"}));
    }
    json!({
        "log":{"level":if settings.log_connections {"info"} else {"warn"}},
        "dns":{"servers":dns_servers,"rules":dns_rules,"final":"tunnel-dns","reverse_mapping":true},
        "inbounds":inbounds,
        "outbounds":[
            {
                "type":"vless",
                "tag":"proxy",
                "server":host,
                "server_port":parsed.port,
                "uuid":util::format_uuid(&parsed.uuid),
                "flow":flow,
                "packet_encoding":"xudp",
                "connect_timeout":format!("{}s",settings.timeout),
                "tls":tls
            },
            {"type":"direct","tag":"direct","domain_resolver":direct_resolver}
        ],
        "route":{"auto_detect_interface":settings.tun,"rules":rules,"final":"proxy"}
    })
}

async fn read_line_lossy<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    // select! may drop this future after it has consumed part of a line.
    // The caller keeps one buffer per pipe until a delimiter or EOF.
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let len = newline.unwrap_or(available.len());
        buf.extend_from_slice(&available[..len.min(MAX_LOG_LINE - buf.len())]);
        reader.consume(len + usize::from(newline.is_some()));
        if newline.is_some() {
            break;
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let line = String::from_utf8_lossy(buf).into_owned();
    buf.clear();
    Ok(Some(line))
}

async fn shutdown_child(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: this positive PID belongs to our unreaped child process.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_ok() {
            return;
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

pub(super) async fn run(
    profile: SavedProfile,
    listen: SocketAddr,
    settings: Settings,
    cancel: oneshot::Receiver<()>,
    emit: impl Fn(Event),
) -> Result<(), String> {
    let binary = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name(format!("reality-sing-box{}", std::env::consts::EXE_SUFFIX));
    run_core(&binary, profile, listen, settings, cancel, emit).await
}

async fn run_core(
    binary: &std::path::Path,
    profile: SavedProfile,
    listen: SocketAddr,
    settings: Settings,
    mut cancel: oneshot::Receiver<()>,
    emit: impl Fn(Event),
) -> Result<(), String> {
    let parsed = &profile.details.parsed;
    let host = tokio::select! {
        _ = &mut cancel => return Ok(()),
        result = tokio::time::timeout(Duration::from_secs(settings.timeout.into()),tokio::net::lookup_host((parsed.host.as_str(),parsed.port))) =>
            result.map_err(|_|"Server DNS lookup timed out")?.map_err(|e|format!("Server DNS lookup: {e}"))?.next().ok_or("Server DNS returned no addresses")?.ip(),
    };
    let payload =
        serde_json::to_vec(&config(&profile, &host.to_string(), listen, &settings)).map_err(|e| e.to_string())?;
    let child = Command::new(binary)
        .args(["run", "--disable-color", "-c", "stdin"])
        .env("RK_DESKTOP_EVENTS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Starting reality-sing-box: {e}. Build the desktop core beside the client."))?;
    supervise(child, &payload, listen, cancel, emit).await
}

async fn supervise(
    mut child: Child,
    payload: &[u8],
    listen: SocketAddr,
    mut cancel: oneshot::Receiver<()>,
    emit: impl Fn(Event),
) -> Result<(), String> {
    // Feed credentials only over the pipe. Stop also interrupts a stalled write.
    let mut stdin = child.stdin.take().expect("stdin piped");
    let written = tokio::select! {
        _ = &mut cancel => None,
        result = tokio::time::timeout(Duration::from_secs(5), stdin.write_all(payload)) => Some(result),
    };
    drop(stdin);
    if !matches!(written, Some(Ok(Ok(())))) {
        shutdown_child(&mut child).await;
        return if written.is_none() {
            Ok(())
        } else {
            Err("Could not send configuration to desktop core.".into())
        };
    }
    let mut output = BufReader::new(child.stdout.take().expect("stdout piped"));
    let mut errors = BufReader::new(child.stderr.take().expect("stderr piped"));
    let mut out_buf = Vec::with_capacity(256);
    let mut err_buf = Vec::with_capacity(256);
    let mut reading_out = true;
    let mut reading_err = true;
    let mut ready = false;
    let deadline = tokio::time::sleep(Duration::from_secs(20));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut cancel => {
                shutdown_child(&mut child).await;
                return Ok(());
            }
            // Drain both pipes on exit, but stay cancellable if the core
            // closes them while it is still alive.
            status = child.wait(), if !reading_out && !reading_err => {
                let status = status.map_err(|e| e.to_string())?;
                return Err(format!("Desktop core exited ({status}). See Activity for details."));
            }
            _ = &mut deadline, if !ready => {
                shutdown_child(&mut child).await;
                return Err("Desktop core did not report a listener within 20 seconds.".into());
            }
            line = read_line_lossy(&mut output, &mut out_buf), if reading_out => match line.map_err(|e| e.to_string())? {
                None => reading_out = false,
                Some(line) => {
                    if !ready && let Some(addr) = line.strip_prefix("READY ") {
                        let Ok(address) = addr.trim().parse::<SocketAddr>() else {
                            shutdown_child(&mut child).await;
                            return Err("Malformed core address".into());
                        };
                        if address.port() == 0 || address.ip() != listen.ip() || (listen.port() != 0 && address.port() != listen.port()) {
                            shutdown_child(&mut child).await;
                            return Err("Unexpected core listener address".into());
                        }
                        ready = true;
                        emit(Event::Listening(address));
                    } else if let Some((up, down)) = line.strip_prefix("BYTES ").and_then(|s| s.split_once(' ')) {
                        if let (Ok(up), Ok(down)) = (up.parse(), down.parse()) {
                            emit(Event::Bytes(Instant::now(), up, down));
                        }
                    } else {
                        emit(log_line(line));
                    }
                }
            },
            line = read_line_lossy(&mut errors, &mut err_buf), if reading_err => match line.map_err(|e| e.to_string())? {
                None => reading_err = false,
                Some(line) => emit(log_line(line)),
            },
        }
    }
}

fn log_line(line: String) -> Event {
    let error = line.contains("ERROR") || line.contains("FATAL");
    Event::Log(line, error)
}

#[cfg(test)]
mod core_test;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_core_config_uses_validated_transport_fields() {
        let uuid = "eeeeeeee-1111-4111-8111-111111111111";
        let listen = "127.0.0.1:0".parse().unwrap();
        let host = "127.0.0.1";
        let base = format!("vless://{uuid}@edge.test:8443?security=");
        let key = util::base64url_encode(&[42; 32]);
        let uri = format!("{base}reality&pbk={key}&sid=AB01&fp=firefox&flow=xtls-rprx-vision-udp443#Node");
        let profile = SavedProfile::new("", &uri, "").unwrap();
        let cfg = config(&profile, host, listen, &Settings::default());
        let outbound = &cfg["outbounds"][0];
        assert_eq!(outbound["server"], host);
        assert_eq!(outbound["server_port"], 8443);
        assert_eq!(outbound["uuid"], uuid);
        assert_eq!(outbound["flow"], "xtls-rprx-vision");
        let tls = &outbound["tls"];
        assert_eq!(tls["server_name"], "edge.test");
        assert_eq!(tls["reality"]["public_key"], key);
        assert_eq!(tls["reality"]["short_id"], "ab01");
        assert_eq!(tls["utls"]["fingerprint"], "firefox");
        assert!(tls.get("certificate_leaf_sha256").is_none());

        let uri = format!("{base}tls&alpn=h2%2Chttp%2F1.1&pinnedPeerCertSha256=bad");
        let profile = SavedProfile::new("", &uri, &"AB".repeat(32)).unwrap();
        let cfg = config(&profile, host, listen, &Settings::default());
        let tls = &cfg["outbounds"][0]["tls"];
        assert_eq!(tls["certificate_leaf_sha256"], "ab".repeat(32));
        assert_eq!(tls["alpn"], json!(["h2", "http/1.1"]));
        assert!(tls.get("reality").is_none());
    }

    fn fake_core(script: &str) -> Child {
        Command::new("sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    #[tokio::test]
    async fn stop_works_even_after_the_core_closed_both_pipes() {
        let child = fake_core("cat >/dev/null; echo READY 127.0.0.1:1234; exec 1>&- 2>&-; exec sleep 60");
        let (stop, cancel) = oneshot::channel();
        let listen = "127.0.0.1:1234".parse().unwrap();
        let ready = tokio::sync::Notify::new();
        let run = supervise(child, b"{}", listen, cancel, |event| {
            if let Event::Listening(address) = event {
                assert_eq!(address, listen);
                ready.notify_one();
            }
        });
        let shutdown = async {
            ready.notified().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            stop.send(()).unwrap();
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            let (result, ()) = tokio::join!(run, shutdown);
            result.unwrap();
        })
        .await
        .expect("stop interrupted the child wait");
    }

    #[tokio::test]
    async fn stop_works_while_the_core_is_not_reading_its_config() {
        let child = fake_core("exec sleep 60");
        let (stop, cancel) = oneshot::channel();
        let listen = "127.0.0.1:0".parse().unwrap();
        stop.send(()).unwrap();
        tokio::time::timeout(
            Duration::from_secs(3),
            supervise(child, &vec![0; 2 * 1024 * 1024], listen, cancel, |_| {}),
        )
        .await
        .expect("stop interrupted stdin")
        .unwrap();
    }

    #[tokio::test]
    async fn invalid_listeners_are_rejected_and_the_child_is_reaped() {
        for address in ["127.0.0.1:0", "0.0.0.0:1234", "127.0.0.1:1235", "garbage"] {
            let child = fake_core(&format!("cat >/dev/null; echo READY {address}; exec sleep 60"));
            let (_stop, cancel) = oneshot::channel();
            let listen = "127.0.0.1:1234".parse().unwrap();
            let error = supervise(child, b"{}", listen, cancel, |_| panic!("invalid event"))
                .await
                .unwrap_err();
            assert!(error.contains("address"));
        }
    }

    #[tokio::test]
    async fn a_partial_control_line_survives_select_cancellation() {
        let (mut tx, rx) = tokio::io::duplex(64);
        let mut reader = BufReader::new(rx);
        let mut buf = Vec::new();
        tx.write_all(b"READY 127.0.").await.unwrap();
        tokio::select! {
            biased;
            _ = read_line_lossy(&mut reader, &mut buf) => panic!("expected a partial line"),
            _ = std::future::ready(()) => {}
        }
        tx.write_all(b"0.1:16127\r\nBYTES 1 2").await.unwrap();
        drop(tx);
        assert_eq!(
            read_line_lossy(&mut reader, &mut buf).await.unwrap().as_deref(),
            Some("READY 127.0.0.1:16127")
        );
        assert_eq!(
            read_line_lossy(&mut reader, &mut buf).await.unwrap().as_deref(),
            Some("BYTES 1 2")
        );
        assert!(read_line_lossy(&mut reader, &mut buf).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_oversized_log_line_cannot_swallow_the_next_event() {
        let mut input = vec![b'x'; MAX_LOG_LINE * 2 + 1];
        input.extend_from_slice(b"\nBYTES 2 4\n\xff\n\n");
        let mut reader = BufReader::with_capacity(127, &input[..]);
        let mut buf = Vec::new();
        let first = read_line_lossy(&mut reader, &mut buf).await.unwrap().unwrap();
        assert_eq!(first, "x".repeat(MAX_LOG_LINE));
        for expected in ["BYTES 2 4", "\u{FFFD}", ""] {
            assert_eq!(
                read_line_lossy(&mut reader, &mut buf).await.unwrap().as_deref(),
                Some(expected)
            );
        }
        assert!(read_line_lossy(&mut reader, &mut buf).await.unwrap().is_none());
    }
}
