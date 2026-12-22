//! Generate configuration for the pinned desktop build of sing-box.
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;

use super::{params::Params, settings::Settings, store::SavedProfile};
use crate::util;

const MAX_LOG_LINE: usize = 16 * 1024;

pub(super) enum Event {
    Listening(SocketAddr),
    Log(String, bool),
    Bytes(Instant, u64, u64),
}

fn canonical_uuid(raw: &str) -> String {
    util::parse_uuid(raw).map_or_else(|| raw.to_owned(), |u| util::format_uuid(&u))
}

fn canonical_pbk(raw: &str) -> String {
    util::base64_decode(raw).map_or_else(|| raw.to_owned(), |b| util::base64url_encode(&b))
}

fn canonical_sid(raw: &str) -> String {
    util::unhex(raw).map_or_else(|| raw.to_owned(), |b| util::hex(&b))
}

fn canonical_fp(raw: Option<&String>) -> &str {
    raw.map(|s| s.trim())
        .filter(|s| {
            !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .unwrap_or("chrome")
}

fn config(profile: &SavedProfile, host: &str, listen: SocketAddr, settings: &Settings) -> Value {
    let params = Params::from_profile(profile);
    let mut tls = json!({"enabled":true,"server_name":profile.details.sni,"min_version":"1.3"});
    let mut flow = "";
    if params.query.get("security").is_some_and(|s| s == "reality") {
        let pbk = params.query.get("pbk").map_or("", String::as_str);
        let sid = params.query.get("sid").map_or("", String::as_str);
        tls["reality"] = json!({
            "enabled": true,
            "public_key": canonical_pbk(pbk),
            "short_id": canonical_sid(sid),
        });
        tls["utls"] = json!({"enabled":true,"fingerprint":canonical_fp(params.query.get("fp"))});
        if params.query.get("flow").is_some_and(|v| !v.is_empty()) {
            flow = "xtls-rprx-vision";
        }
    } else {
        if !params.pin.is_empty() {
            tls["certificate_leaf_sha256"] = json!(params.pin.to_ascii_lowercase());
        }
        if let Some(alpn) = params.query.get("alpn").filter(|s| !s.is_empty()) {
            tls["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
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
                "server_port":params.port.parse::<u16>().expect("validated port"),
                "uuid":canonical_uuid(&params.uuid),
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
    buf.clear();
    let mut discarded = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() && !discarded {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos.min(MAX_LOG_LINE.saturating_sub(buf.len()));
            buf.extend_from_slice(&available[..take]);
            reader.consume(pos + 1);
            break;
        }
        let len = available.len();
        let room = MAX_LOG_LINE.saturating_sub(buf.len());
        if room > 0 {
            buf.extend_from_slice(&available[..len.min(room)]);
        }
        if len > room {
            discarded = true;
        }
        reader.consume(len);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(buf).into_owned()))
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
    mut cancel: oneshot::Receiver<()>,
    emit: impl Fn(Event),
) -> Result<(), String> {
    let params = Params::from_profile(&profile);
    let port = params.port.parse::<u16>().map_err(|_| "Invalid port")?;
    let host = tokio::select! {
        _ = &mut cancel => return Ok(()),
        result = tokio::time::timeout(Duration::from_secs(settings.timeout.into()),tokio::net::lookup_host((params.host.as_str(),port))) =>
            result.map_err(|_|"Server DNS lookup timed out")?.map_err(|e|format!("Server DNS lookup: {e}"))?.next().ok_or("Server DNS returned no addresses")?.ip(),
    };
    let payload =
        serde_json::to_vec(&config(&profile, &host.to_string(), listen, &settings)).map_err(|e| e.to_string())?;
    let binary = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name(format!("reality-sing-box{}", std::env::consts::EXE_SUFFIX));
    let mut child = Command::new(binary)
        .args(["run", "--disable-color", "-c", "stdin"])
        .env("RK_DESKTOP_EVENTS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Starting reality-sing-box: {e}. Build the desktop core beside the client."))?;
    // Feed config strictly over an in-memory pipe so credentials never touch disk.
    if let Some(mut stdin) = child.stdin.take() {
        let write_res = tokio::time::timeout(Duration::from_secs(5), async {
            stdin.write_all(&payload).await?;
            stdin.shutdown().await
        })
        .await;
        drop(stdin);
        if write_res.is_err() || matches!(write_res, Ok(Err(_))) {
            shutdown_child(&mut child).await;
            return Err("Could not send configuration to desktop core.".into());
        }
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
    while reading_out || reading_err {
        tokio::select! {
            _ = &mut cancel => {
                shutdown_child(&mut child).await;
                return Ok(());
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
                        if address.ip() != listen.ip() || (listen.port() != 0 && address.port() != listen.port()) {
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
    let status = child.wait().await.map_err(|e| e.to_string())?;
    Err(format!("Desktop core exited ({status}). See Activity for details."))
}

fn log_line(line: String) -> Event {
    let error = line.contains("ERROR") || line.contains("FATAL");
    Event::Log(line, error)
}
