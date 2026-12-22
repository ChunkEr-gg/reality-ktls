//! On-demand diagnostics through the currently listening SOCKS5 proxy.
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use eframe::egui::{self, Color32, Frame, Margin, Stroke, TextEdit};

use super::theme::{ButtonStyle, DANGER, INK, LINE, MUTED, PAPER, button, semibold, text};

const TRACE: &str = "https://www.cloudflare.com/cdn-cgi/trace";
const DOWNLOAD_BYTES: u32 = 5_000_000;
const INVALID_URL: &str = "Enter an HTTP or HTTPS URL with a valid host and port.";
#[cfg(windows)]
const DEV_NULL: &str = "NUL";
#[cfg(not(windows))]
const DEV_NULL: &str = "/dev/null";

#[derive(Clone, Copy, PartialEq)]
enum Test {
    Ping,
    Speed,
    Url,
    Country,
}

impl Test {
    fn label(self) -> &'static str {
        match self {
            Self::Ping => "Ping",
            Self::Speed => "Speed",
            Self::Url => "URL",
            Self::Country => "Country",
        }
    }

    fn result(self, output: &str) -> Result<String, String> {
        let seconds = |s: &str| {
            s.parse::<f64>()
                .ok()
                .filter(|n| *n >= 0.0 && (n * 1000.0).is_finite())
                .ok_or("Invalid transfer time.")
        };
        match self {
            Self::Ping => Ok(format!("{:.0} ms to first byte", seconds(output.trim())? * 1000.0)),
            Self::Speed => {
                let mut parts = output.split_whitespace();
                let (Some(bytes), Some(total), Some(ttfb), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return Err("Invalid speed measurement.".into());
                };
                if bytes.parse::<u32>() != Ok(DOWNLOAD_BYTES) {
                    return Err("The server returned an incomplete speed sample.".into());
                }
                let (total, ttfb) = (seconds(total)?, seconds(ttfb)?);
                if total < ttfb || total == 0.0 {
                    return Err("Invalid transfer duration.".into());
                }
                let transfer = if total > ttfb { total - ttfb } else { total }.max(0.001);
                let rate = f64::from(DOWNLOAD_BYTES) / transfer;
                Ok(format!("{:.1} Mbps download", rate * 8.0 / 1e6))
            }
            Self::Url => {
                let code_str = output.trim();
                let code: u16 = code_str
                    .parse()
                    .ok()
                    .filter(|c| code_str.len() == 3 && (100..=599).contains(c))
                    .ok_or("The server did not return a valid HTTP status code.")?;
                Ok(format!("HTTP {code}"))
            }
            Self::Country => output
                .lines()
                .find_map(|line| line.strip_prefix("loc="))
                .filter(|code| code.len() == 2 && code.bytes().all(|c| c.is_ascii_uppercase()))
                .map(|code| format!("Exit country · {code}"))
                .ok_or_else(|| "The service did not return a country code.".into()),
        }
    }
}

/// Check the scheme and authority before launching curl. Curl parses the
/// rest of the URL and enforces the protocol list as well.
fn valid_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let address = authority.split_once('@').map_or(authority, |(_, host)| host);
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
        || address.contains(['@', '\\', '"'])
    {
        return false;
    }
    if let Some(ip) = address.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if address.contains(':') {
        return crate::config::split_host_port(address).is_some();
    }
    !address.is_empty() && !address.contains(['[', ']'])
}

enum Outcome {
    LocalError(String),
    Completed(Result<String, String>),
}

struct Run {
    child: Child,
    output: File,
    error: File,
}

impl Run {
    fn start(test: Test, proxy: SocketAddr, url: &str) -> Result<Self, String> {
        if test == Test::Url && !valid_url(url) {
            return Err(INVALID_URL.into());
        }
        let output = tempfile::tempfile().map_err(|e| e.to_string())?;
        let error = tempfile::tempfile().map_err(|e| e.to_string())?;
        let mut cmd = Command::new("curl");
        #[cfg(target_os = "linux")]
        super::stop_with_parent(&mut cmd);
        cmd.stdin(Stdio::null())
            .env("LC_ALL", "C")
            .args([
                "--disable",
                "--silent",
                "--show-error",
                "--globoff",
                "--noproxy",
                "",
                "--socks5-hostname",
            ])
            .arg(proxy.to_string())
            .args(["--proto", "=https,http", "--connect-timeout", "8", "--max-time", "25"]);
        match test {
            Test::Ping => {
                cmd.args([
                    "--fail",
                    "--output",
                    DEV_NULL,
                    "--write-out",
                    "%{time_starttransfer}",
                    "--url",
                    TRACE,
                ]);
            }
            Test::Speed => {
                cmd.args([
                    "--fail",
                    "--max-filesize",
                    &DOWNLOAD_BYTES.to_string(),
                    "--output",
                    DEV_NULL,
                    "--write-out",
                    "%{size_download} %{time_total} %{time_starttransfer}",
                    "--url",
                    &format!("https://speed.cloudflare.com/__down?bytes={DOWNLOAD_BYTES}"),
                ]);
            }
            Test::Url => {
                // URLs can carry credentials or private query strings. Keep
                // them out of argv. Control characters were rejected above.
                let mut input = tempfile::tempfile().map_err(|e| e.to_string())?;
                let escaped = url.replace('\\', "\\\\").replace('"', "\\\"");
                writeln!(input, "url = \"{escaped}\"")
                    .and_then(|()| input.rewind())
                    .map_err(|e| e.to_string())?;
                cmd.stdin(input).args([
                    "--head",
                    "--output",
                    DEV_NULL,
                    "--write-out",
                    "%{response_code}",
                    "--config",
                    "-",
                ]);
            }
            Test::Country => {
                cmd.args(["--fail", "--max-filesize", "4096", "--url", TRACE]);
            }
        }
        let child = cmd
            .stdout(output.try_clone().map_err(|e| e.to_string())?)
            .stderr(error.try_clone().map_err(|e| e.to_string())?)
            .spawn()
            .map_err(|e| format!("Could not start curl: {e}"))?;
        Ok(Self { child, output, error })
    }

    fn poll(&mut self, test: Test) -> Option<Outcome> {
        let status = match self.child.try_wait() {
            Ok(status) => status?,
            Err(e) => return Some(Outcome::LocalError(e.to_string())),
        };
        // Curl also validates escapes and the rest of the URL. Exit 3
        // means it rejected the input before testing the connection.
        if test == Test::Url && status.code() == Some(3) {
            return Some(Outcome::LocalError(INVALID_URL.into()));
        }
        let file = if status.success() {
            &mut self.output
        } else {
            &mut self.error
        };
        let mut raw = Vec::new();
        if let Err(e) = file.rewind().and_then(|_| file.take(4096).read_to_end(&mut raw)) {
            return Some(Outcome::LocalError(e.to_string()));
        }
        let message = String::from_utf8_lossy(&raw);
        Some(Outcome::Completed(if status.success() {
            test.result(&message)
        } else {
            Err(if message.trim().is_empty() {
                format!("curl exited with {status}")
            } else {
                message.trim().into()
            })
        }))
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub(super) struct Panel {
    test: Test,
    url: String,
    run: Option<Run>,
    result: Option<Result<String, String>>,
    pub(super) completed: Option<(usize, String)>,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            test: Test::Ping,
            url: "https://example.com/".into(),
            run: None,
            result: None,
            completed: None,
        }
    }
}

impl Panel {
    fn record(&mut self, outcome: Outcome) {
        let result = match outcome {
            Outcome::LocalError(e) => {
                self.result = Some(Err(e));
                return;
            }
            Outcome::Completed(result) => result,
        };
        let summary = match &result {
            Err(_) => format!("{} failed", self.test.label()),
            Ok(value) => value
                .trim_end_matches(" to first byte")
                .trim_end_matches(" download")
                .replace("Exit country · ", "Exit "),
        };
        self.completed = Some((self.test as usize, summary));
        self.result = Some(result);
    }

    pub(super) fn show(&mut self, ctx: &egui::Context, proxy: SocketAddr, profile: &str) -> bool {
        if let Some(run) = &mut self.run {
            if let Some(result) = run.poll(self.test) {
                self.record(result);
                self.run = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        let modal = egui::Modal::new(egui::Id::unique("connection-tests"))
            .backdrop_color(Color32::from_black_alpha(90))
            .frame(
                Frame::new()
                    .fill(PAPER)
                    .stroke(Stroke::new(1.0, LINE))
                    .corner_radius(16)
                    .inner_margin(Margin::same(24)),
            )
            .show(ctx, |ui| {
                ui.set_width(360.0);
                ui.label(semibold("Connection tests", 23.0, INK));
                ui.add(egui::Label::new(text(profile, 14.0, MUTED)).truncate());
                ui.add_space(8.0);
                ui.add_enabled_ui(self.run.is_none(), |ui| {
                    ui.horizontal(|ui| {
                        for test in [Test::Ping, Test::Speed, Test::Url, Test::Country] {
                            if ui.selectable_value(&mut self.test, test, test.label()).changed() {
                                self.result = None;
                            }
                        }
                    });
                    ui.add_space(6.0);
                    ui.label(text(
                        match self.test {
                            Test::Ping => "Time to the first HTTPS response byte from Cloudflare.",
                            Test::Speed => "Download 5 MB from Cloudflare through this profile.",
                            Test::Url => "Check the HTTP status with a HEAD request.",
                            Test::Country => "Look up the proxy’s exit country with Cloudflare.",
                        },
                        14.0,
                        MUTED,
                    ));
                    if self.test == Test::Url
                        && ui
                            .add(TextEdit::singleline(&mut self.url).desired_width(f32::INFINITY))
                            .changed()
                    {
                        self.result = None;
                    }
                });
                if let Some(result) = &self.result {
                    let (message, color) = match result {
                        Ok(s) => (s, INK),
                        Err(s) => (s, DANGER),
                    };
                    ui.label(text(message, 15.0, color));
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if self.run.is_some() {
                        ui.spinner();
                        if ui.add(button("Cancel test", ButtonStyle::Secondary)).clicked() {
                            self.run = None;
                            self.result = Some(Ok("Cancelled".into()));
                        }
                    } else if ui.add(button("Run test", ButtonStyle::Primary)).clicked() {
                        self.result = None;
                        match Run::start(self.test, proxy, self.url.trim()) {
                            Ok(run) => {
                                self.run = Some(run);
                                ctx.request_repaint();
                            }
                            // Local input and startup errors say nothing about
                            // the profile. Keep the previous saved result.
                            Err(e) => self.result = Some(Err(e)),
                        }
                    }
                    if ui.add(button("Close", ButtonStyle::Secondary)).clicked() {
                        ui.close();
                    }
                });
            });
        modal.should_close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_urls_need_a_valid_http_authority() {
        for url in [
            "https://example.com",
            "HtTp://example.com/?a=b",
            "https://[::1]:443/",
            "https://[::1]/",
            "http://localhost:80",
            "http://user:password@host",
            "https://user:p%40ss@host:443/",
            "https://bücher.example/",
        ] {
            assert!(valid_url(url), "{url}");
        }
        for url in [
            "",
            "ftp://example.com",
            "http://",
            "https:///path",
            "https://:80/",
            "http://[bad]/",
            "http://host:bad]/",
            "http://host:0",
            "https://host:70000",
            "http://bad host",
            "http://user@@host:443/",
            "http://bad\\host:8080",
            "https://bad\"host",
            "http://user:password@",
            "http://host/\n",
        ] {
            assert!(!valid_url(url), "{url}");
        }
    }

    #[test]
    fn a_curl_url_error_does_not_replace_the_profiles_saved_result() {
        for (code, save) in [(3, false), (7, true)] {
            let mut child = Command::new("sh")
                .args(["-c", &format!("exit {code}")])
                .spawn()
                .unwrap();
            child.wait().unwrap();
            let mut run = Run {
                child,
                output: tempfile::tempfile().unwrap(),
                error: tempfile::tempfile().unwrap(),
            };
            let mut panel = Panel {
                test: Test::Url,
                ..Panel::default()
            };
            panel.record(run.poll(Test::Url).unwrap());
            assert!(matches!(panel.result, Some(Err(_))));
            assert_eq!(panel.completed.is_some(), save, "curl exit {code}");
        }
    }

    #[test]
    fn test_badges_reject_impossible_measurements() {
        assert_eq!(Test::Ping.result("0.012").unwrap(), "12 ms to first byte");
        assert_eq!(Test::Speed.result("5000000 2.5 0.5").unwrap(), "20.0 Mbps download");
        assert_eq!(Test::Country.result("fl=1\nloc=NL\n").unwrap(), "Exit country · NL");
        assert!(Test::Country.result("loc=bad\n").is_err());
        assert!(Test::Url.result("000").is_err());
        for time in ["NaN", "inf", "-0.25", "1e308"] {
            assert!(Test::Ping.result(time).is_err(), "{time}");
        }
        for sample in [
            "4000000 1.0 0.1",
            "5000000 NaN 0",
            "5000000 0.5 -1",
            "5000000 1 2",
            "5000000 1 0 junk",
        ] {
            assert!(Test::Speed.result(sample).is_err(), "{sample}");
        }
    }

    #[tokio::test]
    async fn url_test_uses_socks_hostname_head_and_cancels_a_pending_request() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        use tokio::time::{sleep, timeout};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let exercise = async {
            for cancel in [false, true] {
                let mut run =
                    Run::start(Test::Url, proxy, "http://user:password@example.invalid:8080/result?q=1").unwrap();
                let (mut sock, _) = listener.accept().await.unwrap();
                assert_eq!(sock.read_u8().await.unwrap(), 5);
                let mut methods = vec![0; sock.read_u8().await.unwrap().into()];
                sock.read_exact(&mut methods).await.unwrap();
                assert!(methods.contains(&0));
                sock.write_all(&[5, 0]).await.unwrap();
                let mut cmd = [0; 4];
                sock.read_exact(&mut cmd).await.unwrap();
                assert_eq!(cmd, [5, 1, 0, 3]);
                let mut name = vec![0; sock.read_u8().await.unwrap().into()];
                sock.read_exact(&mut name).await.unwrap();
                assert_eq!(name, b"example.invalid");
                assert_eq!(sock.read_u16().await.unwrap(), 8080);
                sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).await.unwrap();
                let mut reader = BufReader::new(sock);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line, "HEAD /result?q=1 HTTP/1.1\r\n");
                let argv = std::fs::read(format!("/proc/{}/cmdline", run.child.id())).unwrap();
                let args = String::from_utf8_lossy(&argv);
                assert!(!args.contains("result?q=1") && !args.contains("password"));
                while line != "\r\n" {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                }
                assert!(run.poll(Test::Url).is_none());
                if cancel {
                    drop(run);
                    assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
                } else {
                    reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 42\r\n\r\n")
                        .await
                        .unwrap();
                    let result = loop {
                        if let Some(result) = run.poll(Test::Url) {
                            break result;
                        }
                        sleep(Duration::from_millis(10)).await;
                    };
                    assert!(matches!(result, Outcome::Completed(Ok(msg)) if msg == "HTTP 404"));
                }
            }
        };
        timeout(Duration::from_secs(6), exercise).await.unwrap();
    }
}
