use eframe::egui::{self, ScrollArea, Ui};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Settings {
    pub auto_start: bool,
    pub tun: bool,
    pub log_connections: bool,
    pub timeout: u16,
    pub bypass_lan: bool,
    pub direct_domains: String,
    pub dns: IpAddr,
    pub resolve_domains: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_start: false,
            tun: false,
            log_connections: true,
            timeout: 10,
            bypass_lan: false,
            direct_domains: String::new(),
            dns: IpAddr::from([1, 1, 1, 1]),
            resolve_domains: false,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=120).contains(&self.timeout) {
            return Err("Connection timeout must be between 1 and 120 seconds.".into());
        }
        for domain in self.direct_domains.split_whitespace() {
            if !matches!(
                rustls::pki_types::ServerName::try_from(domain),
                Ok(rustls::pki_types::ServerName::DnsName(_))
            ) {
                return Err(format!("Invalid direct domain: {domain}"));
            }
        }
        Ok(())
    }
}

pub(super) fn validate_listen(addr: SocketAddr) -> Result<SocketAddr, String> {
    if !addr.ip().is_loopback() {
        return Err("SOCKS5 listener must use a loopback address.".into());
    }
    Ok(addr)
}

#[derive(PartialEq)]
pub(super) enum Tab {
    Service,
    Connection,
    Routing,
    Dns,
}

pub(super) struct Form {
    pub settings: Settings,
    pub listen: String,
    dns: String,
    tab: Tab,
    pub error: String,
}

impl Form {
    pub fn new(book: &super::store::Book) -> Self {
        Self {
            settings: book.settings.clone(),
            listen: book.listen.to_string(),
            dns: book.settings.dns.to_string(),
            tab: Tab::Connection,
            error: String::new(),
        }
    }

    pub fn apply(&mut self, book: &mut super::store::Book) -> Result<(), String> {
        let listen = self
            .listen
            .trim()
            .parse()
            .map_err(|_| "SOCKS5 listener must be a loopback IP and port (for example 127.0.0.1:1080).")?;
        let listen = validate_listen(listen)?;
        let dns = self
            .dns
            .trim()
            .parse()
            .map_err(|_| "DNS server must be an IP address.")?;
        self.settings.validate()?;
        self.settings.dns = dns;
        book.listen = listen;
        book.settings = self.settings.clone();
        Ok(())
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            for (tab, name) in [
                (Tab::Service, "Service"),
                (Tab::Connection, "Connection"),
                (Tab::Routing, "Routing"),
                (Tab::Dns, "DNS"),
            ] {
                ui.selectable_value(&mut self.tab, tab, name);
            }
        });
        ui.add_space(6.0);
        ScrollArea::vertical()
            .id_salt("settings-fields")
            .max_height((ui.ctx().content_rect().height() - 220.0).max(140.0))
            .show(ui, |ui| match self.tab {
                Tab::Service => {
                    ui.checkbox(&mut self.settings.auto_start, "Connect the first profile on app launch");
                    ui.checkbox(
                        &mut self.settings.log_connections,
                        "Include connection destinations in activity logs",
                    );
                }
                Tab::Connection => {
                    ui.label("SOCKS5 listener");
                    ui.text_edit_singleline(&mut self.listen);
                    ui.horizontal(|ui| {
                        ui.label("Connection timeout");
                        ui.add(
                            egui::DragValue::new(&mut self.settings.timeout)
                                .range(1..=120)
                                .suffix(" s"),
                        );
                    });
                }
                Tab::Routing => {
                    ui.checkbox(&mut self.settings.tun, "Route system traffic through TUN");
                    ui.checkbox(
                        &mut self.settings.bypass_lan,
                        "Connect directly to private IP addresses",
                    );
                    ui.label("Direct domain suffixes · one per line");
                    ui.text_edit_multiline(&mut self.settings.direct_domains);
                }
                Tab::Dns => {
                    ui.label("DNS server IP");
                    ui.text_edit_singleline(&mut self.dns);
                    ui.label("DNS queries from TUN use this resolver through the proxy.");
                    ui.checkbox(
                        &mut self.settings.resolve_domains,
                        "Use this resolver for SOCKS domain requests",
                    );
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::desktop::store::Book;

    #[test]
    fn an_invalid_setting_leaves_the_entire_book_unchanged_and_can_be_corrected() {
        let mut book = Book::default();
        let original = toml::to_string(&book).unwrap();
        let mut form = Form::new(&book);
        form.settings.auto_start = true;
        for (listen, dns, timeout, domains, error) in [
            ("localhost", "::1", 1, "", "listener"),
            ("0.0.0.0:1080", "::1", 1, "", "loopback"),
            ("[::]:1080", "::1", 1, "", "loopback"),
            ("[::1]:0", "example.test", 1, "", "DNS"),
            ("[::1]:0", "::1", 0, "", "timeout"),
            ("[::1]:0", "::1", 121, "", "timeout"),
            ("[::1]:0", "::1", 1, "valid.test\nbad/host", "domain"),
            ("[::1]:0", "::1", 1, "127.0.0.1", "domain"),
        ] {
            form.listen = listen.into();
            form.dns = dns.into();
            form.settings.timeout = timeout;
            form.settings.direct_domains = domains.into();
            assert!(form.apply(&mut book).unwrap_err().contains(error), "{error}");
            assert_eq!(toml::to_string(&book).unwrap(), original);
            assert_eq!(form.settings.dns, book.settings.dns);
        }
        form.listen = " [::1]:0 ".into();
        form.dns = " 2001:db8::1 ".into();
        form.settings.direct_domains = "Example.TEST.\nother.test".into();
        for timeout in [1, 120] {
            form.settings.timeout = timeout;
            form.apply(&mut book).unwrap();
            assert_eq!(book.settings.timeout, timeout);
            assert!(book.settings.auto_start);
            assert_eq!(book.listen, "[::1]:0".parse().unwrap());
            assert_eq!(book.settings.dns, "2001:db8::1".parse::<IpAddr>().unwrap());
        }
    }
}
