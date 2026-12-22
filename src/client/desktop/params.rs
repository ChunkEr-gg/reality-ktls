use super::store::SavedProfile;
use eframe::egui::{self, Ui};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Params {
    pub host: String,
    pub port: String,
    pub uuid: String,
    pub query: BTreeMap<String, String>,
    pub pin: String,
    fragment: String,
}

impl Params {
    pub fn from_profile(profile: &SavedProfile) -> Self {
        // Stored links have passed Profile::parse on load and import.
        let (link, fragment) = profile.link.split_once('#').unwrap_or((&profile.link, ""));
        let without_scheme = link.strip_prefix("vless://").unwrap_or(link);
        let (authority, query) = without_scheme.split_once('?').unwrap();
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (uuid, address) = authority.split_once('@').unwrap();
        let (host, port) = crate::config::split_host_port(address).unwrap();
        let mut query: BTreeMap<_, _> = form_urlencoded::parse(query.as_bytes()).into_owned().collect();
        let pin = profile
            .pin
            .clone()
            .or_else(|| query.get("pinnedPeerCertSha256").filter(|v| !v.is_empty()).cloned())
            .unwrap_or_default();
        query.remove("pinnedPeerCertSha256");
        if query.get("sni").is_none_or(|s| s.trim().is_empty()) && !profile.details.sni.is_empty() {
            query.insert("sni".into(), profile.details.sni.clone());
        }
        Self {
            host: host.into(),
            port: port.to_string(),
            uuid: uuid.into(),
            query,
            pin,
            fragment: fragment.into(),
        }
    }

    pub fn link(&self) -> Result<String, String> {
        let host = self.host.trim();
        if rustls::pki_types::ServerName::try_from(host).is_err() {
            return Err("Enter a valid server host or IP address.".into());
        }
        if crate::util::parse_uuid(self.uuid.trim()).is_none() {
            return Err("Invalid VLESS UUID.".into());
        }
        let port: u16 = self
            .port
            .trim()
            .parse()
            .ok()
            .filter(|&p| p > 0)
            .ok_or("Invalid server port.")?;
        let authority = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let reality = self.query.get("security").is_some_and(|s| s == "reality");
        let mut query = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &self.query {
            let v = v.trim();
            if v.is_empty()
                || (reality && k == "alpn")
                || (!reality && matches!(k.as_str(), "pbk" | "sid" | "flow" | "fp"))
            {
                continue;
            }
            query.append_pair(k, v);
        }
        Ok(format!(
            "vless://{}@{authority}:{port}?{}#{}",
            self.uuid.trim(),
            query.finish(),
            self.fragment
        ))
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        field(ui, "Server host", &mut self.host, false);
        field(ui, "Port", &mut self.port, false);
        field(ui, "User UUID", &mut self.uuid, true);
        let security = self.query.entry("security".into()).or_default();
        ui.horizontal(|ui| {
            ui.label("Security");
            for mode in ["reality", "tls"] {
                ui.selectable_value(security, mode.into(), mode.to_uppercase());
            }
        });
        let reality = security == "reality";
        field(
            ui,
            "Server name (SNI)",
            self.query.entry("sni".into()).or_default(),
            false,
        );
        if reality {
            field(ui, "Public key", self.query.entry("pbk".into()).or_default(), false);
            field(ui, "Short ID", self.query.entry("sid".into()).or_default(), false);
            let flow = self.query.entry("flow".into()).or_default();
            let mut vision = !flow.is_empty();
            if ui.checkbox(&mut vision, "Vision flow").changed() {
                *flow = if vision {
                    "xtls-rprx-vision".into()
                } else {
                    String::new()
                };
            }
        } else {
            field(
                ui,
                "ALPN (comma separated)",
                self.query.entry("alpn".into()).or_default(),
                false,
            );
            field(ui, "TLS certificate pin", &mut self.pin, false);
        }
    }
}

fn field(ui: &mut Ui, name: &str, value: &mut String, secret: bool) {
    let label = ui.label(name);
    ui.add(
        egui::TextEdit::singleline(value)
            .password(secret)
            .desired_width(f32::INFINITY),
    )
    .labelled_by(label.id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_leading_e_uuid_trailing_slash_and_strips_alpn_for_reality() {
        let uuid = "eeeeeeee-1111-4111-8111-111111111111";
        let uri = format!("vless://{uuid}@example.com:443/?security=tls&alpn=h2&sni=example.com#Node");
        let profile = SavedProfile::new("", &uri, "").unwrap();
        let mut p = Params::from_profile(&profile);
        assert_eq!(p.uuid, uuid);
        assert_eq!(p.host, "example.com");
        assert_eq!(p.port, "443");
        // Switching to REALITY drops TLS-only `alpn`.
        p.query.insert("security".into(), "reality".into());
        p.query
            .insert("pbk".into(), "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY".into());
        let rebuilt = p.link().unwrap();
        assert!(!rebuilt.contains("alpn="), "{rebuilt}");
        assert!(rebuilt.starts_with(&format!("vless://{uuid}@example.com:443?")));
        p.port = "0".into();
        assert!(p.link().is_err());
    }
}
