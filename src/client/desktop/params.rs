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
        let parsed = &profile.details.parsed;
        Self {
            host: parsed.host.clone(),
            port: parsed.port.to_string(),
            uuid: parsed.uuid_text.clone(),
            query: parsed.query.clone(),
            pin: profile
                .effective_pin()
                .map(|pin| crate::util::hex(&pin))
                .unwrap_or_default(),
            fragment: parsed.fragment.clone(),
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
            if (reality && k == "alpn") || (!reality && matches!(k.as_str(), "pbk" | "sid" | "flow")) {
                continue;
            }
            // Normalize fields this form owns and keep extension values verbatim.
            if matches!(k.as_str(), "sni" | "alpn" | "pbk" | "sid" | "flow") {
                let v = v.trim();
                if !v.is_empty() {
                    query.append_pair(k, v);
                }
            } else {
                query.append_pair(k, v);
            }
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
    fn editing_preserves_an_ipv6_authority_and_opaque_extensions() {
        let link = format!(
            "vless://eeeeeeee-1111-4111-8111-111111111111@[::1]:443/?security=tls&sni=server.test&extra=%20a%3Db%7C%20&empty=&pinnedPeerCertSha256={}#Test%20%23one",
            "AB".repeat(32),
        );
        let profile = SavedProfile::new("", &link, "").unwrap();
        let params = Params::from_profile(&profile);
        let edited = params.link().unwrap();
        assert!(edited.contains("@[::1]:443?"));
        assert!(edited.ends_with("#Test%20%23one"));
        assert!(!edited.contains("pinnedPeerCertSha256"));
        let updated = SavedProfile::new("", &edited, &params.pin).unwrap();
        assert_eq!(updated.details.parsed.query, profile.details.parsed.query);
        assert_eq!(updated.effective_pin(), profile.effective_pin());
        assert_eq!(updated.label, "Test #one");
    }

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
