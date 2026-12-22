//! `reality-ktls menu`: a numbered management menu.

use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::path::Path;

use super::doc::Doc;
use super::system::{self, SERVICE};
use super::term::{Color, Res, Term};
use super::{actions, files, show_cover_report, valid_address, valid_user_name};
use crate::config::Config;
use crate::util;

const ITEMS: &[(&str, &[(&str, &str)])] = &[
    (
        "Users",
        &[
            ("1", "List users"),
            ("2", "Show share links"),
            ("3", "Add a user"),
            ("4", "Remove a user"),
        ],
    ),
    (
        "Service",
        &[
            ("5", "Status"),
            ("6", "Start"),
            ("7", "Stop"),
            ("8", "Restart"),
            ("9", "Reload the config (connections stay up)"),
            ("10", "Follow the logs (Ctrl+C to return)"),
            ("11", "Start at boot: on/off"),
        ],
    ),
    (
        "Settings",
        &[
            ("12", "Check the configuration"),
            ("13", "Check the cover sites"),
            ("14", "Change the port"),
            ("15", "Change the public address (share links)"),
            ("16", "Change the log level"),
            ("17", "Block or allow BitTorrent"),
            ("18", "Edit the config file"),
        ],
    ),
    (
        "Install",
        &[
            ("19", "Run the setup wizard"),
            ("20", "Install or update the service"),
            ("21", "Uninstall the service"),
            ("22", "Install or renew the kTLS certificate"),
        ],
    ),
];

fn load(path: &Path) -> Res<(Doc, Config)> {
    let (text, config) = super::snapshot(path)?;
    Ok((Doc::new(&text)?, config))
}

fn header<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) {
    t.blank();
    t.banner(&[&format!("reality-ktls {}  ·  management", env!("CARGO_PKG_VERSION"))]);
    let row = |t: &mut Term<R, W>, k: &str, v: &str| {
        let k = t.paint(Color::Dim, &format!("{k:<9}"));
        t.say(&format!("  {k} {v}"));
    };
    let service = match system::status() {
        None => t.paint(Color::Dim, "no systemd"),
        Some(s) if !system::unit_installed() && s.active != "active" => t.paint(Color::Yellow, "not installed"),
        Some(s) => {
            let dot = match s.active.as_str() {
                "active" => t.paint(Color::Green, "● running"),
                "failed" => t.paint(Color::Red, "● failed"),
                other => t.paint(Color::Yellow, &format!("● {other}")),
            };
            let since = if s.active == "active" && !s.since.is_empty() {
                format!(" since {}", s.since)
            } else {
                String::new()
            };
            let boot = if s.enabled == "enabled" {
                "starts at boot"
            } else {
                "manual start"
            };
            format!("{dot}{since} · {boot}")
        }
    };
    row(t, "Service", &service);
    match crate::config::load(path) {
        Ok(c) => {
            let ok = t.paint(Color::Green, "valid");
            row(t, "Config", &format!("{} ({ok})", path.display()));
            let mut paths = Vec::new();
            if let Some(r) = &c.reality {
                paths.push(format!("REALITY as {}", r.server_names.join(", ")));
            }
            if let Some(k) = &c.ktls {
                paths.push(format!("kTLS on {}", k.domains.join(", ")));
            }
            row(t, "Serves", &paths.join(" · "));
            let listen: Vec<String> = c.listen.iter().map(|a| a.to_string()).collect();
            let kernel = if system::tls_module_loaded() {
                "kernel TLS ready"
            } else {
                "kernel TLS off (no tls module)"
            };
            row(
                t,
                "Listen",
                &format!("{} · {} user(s) · {kernel}", listen.join(", "), c.users.len()),
            );
        }
        Err(e) => {
            let bad = t.paint(Color::Red, &e);
            row(t, "Config", &format!("{} — {bad}", path.display()));
        }
    }
    for (title, items) in ITEMS {
        let title = t.paint(Color::Cyan, title);
        t.say(&format!(" {title}"));
        for (n, label) in *items {
            let n = t.paint(Color::Green, &format!("{n:>3}."));
            t.say(&format!(" {n} {label}"));
        }
    }
    let n = t.paint(Color::Green, "  0.");
    t.say(&format!(" {n} Exit"));
}

/// Opens the menu, offering setup when there is no config yet.
pub fn command(path: &Path) -> Res<()> {
    if !super::term::stdin_is_tty() {
        return Err("the menu is interactive; run it in a terminal".into());
    }
    let mut t = super::term::std_term();
    if !path.exists() {
        t.warn(&format!("There is no config at {}.", path.display()));
        if t.confirm("Run the setup wizard now?", true)? {
            return super::setup::command(path);
        }
        return Ok(());
    }
    run(&mut t, path)
}

pub fn run<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    loop {
        header(t, path);
        let Ok(choice) = t.ask("Choose", None) else {
            return Ok(());
        };
        let r = match choice.as_str() {
            "0" | "q" | "exit" => return Ok(()),
            "" => continue,
            "1" => list_users(t, path),
            "2" => share(t, path),
            "3" => add_user(t, path),
            "4" => remove_user(t, path),
            "5" => system::run_foreground("systemctl", &["status", SERVICE, "--no-pager"]),
            "6" => actions::start_service(t),
            "7" => service(t, "stop"),
            "8" => service(t, "restart"),
            "9" => actions::reload(t, path),
            "10" => logs(path),
            "11" => toggle_boot(t),
            "12" => check(t, path),
            "13" => check_covers(t, path),
            "14" => change_port(t, path),
            "15" => change_address(t, path),
            "16" => change_log_level(t, path),
            "17" => toggle_bittorrent(t, path),
            "18" => edit(t, path),
            "19" => {
                if !system::is_root() {
                    t.warn("Without root, setup cannot install the service.");
                }
                return super::setup::command(path);
            }
            "20" => install(t, path),
            "21" => uninstall(t, path),
            "22" => certificate(t, path),
            other => Err(format!("no item `{other}`")),
        };
        if let Err(e) = r {
            t.err(&e);
        }
        t.pause();
    }
}

fn service<R: BufRead, W: Write>(t: &mut Term<R, W>, verb: &str) -> Res<()> {
    system::systemctl(&[verb, SERVICE])?;
    t.ok(&format!("{verb}: done"));
    Ok(())
}

fn logs(path: &Path) -> Res<()> {
    match crate::config::load(path).ok().and_then(|c| c.log_file) {
        Some(f) => system::run_foreground("tail", &["-n", "50", "-F", "--", &f.path.display().to_string()]),
        None => system::run_foreground("journalctl", &["-u", SERVICE, "-n", "50", "-f", "-o", "cat"]),
    }
}

fn toggle_boot<R: BufRead, W: Write>(t: &mut Term<R, W>) -> Res<()> {
    let enabled = system::status().is_some_and(|s| s.enabled == "enabled");
    let verb = if enabled { "disable" } else { "enable" };
    system::systemctl(&[verb, SERVICE])?;
    t.ok(if enabled {
        "the service no longer starts at boot"
    } else {
        "the service starts at boot"
    });
    Ok(())
}

fn user_names(c: &Config) -> Vec<&str> {
    c.users.iter().map(|u| u.name.as_str()).collect()
}

fn list_users<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let c = crate::config::load(path)?;
    let head = t.paint(Color::Dim, &format!("  {:<20} {:<36}  {}", "name", "uuid", "short id"));
    t.say(&head);
    for u in &c.users {
        let sid = if c.reality.is_some() {
            util::hex(&u.short_id)
        } else {
            "-".into()
        };
        t.say(&format!("  {:<20} {}  {sid}", u.name, util::format_uuid(&u.uuid)));
    }
    Ok(())
}

/// The address for links: the config's, or asked for (and optionally saved).
fn link_address<R: BufRead, W: Write>(
    t: &mut Term<R, W>,
    path: &Path,
    source: &str,
    c: &Config,
) -> Res<Option<String>> {
    if c.public_address.is_some() || c.reality.is_none() {
        return Ok(None);
    }
    t.note("REALITY links need the server's public address.");
    let a = t.ask_valid("Public address", None, |s| valid_address(s).map(|()| s.to_owned()))?;
    if t.confirm("Save it as public_address?", true)? {
        let mut doc = Doc::new(source)?;
        doc.set(None, "public_address", a.as_str())?;
        actions::save(t, path, &doc)?;
    }
    Ok(Some(a))
}

fn share<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let (source, c) = super::snapshot(path)?;
    let mut names = user_names(&c);
    let name = if names.len() > 1 {
        names.push("Everyone");
        let i = t.choose("Links for", &names, 0)?;
        c.users.get(i).map(|u| u.name.as_str())
    } else {
        None
    };
    let address = link_address(t, path, &source, &c)?;
    actions::print_links(t, &c, name, address.as_deref());
    Ok(())
}

fn add_user<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let (source, c) = super::snapshot(path)?;
    let taken: HashSet<_> = c.users.iter().map(|u| u.name.as_str()).collect();
    let default = super::suggest_user(1, |name| taken.contains(name));
    let name = t.ask_valid("Name", Some(&default), |s| {
        valid_user_name(s)?;
        if taken.contains(s) {
            return Err(format!("`{s}` already exists"));
        }
        Ok(s.to_owned())
    })?;
    let generated = util::format_uuid(&util::random_uuid());
    let uuid = t.ask_valid("UUID", Some(&generated), |s| {
        util::parse_uuid(s)
            .map(|u| util::format_uuid(&u))
            .ok_or_else(|| "not a UUID".to_owned())
    })?;
    let mut doc = Doc::new(&source)?;
    doc.add_user(&name, &uuid)?;
    let Some(action) = actions::save(t, path, &doc)? else {
        return Ok(());
    };
    actions::apply(t, path, action)?;
    let (source, c) = super::snapshot(path)?;
    let address = link_address(t, path, &source, &c)?;
    actions::print_links(t, &c, Some(&name), address.as_deref());
    Ok(())
}

fn remove_user<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let (mut doc, c) = load(path)?;
    if c.users.len() == 1 {
        return Err("this is the only user; add another first".into());
    }
    let names = user_names(&c);
    let name = names[t.choose("Remove which user", &names, 0)?];
    if !t.confirm(&format!("Remove {name}? Their links stop working"), false)? {
        return Ok(());
    }
    if !doc.remove_user(name) {
        return Err(format!("could not find `{name}` in the file"));
    }
    if let Some(action) = actions::save(t, path, &doc)? {
        actions::apply(t, path, action)?;
    }
    Ok(())
}

fn check<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let config = crate::config::load(path)?;
    let standalone = crate::config::check_monitor_bind(&config);
    crate::server::preflight(&config)?;
    match standalone {
        Ok(()) => t.ok("the configuration is valid"),
        Err(conflict) => t.warn(&format!(
            "Standalone startup would fail: {conflict}. With socket activation, check the inherited listeners."
        )),
    }
    Ok(())
}

fn check_covers<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let c = crate::config::load(path)?;
    let r = c.reality.as_ref().ok_or("there is no [reality] section")?;
    let targets = crate::check_cover::targets_from_config(r, None);
    let addrs = crate::net::LocalAddrs::new();
    let own = crate::check_cover::Own {
        addrs: &addrs,
        listen: &c.listen,
    };
    t.say("Probing ...");
    let (trusted, reports) = crate::check_cover::check(&targets, &own);
    if !trusted {
        t.warn("no system CA bundle found; certificates are not checked for trust");
    }
    for (target, lines) in targets.iter().zip(&reports) {
        let head = t.paint(Color::Bold, &format!("{} (sni {})", target.addr, target.sni));
        t.say(&head);
        show_cover_report(t, lines);
    }
    Ok(())
}

fn change_port<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let (mut doc, mut c) = load(path)?;
    // One port for every listener is the usual case, and they move together.
    // Listeners on different ports are changed one at a time: moving them all
    // to one port would bind the same address twice.
    let one_port = c.listen.windows(2).all(|w| w[0].port() == w[1].port());
    let which = if one_port {
        None
    } else {
        let labels: Vec<String> = c.listen.iter().map(ToString::to_string).collect();
        let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
        Some(t.choose("Change which listener", &refs, 0)?)
    };
    let current_port = c.listen[which.unwrap_or(0)].port();
    let current = current_port.to_string();
    let port = t.ask_valid("New port", Some(&current), |s| match s.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err("enter a port from 1 to 65535".into()),
    })?;
    if port == current_port {
        t.note("Port unchanged.");
        return Ok(());
    }
    for (i, address) in c.listen.iter_mut().enumerate() {
        if which.is_none_or(|w| w == i) {
            address.set_port(port);
        }
    }
    let listen: Vec<String> = c.listen.iter().map(ToString::to_string).collect();
    doc.set(None, "listen", toml_edit::Array::from_iter(listen))?;
    if let Some(action) = actions::save(t, path, &doc)? {
        t.note("Remember to open the new port in the firewall.");
        actions::apply(t, path, action)?;
    }
    Ok(())
}

fn change_address<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let (mut doc, c) = load(path)?;
    let current = c.public_address.clone().unwrap_or_default();
    // Empty input keeps the current value, so removal needs its own answer.
    let a = t.ask_valid("Public address (- to remove)", Some(&current), |s| {
        if s.is_empty() || s == "-" {
            Ok(String::new())
        } else {
            valid_address(s).map(|()| s.to_owned())
        }
    })?;
    if a == current {
        t.note("Public address unchanged.");
        return Ok(());
    }
    if a.is_empty() {
        doc.unset(None, "public_address");
    } else {
        doc.set(None, "public_address", a.as_str())?;
    }
    // Only share links use it; nothing to reload.
    actions::save(t, path, &doc).map(drop)
}

fn change_log_level<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let (mut doc, c) = load(path)?;
    let levels = ["error", "warn", "info", "debug"];
    let i = t.choose(
        "Log level",
        &["error", "warn", "info (one line per session)", "debug"],
        usize::from(c.log_level),
    )?;
    if i == usize::from(c.log_level) {
        t.note("Log level unchanged.");
        return Ok(());
    }
    doc.set(None, "log_level", levels[i])?;
    if let Some(action) = actions::save(t, path, &doc)? {
        actions::apply(t, path, action)?;
    }
    Ok(())
}

fn toggle_bittorrent<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let (mut doc, c) = load(path)?;
    let on = c.outbound.block.bittorrent;
    let q = if on {
        "BitTorrent is blocked. Allow it?"
    } else {
        "BitTorrent is allowed. Block it?"
    };
    if !t.confirm(q, true)? {
        return Ok(());
    }
    doc.set_bittorrent_block(!on)?;
    if let Some(action) = actions::save(t, path, &doc)? {
        actions::apply(t, path, action)?;
    }
    Ok(())
}

fn edit<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .ok()
        .map(|e| e.trim().to_owned())
        .filter(|e| !e.is_empty())
        .or_else(|| {
            ["nano", "vim", "vi"]
                .into_iter()
                .find(|e| system::have(e))
                .map(str::to_owned)
        })
        .ok_or("no editor found; set EDITOR")?;
    edit_with(t, path, &editor)
}

fn edit_with<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path, editor: &str) -> Res<()> {
    let before = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Isolate swap files and editor-created backups along with the draft.
    // The config parser still resolves paths relative to the live config.
    let dir = tempfile::Builder::new()
        .prefix("reality-ktls-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .map_err(|e| format!("creating editor directory: {e}"))?;
    let draft = dir.path().join("config.toml");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&draft)
            .map_err(|e| e.to_string())?;
        file.write_all(before.as_bytes()).map_err(|e| e.to_string())?;
    }
    // EDITOR may carry arguments ("code --wait").
    let mut parts = editor.split_whitespace();
    let cmd = parts.next().unwrap_or("vi");
    let mut args: Vec<String> = parts.map(str::to_owned).collect();
    args.push(draft.display().to_string());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    system::run_foreground_checked(cmd, &refs)?;
    let after = std::fs::read_to_string(&draft).map_err(|e| format!("{}: {e}", path.display()))?;
    if after == before {
        t.note("No changes.");
        return Ok(());
    }
    let base = path.parent().unwrap_or(Path::new("."));
    let result = crate::config::parse(&after, base).and_then(|config| {
        let apply = actions::check_edit_bindings(t, &config, &before)?;
        crate::server::preflight(&config)?;
        Ok(apply)
    });
    let apply = match result {
        Ok(action) => Some(action),
        Err(e) => {
            t.err(&format!("the edited config is invalid: {e}"));
            if t.confirm("Keep the previous version and discard this draft?", true)? {
                t.ok("The original file is unchanged.");
                return Ok(());
            }
            None
        }
    };
    let backup = files::edit(path, &before, &after)?;
    t.note(&format!("The previous version is kept at {}.", backup.display()));
    match apply {
        None => {
            t.warn("Saved the invalid draft without applying it.");
            Ok(())
        }
        Some(actions::EditApply::Manual) => {
            t.note("The repaired config is on disk. Check the occupied address before applying it.");
            Ok(())
        }
        Some(action) => {
            t.ok("the edited config passed validation");
            actions::apply(t, path, action)
        }
    }
}

fn install<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let config = crate::config::load(path).ok();
    actions::install_service(t, path, config.as_ref(), false)?;
    if t.confirm("Start (or restart) it now?", true)? {
        actions::start_service(t)?;
    }
    Ok(())
}

fn uninstall<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    if !system::is_root() {
        return Err("uninstalling needs root (sudo)".into());
    }
    if !t.confirm("Stop the service and remove its systemd unit?", false)? {
        return Ok(());
    }
    let tuned = system::tuning_installed();
    system::remove_unit()?;
    t.ok("the service is stopped and removed");
    if tuned {
        t.note(&format!(
            "{} is removed; its settings stay in effect until a reboot.",
            system::SYSCTL_PATH
        ));
    }
    t.note(&format!(
        "Kept: {} (keys, users) and {}. Delete them by hand if you no longer need them;",
        path.display(),
        system::BIN_PATH
    ));
    if Path::new(actions::HOOK_PATH).exists() {
        t.note(&format!("The certbot renewal hook {} is kept too.", actions::HOOK_PATH));
    }
    if Path::new(system::HOOK_BIN_PATH).exists() {
        t.note(&format!(
            "The certbot renewal hook's copy {} is kept too.",
            system::HOOK_BIN_PATH
        ));
    }
    t.note(&format!("the account can go with `userdel {}`.", system::ACCOUNT));
    Ok(())
}

/// Installs or renews the kTLS certificate, alone: the rest of the config
/// stays as it is. A valid certificate is still renewed through certbot,
/// which decides whether it is due.
fn certificate<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    let c = crate::config::load(path)?;
    if c.ktls.is_none() {
        t.note("There is no [ktls] section; REALITY needs no certificate.");
        return Ok(());
    }
    actions::offer_certbot_hook(t, &c, path, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::term::tests::{output, scripted};

    /// A throwaway menu configuration. The directory is removed on drop, so a
    /// failing assertion (which unwinds before any explicit cleanup) leaves
    /// nothing behind in the temp directory.
    struct TempConfig {
        path: std::path::PathBuf,
    }

    impl std::ops::Deref for TempConfig {
        type Target = std::path::Path;
        fn deref(&self) -> &Self::Target {
            &self.path
        }
    }

    impl AsRef<std::path::Path> for TempConfig {
        fn as_ref(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl Drop for TempConfig {
        fn drop(&mut self) {
            if let Some(dir) = self.path.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    fn temp_config(name: &str) -> TempConfig {
        let dir = std::env::temp_dir().join(format!("rk-menu-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (private, _) = crate::crypto::generate_x25519();
        let text = format!(
            "listen = [\"[::]:443\"]\npublic_address = \"203.0.113.7\"\n\n[reality]\nprivate_key = \"{}\"\ncovers = [\"127.0.0.1:1\"]\nserver_names = [\"cover.test\"]\n\n[[users]]\nname = \"alice\"\nuuid = \"{}\"\n",
            util::base64url_encode(&private),
            util::format_uuid(&util::random_uuid())
        );
        let path = dir.join("config.toml");
        std::fs::write(&path, text).unwrap();
        TempConfig { path }
    }

    #[test]
    fn saving_an_address_cannot_overwrite_a_change_during_the_prompt() {
        let path = temp_config("link-conflict");
        let (mut doc, _) = load(&path).unwrap();
        doc.unset(None, "public_address");
        let original = doc.text();
        std::fs::write(&path, &original).unwrap();
        let config = crate::config::load(&path).unwrap();
        doc.set(None, "public_address", "other.example.org").unwrap();
        std::fs::write(&path, doc.text()).unwrap();
        let mut t = scripted("new.example.org\ny\n");
        let error = link_address(&mut t, &path, &original, &config).unwrap_err();
        assert!(error.contains("changed since it was read"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
        assert!(!files::backup_path(&path).exists());
    }

    #[test]
    fn everyone_prints_the_same_links_as_individual_choices_in_file_order() {
        let path = temp_config("everyone");
        let (mut doc, _) = load(&path).unwrap();
        doc.add_user("bob", &util::format_uuid(&util::random_uuid())).unwrap();
        std::fs::write(&path, doc.text()).unwrap();
        let select = |answer| {
            let mut t = scripted(answer);
            share(&mut t, &path).unwrap();
            let text = output(&t);
            text.split_once("Links for [1]: ").unwrap().1.to_owned()
        };
        let alice = select("1\n");
        let bob = select("2\n");
        assert!(alice.starts_with("alice (reality)\n  vless://"));
        assert!(bob.starts_with("bob (reality)\n  vless://"));
        assert_eq!(select("3\n"), format!("{alice}{bob}"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
    }

    #[test]
    fn default_user_name_fills_the_first_gap_and_rejects_a_taken_name() {
        let path = temp_config("user-gap");
        let (mut doc, _) = load(&path).unwrap();
        for name in ["user3", "user1", "user02"] {
            doc.add_user(name, &util::format_uuid(&util::random_uuid())).unwrap();
        }
        std::fs::write(&path, doc.text()).unwrap();
        let mut t = scripted("user3\n");
        assert!(add_user(&mut t, &path).is_err());
        let text = output(&t);
        assert_eq!(text.matches("Name [user2]").count(), 2, "{text}");
        assert!(text.contains("already exists"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
    }

    #[test]
    fn external_edits_are_private_and_never_overwrite_a_concurrent_change() {
        let path = temp_config("external-conflict");
        let editor = path.with_extension("sh");
        std::fs::write(
            &editor,
            r#"set -eu
test "$1" != "$2"
test "$(stat -c %a "$2")" = 600
echo '# editor' >> "$2"
echo '# another writer' >> "$1"
"#,
        )
        .unwrap();
        let mut t = scripted("n\n");
        let result = edit_with(&mut t, &path, &format!("sh {} {}", editor.display(), path.display()));
        assert!(result.unwrap_err().contains("changed since it was read"));
        let live = std::fs::read_to_string(&path).unwrap();
        assert!(live.contains("another writer") && !live.contains("# editor"));
        assert!(!files::backup_path(&path).exists());
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 2);
    }

    #[test]
    fn a_failed_editor_cannot_modify_the_live_config() {
        let path = temp_config("editor-failed");
        let before = std::fs::read(&path).unwrap();
        let editor = path.with_extension("sh");
        std::fs::write(&editor, "echo '# unsaved' >> \"$1\"\nexit 1\n").unwrap();
        let mut t = scripted("n\n");
        assert!(edit_with(&mut t, &path, &format!("sh {}", editor.display())).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!files::backup_path(&path).exists());
    }

    #[test]
    fn two_writers_cannot_both_commit_the_same_original() {
        let path = temp_config("two-writers");
        let original = std::fs::read_to_string(&path).unwrap();
        let start = std::sync::Barrier::new(2);
        let writes = std::thread::scope(|scope| {
            let workers = ["warn", "error"].map(|level| {
                let mut doc = Doc::new(&original).unwrap();
                doc.set(None, "log_level", level).unwrap();
                let (path, start) = (&path, &start);
                scope.spawn(move || {
                    start.wait();
                    actions::save(&mut scripted(""), path, &doc)
                })
            });
            workers.map(|worker| worker.join().unwrap())
        });
        assert_eq!(
            writes
                .iter()
                .filter(|r| matches!(r, Ok(Some(actions::EditApply::Reload))))
                .count(),
            1,
            "{writes:?}"
        );
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), original);
        assert!(crate::config::load(&path).unwrap().log_level < 2);
    }

    #[test]
    fn saves_replace_the_target_atomically_and_keep_a_symlink() {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let path = temp_config("linked");
        let link = path.with_extension("link");
        std::os::unix::fs::symlink(path.file_name().unwrap(), &link).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let mut old = std::fs::File::open(&link).unwrap();
        let before = old.metadata().unwrap();
        let (mut doc, _) = load(&link).unwrap();
        doc.set(None, "log_level", "warn").unwrap();
        assert_eq!(
            actions::save(&mut scripted(""), &link, &doc).unwrap(),
            Some(actions::EditApply::Reload)
        );
        let mut snapshot = String::new();
        old.read_to_string(&mut snapshot).unwrap();
        assert_eq!(
            snapshot,
            doc.source(),
            "an open reader must retain its entire old snapshot"
        );
        assert!(link.is_symlink());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
        let after = path.metadata().unwrap();
        assert_eq!(
            (before.uid(), before.gid(), before.mode()),
            (after.uid(), after.gid(), after.mode())
        );
        assert_eq!(
            std::fs::read_to_string(files::backup_path(&link)).unwrap(),
            doc.source()
        );
    }

    #[test]
    fn a_deleted_config_is_a_conflict() {
        let path = temp_config("removed");
        let (doc, _) = load(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(actions::save(&mut scripted(""), &path, &doc).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn users_are_added_listed_and_removed_through_the_menu() {
        let path = temp_config("users");
        // Add bob with the generated uuid, list, remove alice (confirm), exit.
        let mut t = scripted("3\nbob\n\n\n1\n\n4\n1\ny\n\n0\n");
        run(&mut t, &path).unwrap();
        let out = output(&t);
        assert!(out.contains("vless://"), "links shown after adding: {out}");
        assert!(out.contains("bob (reality)"), "{out}");
        let c = crate::config::load(&path).unwrap();
        let names: Vec<&str> = c.users.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["bob"]);
        assert!(files::backup_path(&path).exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_listener_change_requires_restart() {
        let path = temp_config("restart-for-listen");
        let (mut doc, _) = load(&path).unwrap();
        doc.set(None, "listen", toml_edit::Array::from_iter(["[::]:8443"]))
            .unwrap();
        assert_eq!(
            actions::save(&mut scripted(""), &path, &doc).unwrap(),
            Some(actions::EditApply::Restart)
        );
    }

    #[test]
    fn a_failed_preflight_can_be_cancelled_or_saved_without_applying() {
        let path = temp_config("preflight");
        let (mut doc, _) = load(&path).unwrap();
        doc.set(None, "log_file", ".").unwrap();
        assert_eq!(actions::save(&mut scripted("n\n"), &path, &doc).unwrap(), None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.source());
        assert!(!files::backup_path(&path).exists());
        assert_eq!(
            actions::save(&mut scripted("y\n"), &path, &doc).unwrap(),
            Some(actions::EditApply::Manual)
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
        assert_eq!(
            std::fs::read_to_string(files::backup_path(&path)).unwrap(),
            doc.source()
        );
    }

    #[test]
    fn menu_rejects_monitor_port_before_saving_or_restarting() {
        let path = temp_config("monitor-port");
        let source = format!(
            "metrics_listen = \"127.0.0.1:9108\"\n{}",
            std::fs::read_to_string(&path).unwrap()
        );
        std::fs::write(&path, &source).unwrap();
        let mut t = scripted("9108\nn\n");
        assert!(change_port(&mut t, &path).unwrap_err().contains("overlaps"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(!files::backup_path(&path).exists());
        assert!(!output(&t).contains("Restart"));
        let (mut doc, _) = load(&path).unwrap();
        doc.set(None, "listen", toml_edit::Array::from_iter(["[::]:9108"]))
            .unwrap();
        std::fs::write(&path, doc.text()).unwrap();
        let mut t = scripted("");
        check(&mut t, &path).unwrap();
        assert!(output(&t).contains("Standalone startup would fail"), "{}", output(&t));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn unchanged_activated_bindings_warn_and_preserve_unrelated_edits() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_config("activated-menu-edit");
        let source = std::fs::read_to_string(&path).unwrap();
        let source = format!("metrics_listen = \"127.0.0.1:443\"\n{source}");
        std::fs::write(&path, &source).unwrap();
        let mut doc = Doc::new(&source).unwrap();
        doc.set(None, "log_level", "debug").unwrap();
        let mut t = scripted("");
        assert_eq!(
            actions::save(&mut t, &path, &doc).unwrap(),
            Some(actions::EditApply::Reload)
        );
        assert!(output(&t).contains("Standalone startup would fail"));

        let previous = std::fs::read_to_string(&path).unwrap();
        let standalone = previous
            .lines()
            .filter(|line| !line.starts_with("metrics_listen"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(files::backup_path(&path), &standalone).unwrap();
        let editor = path.with_extension("sh");
        std::fs::write(&editor, "#!/bin/sh\nsed -i 's/debug/info/' \"$1\"\n").unwrap();
        std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut t = scripted("n\n");
        edit_with(&mut t, &path, editor.to_str().unwrap()).unwrap();
        assert!(output(&t).contains("Standalone startup would fail"));
        assert!(!output(&t).contains("Keep the previous version"));
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), standalone);
        assert_eq!(
            std::fs::read_to_string(path.with_extension("toml.previous")).unwrap(),
            previous
        );
        assert!(std::fs::read_to_string(&path).unwrap().contains("log_level = \"info\""));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    fn replace_in_editor(path: &Path, next: &str, answers: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let input = path.with_extension("fixture");
        let editor = path.with_extension("sh");
        std::fs::write(&input, next).unwrap();
        std::fs::write(&editor, "#!/bin/sh\ncp \"$1\" \"$2\"\n").unwrap();
        std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut t = scripted(answers);
        edit_with(&mut t, path, &format!("{} {}", editor.display(), input.display())).unwrap();
        output(&t)
    }

    #[test]
    fn retained_overlap_does_not_replace_the_working_backup() {
        let path = temp_config("rejected-listener-draft");
        let good = std::fs::read_to_string(&path).unwrap();
        let draft = format!("metrics_listen = \"127.0.0.1:443\"\n{good}");
        let out = replace_in_editor(&path, &draft, "n\nn\n");
        assert!(out.contains("Keep the previous version"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), draft);
        let revised = format!("log_level = \"debug\"\n{draft}");
        replace_in_editor(&path, &revised, "n\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), revised);
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
        assert_eq!(
            std::fs::read_to_string(path.with_extension("toml.previous")).unwrap(),
            draft
        );

        let mut doc = Doc::new(&revised).unwrap();
        doc.set(None, "log_level", "info").unwrap();
        assert_eq!(
            actions::save(&mut scripted(""), &path, &doc).unwrap(),
            Some(actions::EditApply::Reload)
        );
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn repairing_invalid_edits_preserves_both_bootable_snapshots() {
        let path = temp_config("editor-preserves-recovery-pair");
        let standalone = std::fs::read_to_string(&path).unwrap();
        let active = format!("metrics_listen = \"127.0.0.1:443\"\n{standalone}");
        std::fs::write(files::backup_path(&path), &standalone).unwrap();
        std::fs::write(&path, &active).unwrap();
        let invalid = format!("log_level = \"verbose\"\n{active}");
        replace_in_editor(&path, &invalid, "n\n");
        let another = format!("{invalid}# still invalid\n");
        replace_in_editor(&path, &another, "n\n");
        replace_in_editor(&path, &active, "n\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), active);
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), standalone);
        assert_eq!(
            std::fs::read_to_string(path.with_added_extension("previous")).unwrap(),
            active
        );
        assert_eq!(
            std::fs::read_to_string(path.with_added_extension("draft")).unwrap(),
            another
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn installing_certificates_protects_existing_overflow_snapshots() {
        use crate::ktls::accept::fixture::{CERT, KEY};
        let path = temp_config("overflow-certificate");
        let dir = path.parent().unwrap();
        let standalone = std::fs::read_to_string(&path).unwrap();
        std::fs::write(files::backup_path(&path), &standalone).unwrap();
        std::fs::write(path.with_added_extension("previous"), &standalone).unwrap();
        let with_cert = |name: &str| {
            standalone.replace(
                "[[users]]",
                &format!("[ktls]\ndomains = [\"test.local\"]\ncert = \"{name}.pem\"\nkey = \"key.pem\"\n\n[[users]]"),
            )
        };
        std::fs::write(dir.join("key.pem"), KEY).unwrap();
        for (name, suffix) in [("first", "incomplete"), ("second", "incomplete.1")] {
            let text = with_cert(name);
            assert_eq!(files::config_tier(&path, &text), 1);
            std::fs::write(&path, &text).unwrap();
            files::edit(&path, &text, "next").unwrap();
            assert_eq!(
                std::fs::read_to_string(path.with_added_extension(suffix)).unwrap(),
                text
            );
            std::fs::write(dir.join(format!("{name}.pem")), CERT).unwrap();
            assert_eq!(files::config_tier(&path, &text), 3);
        }
        let pending = with_cert("pending");
        std::fs::write(&path, &pending).unwrap();
        files::edit(&path, &pending, "next").unwrap();
        assert_eq!(
            std::fs::read_to_string(path.with_added_extension("incomplete.2")).unwrap(),
            pending
        );
        assert_eq!(
            std::fs::read_to_string(path.with_added_extension("incomplete.1")).unwrap(),
            with_cert("second")
        );
        assert_eq!(
            std::fs::read_to_string(path.with_added_extension("incomplete")).unwrap(),
            with_cert("first")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replacement_config_can_be_saved_after_a_non_utf8_backup() {
        let path = temp_config("menu-binary-backup");
        let original = std::fs::read_to_string(&path).unwrap();
        let backup = files::backup_path(&path);
        std::fs::write(&backup, [0xff, 0xfe, 0x23, 0]).unwrap();
        let mut doc = Doc::new(&original).unwrap();
        doc.set(None, "log_level", "debug").unwrap();
        assert_eq!(
            actions::save(&mut scripted(""), &path, &doc).unwrap(),
            Some(actions::EditApply::Reload)
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);
        // A real I/O error must still block the write.
        std::fs::remove_file(&backup).unwrap();
        std::fs::create_dir(&backup).unwrap();
        let mut second = Doc::new(&doc.text()).unwrap();
        second.set(None, "log_level", "info").unwrap();
        assert!(actions::save(&mut scripted(""), &path, &second).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), doc.text());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn repairing_a_draft_preserves_the_running_monitor() {
        let path = temp_config("repair-live-monitor");
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let good = format!(
            "metrics_listen = \"{}\"\n{}",
            held.local_addr().unwrap(),
            std::fs::read_to_string(&path).unwrap()
        );
        std::fs::write(&path, &good).unwrap();
        let bad = format!("log_level = \"verbose\"\n{good}");
        replace_in_editor(&path, &bad, "n\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
        let out = replace_in_editor(&path, &good, "n\n");
        assert!(out.contains("the edited config passed validation"), "{out}");
        assert!(!out.contains("Restart"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), good);
        // With broken TOML we cannot identify this occupied socket. Stage the
        // repaired file without offering an automatic restart or losing the backup.
        replace_in_editor(&path, "listen = [", "n\n");
        let out = replace_in_editor(&path, &good, "");
        assert!(out.contains("Check the occupied address"), "{out}");
        assert!(!out.contains("Restart"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), good);
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn editor_refuses_a_monitor_on_an_occupied_undeclared_socket() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_config("inherited-port-edit");
        let before = std::fs::read_to_string(&path).unwrap();
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = held.local_addr().unwrap();
        let editor = path.with_extension("sh");
        std::fs::write(
            &editor,
            format!("#!/bin/sh\nsed -i '1i metrics_listen = \"{addr}\"' \"$1\"\n"),
        )
        .unwrap();
        std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut t = scripted("y\n");
        edit_with(&mut t, &path, editor.to_str().unwrap()).unwrap();
        assert!(output(&t).contains("cannot bind proposed metrics_listen"));
        assert!(!output(&t).contains("Restart"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn settings_change_through_the_menu() {
        let path = temp_config("settings");
        // Port 8443, log level debug, block BitTorrent, keep the address,
        // an unknown item, then exit at end of input.
        let mut t = scripted("14\n8443\n\n16\n4\n\n17\ny\n\n15\n\n\nzz\n\n");
        run(&mut t, &path).unwrap();
        let out = output(&t);
        assert!(out.contains("no item `zz`"), "{out}");
        let c = crate::config::load(&path).unwrap();
        assert_eq!(c.listen[0].port(), 8443);
        assert_eq!(c.log_level, 3);
        assert!(c.outbound.block.bittorrent);
        // Enter at the address prompt keeps the current one ...
        assert_eq!(c.public_address.as_deref(), Some("203.0.113.7"));
        // ... and `-` removes it.
        let mut t = scripted("15\n-\n\n0\n");
        run(&mut t, &path).unwrap();
        assert_eq!(crate::config::load(&path).unwrap().public_address, None);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// Two invalid edits kept in a row: the backup still holds the last
    /// valid version, not the first invalid one.
    #[test]
    fn a_second_invalid_edit_keeps_the_good_backup() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_config("edit");
        let good = std::fs::read_to_string(&path).unwrap();
        let dir = path.parent().unwrap();
        let editor = dir.join("break.sh");
        std::fs::write(&editor, "#!/bin/sh\necho \"listen = [\\\"[::]:$$\\\"]\" > \"$1\"\n").unwrap();
        std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755)).unwrap();
        for _ in 0..2 {
            // Decline the restore both times.
            let mut t = scripted("n\n");
            edit_with(&mut t, &path, editor.to_str().unwrap()).unwrap();
            assert!(output(&t).contains("the edited config is invalid"), "{}", output(&t));
        }
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
        // A valid repair next: the invalid draft it replaces is not backed up
        // over the good copy either.
        let fixed = dir.join("good.toml");
        std::fs::write(&fixed, format!("{good}# repaired\n")).unwrap();
        let repair = dir.join("repair.sh");
        std::fs::write(&repair, format!("#!/bin/sh\ncp {} \"$1\"\n", fixed.display())).unwrap();
        std::fs::set_permissions(&repair, std::fs::Permissions::from_mode(0o755)).unwrap();
        // "n": never reload a real service from a test.
        let mut t = scripted("n\n");
        edit_with(&mut t, &path, repair.to_str().unwrap()).unwrap();
        assert!(
            output(&t).contains("the edited config passed validation"),
            "{}",
            output(&t)
        );
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), good);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A backup that only parses (its certificate moved) is not replaced
    /// by a draft that does not parse, but is by one that parses too.
    #[test]
    fn a_parsing_backup_beats_an_unparseable_draft() {
        let path = temp_config("tiers");
        let good = std::fs::read_to_string(&path).unwrap();
        let moved = good.replace(
            "[[users]]",
            "[ktls]\ndomains = [\"vpn.example.org\"]\ncert = \"/moved/c.pem\"\nkey = \"/moved/k.pem\"\n\n[[users]]",
        );
        assert_eq!(files::config_tier(&path, &moved), 1);
        assert_eq!(files::config_tier(&path, "listen = ["), 0);
        assert_eq!(files::config_tier(&path, &good), 3);
        std::fs::write(files::backup_path(&path), &moved).unwrap();
        std::fs::write(&path, "listen = [").unwrap();
        files::edit(&path, "listen = [", "next").unwrap();
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), moved);
        let again = format!("{moved}# again\n");
        std::fs::write(&path, &again).unwrap();
        files::edit(&path, &again, "next").unwrap();
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), again);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// With no backup yet, the replaced version is kept even if it no longer
    /// passes `check` (its certificate moved, say): there is always a
    /// previous version.
    #[test]
    fn the_first_backup_is_kept_even_when_it_no_longer_checks() {
        let path = temp_config("firstbak");
        let stale = "listen = [\"[::]:443\"]\n[ktls]\ncert = \"/moved/away.pem\"\n";
        std::fs::write(&path, stale).unwrap();
        files::edit(&path, stale, "next").unwrap();
        assert_eq!(std::fs::read_to_string(files::backup_path(&path)).unwrap(), stale);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_certificate_item_without_ktls_says_so() {
        let path = temp_config("cert");
        let mut t = scripted("22\n\n0\n");
        run(&mut t, &path).unwrap();
        assert!(output(&t).contains("REALITY needs no certificate"), "{}", output(&t));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// Listeners on different ports are changed one at a time, and a change
    /// that would collide with another listener is not saved.
    #[test]
    fn listeners_on_different_ports_change_one_at_a_time() {
        let path = temp_config("ports");
        let text = std::fs::read_to_string(&path).unwrap().replace(
            r#"listen = ["[::]:443"]"#,
            r#"listen = ["192.0.2.10:443", "192.0.2.10:8443"]"#,
        );
        std::fs::write(&path, text).unwrap();
        // Move the second to 9443; then try moving the first onto 9443 too.
        let mut t = scripted(
            "14
2
9443

14
1
9443

0
",
        );
        run(&mut t, &path).unwrap();
        let out = output(&t);
        assert!(out.contains("cannot both be bound"), "{out}");
        let c = crate::config::load(&path).unwrap();
        let ports: Vec<u16> = c.listen.iter().map(|a| a.port()).collect();
        assert_eq!(ports, [443, 9443]);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_last_user_cannot_be_removed() {
        let path = temp_config("last");
        let mut t = scripted("4\n\n0\n");
        run(&mut t, &path).unwrap();
        assert!(output(&t).contains("only user"));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
