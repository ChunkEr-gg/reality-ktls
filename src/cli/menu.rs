//! `reality-ktls menu`: a numbered management menu.

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::process::Command;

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

fn settings(path: &Path) -> Res<Config> {
    super::snapshot(path).map(|(_, config)| config)
}

fn header(t: &mut Term, path: &Path) {
    t.blank();
    t.banner(&[&format!("reality-ktls {}  ·  management", env!("CARGO_PKG_VERSION"))]);
    let row = |t: &mut Term, k: &str, v: &str| {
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
    match settings(path) {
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

pub fn run(t: &mut Term, path: &Path) -> Res<()> {
    loop {
        header(t, path);
        let Some(choice) = t.prompt("Choose", None)? else {
            return Ok(());
        };
        let r = match choice.as_str() {
            "0" | "q" | "exit" => return Ok(()),
            "" => continue,
            "1" => list_users(t, path),
            "2" => share(t, path),
            "3" => add_user(t, path),
            "4" => remove_user(t, path),
            "5" => system::run_foreground(Command::new("systemctl").args(["status", SERVICE, "--no-pager"])),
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
        t.pause()?;
    }
}

fn service(t: &mut Term, verb: &str) -> Res<()> {
    system::systemctl(&[verb, SERVICE])?;
    t.ok(&format!("{verb}: done"));
    Ok(())
}

fn logs(path: &Path) -> Res<()> {
    match settings(path).ok().and_then(|c| c.log_file) {
        Some(f) => system::run_foreground(Command::new("tail").args(["-n", "50", "-F", "--"]).arg(f.path)),
        None => system::run_foreground(Command::new("journalctl").args(["-u", SERVICE, "-n", "50", "-f", "-o", "cat"])),
    }
}

fn toggle_boot(t: &mut Term) -> Res<()> {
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

fn list_users(t: &mut Term, path: &Path) -> Res<()> {
    let c = settings(path)?;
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
fn link_address(t: &mut Term, path: &Path, source: &str, c: &Config) -> Res<Option<String>> {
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

fn share(t: &mut Term, path: &Path) -> Res<()> {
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

fn add_user(t: &mut Term, path: &Path) -> Res<()> {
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

fn remove_user(t: &mut Term, path: &Path) -> Res<()> {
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
    actions::save_and_apply(t, path, &doc)
}

fn check(t: &mut Term, path: &Path) -> Res<()> {
    let config = settings(path)?;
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

fn check_covers(t: &mut Term, path: &Path) -> Res<()> {
    let c = settings(path)?;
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

fn change_port(t: &mut Term, path: &Path) -> Res<()> {
    let (mut doc, mut c) = load(path)?;
    // One port for every listener is the usual case, and they move together.
    // Listeners on different ports are changed one at a time: moving them all
    // to one port would bind the same address twice.
    let one_port = c.listen.windows(2).all(|w| w[0].port() == w[1].port());
    let which = if one_port {
        None
    } else {
        let labels: Vec<String> = c.listen.iter().map(ToString::to_string).collect();
        Some(t.choose("Change which listener", &labels, 0)?)
    };
    let current_port = c.listen[which.unwrap_or(0)].port();
    let port = super::setup::ask_port(t, "New port", current_port)?;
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

fn change_address(t: &mut Term, path: &Path) -> Res<()> {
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

fn change_log_level(t: &mut Term, path: &Path) -> Res<()> {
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
    actions::save_and_apply(t, path, &doc)
}

fn toggle_bittorrent(t: &mut Term, path: &Path) -> Res<()> {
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
    actions::save_and_apply(t, path, &doc)
}

fn edit(t: &mut Term, path: &Path) -> Res<()> {
    let editor = ["VISUAL", "EDITOR"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .map(|e| e.trim().to_owned())
        .find(|e| !e.is_empty())
        .or_else(|| {
            ["nano", "vim", "vi"]
                .into_iter()
                .find(|e| system::have(e))
                .map(str::to_owned)
        })
        .ok_or("no editor found; set EDITOR")?;
    // EDITOR can name a program with arguments ("code --wait").
    let mut parts = editor.split_whitespace();
    let cmd = parts.next().ok_or("empty editor command")?;
    edit_with(t, path, Command::new(cmd).args(parts))
}

fn edit_with(t: &mut Term, path: &Path, editor: &mut Command) -> Res<()> {
    let before = crate::config::read_file(path)?;
    // Isolate swap files and editor-created backups along with the draft.
    // The config parser still resolves paths relative to the live config.
    let dir = util::private_dir(&std::env::temp_dir(), "reality-ktls-")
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
    system::run_foreground_checked(editor.arg(&draft))?;
    // Editors can save by rename. Open the replacement itself and never
    // follow a symlink or wait for a writer on a pipe.
    let after = files::read_draft(&draft)?;
    if after == before {
        t.note("No changes.");
        return Ok(());
    }
    let result = crate::config::parse_at(&after, path, None).and_then(|config| {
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

fn install(t: &mut Term, path: &Path) -> Res<()> {
    let config = settings(path).ok();
    actions::install_service(t, path, config.as_ref(), false)?;
    if t.confirm("Start (or restart) it now?", true)? {
        actions::start_service(t)?;
    }
    Ok(())
}

fn uninstall(t: &mut Term, path: &Path) -> Res<()> {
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
fn certificate(t: &mut Term, path: &Path) -> Res<()> {
    let c = settings(path)?;
    if c.ktls.is_none() {
        t.note("There is no [ktls] section; REALITY needs no certificate.");
        return Ok(());
    }
    actions::offer_certbot_hook(t, &c, path, true)
}

#[cfg(test)]
mod tests;
