//! The interactive side: `setup`, `menu` and `user`.

mod actions;
mod doc;
mod menu;
mod setup;
mod system;
mod term;

use std::io::{BufRead, Write};
use std::path::Path;

use crate::check_cover::{Line, Verdict};
use term::{Color, Res, Term};

pub use menu::command as menu;
pub use setup::command as setup;
pub use term::stdin_is_tty;

/// Names end up in share-link fragments and in `key=value` log lines.
fn valid_user_name(s: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 64
        || s.starts_with('-')
        || !s.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        return Err("use 1 to 64 letters, digits, dots, dashes or underscores (must not start with `-`)".into());
    }
    Ok(())
}

/// The same rule `public_address` has in the config.
fn valid_address(s: &str) -> Result<(), String> {
    crate::config::check_public_address(s)?;
    // A typo such as `1` is neither an IP nor a usable name.
    if s.parse::<std::net::IpAddr>().is_err() && !s.contains('.') {
        return Err("enter an IP address or a DNS name".into());
    }
    Ok(())
}

/// Prints check-cover lines in colour; true when nothing failed.
fn show_cover_report<R: BufRead, W: Write>(t: &mut Term<R, W>, lines: &[Line]) -> bool {
    for l in lines {
        match l.verdict {
            Verdict::Ok => t.ok(&l.text),
            Verdict::Warn => t.warn(&l.text),
            Verdict::Fail => t.err(&l.text),
        }
    }
    let failed = lines.iter().any(|l| l.verdict == Verdict::Fail);
    if failed {
        let s = t.paint(Color::Red, "This site is not a good cover.");
        t.say(&s);
    }
    !failed
}

/// Whether `config_path` matches the config file referenced by the installed
/// systemd unit (defaulting to `DEFAULT_CONFIG` if the unit file cannot be read).
fn matches_service_config(config_path: &Path) -> bool {
    let target = std::fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
    let unit_cfg = std::fs::read_to_string(system::UNIT_PATH)
        .ok()
        .and_then(|unit| {
            unit.lines().find_map(|line| {
                let rest = line.trim().strip_prefix("ExecStart=")?;
                let mut it = rest.split_whitespace();
                while let Some(w) = it.next() {
                    if w == "-c" || w == "--config" {
                        return it.next().map(|p| p.trim_matches('"').to_owned());
                    }
                }
                None
            })
        })
        .unwrap_or_else(|| system::DEFAULT_CONFIG.to_owned());
    let unit_target = std::fs::canonicalize(&unit_cfg).unwrap_or_else(|_| Path::new(&unit_cfg).to_path_buf());
    target == unit_target
}

/// `reality-ktls user list | add NAME [UUID] | remove NAME`, for scripts.
/// A running service is reloaded after a change when this runs as root.
pub fn user(config_path: &Path, args: &[String]) -> Res<()> {
    let mut t = Term::new(std::io::empty(), std::io::stdout(), term::want_color());
    let text = std::fs::read_to_string(config_path).map_err(|e| format!("{}: {e}", config_path.display()))?;
    let base = config_path.parent().unwrap_or(Path::new("."));
    let config = crate::config::parse(&text, base)?;
    let mut d = doc::Doc::new(&text);
    let exists = |n: &str| config.users.iter().any(|u| u.name == n);
    let action = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["list"] => {
            for u in &config.users {
                println!("{}\t{}", u.name, crate::util::format_uuid(&u.uuid));
            }
            return Ok(());
        }
        ["add", name] => {
            valid_user_name(name)?;
            if exists(name) {
                return Err(format!("user `{name}` already exists"));
            }
            let uuid = crate::util::random_uuid();
            d.add_user(name, &crate::util::format_uuid(&uuid));
            ("add", *name)
        }
        ["add", name, uuid] => {
            valid_user_name(name)?;
            if exists(name) {
                return Err(format!("user `{name}` already exists"));
            }
            let uuid = crate::util::parse_uuid(uuid).ok_or(format!("`{uuid}` is not a UUID"))?;
            d.add_user(name, &crate::util::format_uuid(&uuid));
            ("add", *name)
        }
        ["remove", name] => {
            if !d.remove_user(name) {
                return Err(format!("no user `{name}`"));
            }
            ("remove", *name)
        }
        _ => return Err("user: list | add NAME [UUID] | remove NAME".into()),
    };
    let new = crate::config::parse(&d.text(), base)?;
    crate::server::Shared::build(new.clone(), true, None)?;
    actions::unchanged_since(config_path, &d)?;
    let backup = actions::editor_backup(config_path, d.source())?;
    system::write_config_with_backup(config_path, &d.text(), &backup)?;
    if action.0 == "add" {
        actions::print_links(&mut t, &new, action.1, None);
    } else {
        t.ok(&format!("removed {}", action.1));
    }
    if system::is_root()
        && matches_service_config(config_path)
        && system::status().is_some_and(|s| s.active == "active")
    {
        system::systemctl(&["reload", system::SERVICE])?;
        // The unit's reload only sends SIGHUP: the server applies it on its
        // own and says so in its log, so success here is only "asked".
        t.ok("asked the running service to reload");
        t.note("It logs `reloaded`, or `reload_failed` with the reason: journalctl -u reality-ktls -n 5");
    } else {
        t.note("Reload the server to apply: systemctl reload reality-ktls");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The prompts take exactly what the config takes, so setup cannot
    /// finish on an address `check` then refuses.
    #[test]
    fn address_prompts_follow_the_config_rule() {
        for ok in ["vpn.example.org", "203.0.113.7", "2001:db8::1"] {
            assert!(valid_address(ok).is_ok(), "{ok}");
        }
        for bad in [
            "vpn.example.org:8443",
            "203.0.113.7:443",
            "[2001:db8::1]:443",
            "1",
            "a b.c",
            "",
        ] {
            assert!(valid_address(bad).is_err(), "{bad}");
        }
    }
}
