//! The interactive side: `setup`, `menu` and `user`.

mod actions;
mod doc;
mod files;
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

/// Keep the exact source of the settings shown to the operator. An edit must
/// fail if a different version is on disk by the time a prompt is answered.
fn snapshot(path: &Path) -> Res<(String, crate::config::Config)> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let config = crate::config::parse(&text, path.parent().unwrap_or(Path::new(".")))?;
    Ok((text, config))
}

fn suggest_user(start: usize, taken: impl Fn(&str) -> bool) -> String {
    (start..)
        .map(|n| format!("user{n}"))
        .find(|name| !taken(name))
        .unwrap_or_else(|| "user".into())
}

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

/// Noninteractive reload for scripts and the certificate renewal hook.
pub fn reload(config_path: &Path) -> Res<()> {
    actions::reload(&mut term::std_term(), config_path)
}

/// `reality-ktls user list | add NAME [UUID] | remove NAME`, for scripts.
/// A running service is reloaded after a change when this runs as root.
pub fn user(config_path: &Path, args: &[String]) -> Res<()> {
    let mut t = Term::new(std::io::empty(), std::io::stdout(), term::want_color());
    let (text, config) = snapshot(config_path)?;
    let exists = |n: &str| config.users.iter().any(|u| u.name == n);
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    if matches!(args.as_slice(), [] | ["list"]) {
        for u in &config.users {
            println!("{}\t{}", u.name, crate::util::format_uuid(&u.uuid));
        }
        return Ok(());
    }
    let mut d = doc::Doc::new(&text)?;
    let action = match args.as_slice() {
        ["add", name] | ["add", name, _] => {
            valid_user_name(name)?;
            if exists(name) {
                return Err(format!("user `{name}` already exists"));
            }
            let uuid = match args.get(2) {
                Some(uuid) => crate::util::parse_uuid(uuid).ok_or_else(|| format!("`{uuid}` is not a UUID"))?,
                None => crate::util::random_uuid(),
            };
            d.add_user(name, &crate::util::format_uuid(&uuid))?;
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
    let proposed = d.text();
    let new = crate::config::parse(&proposed, config_path.parent().unwrap_or(Path::new(".")))?;
    crate::server::preflight(&new)?;
    files::edit(config_path, d.source(), &proposed)?;
    if action.0 == "add" {
        actions::print_links(&mut t, &new, Some(action.1), None);
    } else {
        t.ok(&format!("removed {}", action.1));
    }
    if system::is_root() {
        actions::reload(&mut t, config_path)?;
    } else {
        t.note("Reload the server that uses this configuration to apply the change.");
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
