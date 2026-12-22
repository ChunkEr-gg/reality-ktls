//! Steps shared by `setup` and `menu`.

use std::io::{BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::doc::Doc;
use super::files;
use super::system::{self, SERVICE};
use super::term::{Color, Res, Term};
use crate::config::Config;

const CERTBOT_HOOK: &str = include_str!("../../deploy/certbot-deploy-hook.sh");
pub const HOOK_PATH: &str = "/etc/letsencrypt/renewal-hooks/deploy/reality-ktls.sh";
const CERT_DIR: &str = "/etc/reality-ktls";

/// Print one user's links, or everyone's in configuration order.
pub fn print_links<R: BufRead, W: Write>(
    t: &mut Term<R, W>,
    config: &Config,
    name: Option<&str>,
    address: Option<&str>,
) {
    let opts = crate::share::Opts {
        address,
        sni: None,
        port: None,
        format: "uri",
    };
    let users = match name {
        Some(name) => match crate::share::find_user(config, name) {
            Ok(user) => std::slice::from_ref(user),
            Err(e) => return t.err(&e),
        },
        None => &config.users,
    };
    let export = match crate::share::prepare(config, &opts) {
        Ok(export) => export,
        Err(e) => return t.err(&e),
    };
    for user in users {
        let links = export.for_user(user);
        for n in &links.notes {
            t.warn(n);
        }
        for (label, link) in &links.lines {
            let head = t.paint(Color::Bold, &format!("{} ({label})", user.name));
            t.say(&head);
            let link = t.paint(Color::Green, link);
            t.say(&format!("  {link}"));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditApply {
    Reload,
    Restart,
    Manual,
}

/// The file being repaired may be a draft that has never run.
pub fn check_edit_bindings<R: BufRead, W: Write>(
    t: &mut Term<R, W>,
    config: &Config,
    previous: &str,
) -> Res<EditApply> {
    let old = toml::from_str::<crate::config::FileBindings>(previous).ok();
    let unchanged = old.as_ref().is_some_and(|old| {
        old.metrics_listen == config.metrics_listen
            && old
                .listen
                .iter()
                .map(|s| s.parse().ok())
                .eq(config.listen.iter().copied().map(Some))
    });
    if let Err(conflict) = crate::config::check_monitor_bind(config) {
        t.warn(&format!(
            "Standalone startup would fail: {conflict}. Socket activation uses the inherited listeners."
        ));
        if !unchanged && !t.confirm("Are compatible inherited sockets configured for this change?", false)? {
            return Err(conflict);
        }
    }
    if let Some(addr) = config.metrics_listen
        && old.as_ref().and_then(|c| c.metrics_listen) != Some(addr)
        && let Err(e) = std::net::TcpListener::bind(addr)
    {
        if old.is_none() && e.kind() == std::io::ErrorKind::AddrInUse {
            // A syntactically damaged file gives no reliable way to distinguish
            // our running monitor from an occupied inherited or unrelated socket.
            t.warn(&format!(
                "Previous bindings are unknown and {addr} is occupied. Verify the live listeners before restarting."
            ));
            return Ok(EditApply::Manual);
        }
        return Err(format!("cannot bind proposed metrics_listen {addr}: {e}"));
    }
    Ok(if unchanged {
        EditApply::Reload
    } else {
        EditApply::Restart
    })
}

/// Returns the action appropriate for the validated bindings. A cancelled
/// edit returns None. A draft saved despite a failed check stays manual.
pub fn save<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path, doc: &Doc) -> Res<Option<EditApply>> {
    let text = doc.text();
    let base = path.parent().unwrap_or(Path::new("."));
    let config = crate::config::parse(&text, base).map_err(|e| format!("not saved: {e}"))?;
    let action = check_edit_bindings(t, &config, doc.source())?;
    if action == EditApply::Manual {
        return Err("use the editor to stage this repair and check the live listeners before restarting".into());
    }
    let action = match crate::server::preflight(&config) {
        Ok(()) => action,
        Err(e) => {
            t.warn(&format!("the server would refuse this config: {e}"));
            if !t.confirm("Save anyway?", false)? {
                return Ok(None);
            }
            EditApply::Manual
        }
    };
    let backup = files::edit(path, doc.source(), &text)?;
    t.ok(&format!(
        "saved {} (the previous version is in {})",
        path.display(),
        backup.display()
    ));
    Ok(Some(action))
}

/// Check the running process, including when the installed unit has been
/// modified since startup. Never guess which config a service uses.
fn running_config<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Option<system::Status> {
    match system::status() {
        Some(status) if status.active == "active" => {
            if status.uses_config(path) {
                return Some(status);
            }
            t.warn(&format!(
                "Could not verify that the running service uses {}. No service action was taken.",
                path.display()
            ));
        }
        _ => t.note("No active systemd service found. Apply this configuration when starting the server."),
    }
    None
}

pub fn reload<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) -> Res<()> {
    use crate::net::Reload;
    let Some(status) = running_config(t, path) else {
        return Ok(());
    };
    match status.request_reload()? {
        Some(Reload::Applied) => t.ok("The service confirmed the reload."),
        Some(Reload::LogFileFailed) => t.warn("The service reloaded but could not open the new log. The previous log remains active."),
        Some(Reload::Rejected) => return Err("The service rejected the reload. Its previous configuration is still active. Check the server log for reload_failed.".into()),
        Some(Reload::Ready) | None => t.note("Reload requested. Check the server log for reloaded or reload_failed to confirm the result."),
    }
    Ok(())
}

pub fn apply<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path, action: EditApply) -> Res<()> {
    if action == EditApply::Manual || running_config(t, path).is_none() {
        return Ok(());
    }
    if action == EditApply::Restart {
        if t.confirm("Restart the service now (open connections are closed)?", true)?
            && running_config(t, path).is_some()
        {
            system::systemctl(&["restart", SERVICE])?;
            t.ok("restarted");
        }
    } else if t.confirm("Reload the service now (connections stay up)?", true)? {
        reload(t, path)?;
    }
    Ok(())
}

/// Never change permissions on a certificate managed through another path.
/// Change the group and permissions on the same open file, even if a renewal
/// replaces its directory entry in between.
fn share_file<R: BufRead, W: Write>(t: &mut Term<R, W>, path: &Path) {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};

    let share = || -> std::io::Result<()> {
        let file = match std::fs::File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(std::io::Error::other("expected a regular file with a single link"));
        }
        if system::is_root()
            && let Some(gid) = system::group_id(system::ACCOUNT)
        {
            fchown(&file, None, Some(gid))?;
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o640))
    };
    if let Err(e) = share() {
        t.warn(&format!(
            "{}: {e}. Check that the service can read this file.",
            path.display()
        ));
    }
}

/// Setup, the service and certbot must all resolve relative certificate and
/// key paths against the same directory, including for a linked config.
fn absolute_path(path: &Path) -> Res<std::path::PathBuf> {
    std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Installs the account, binary and unit and enables the service; does not
/// start it. Needs root. `own_dir`: setup just created the config's
/// directory (perhaps before the service group existed), so it is ours to
/// regroup.
pub fn install_service<R: BufRead, W: Write>(
    t: &mut Term<R, W>,
    config_path: &Path,
    config: Option<&Config>,
    own_dir: bool,
) -> Res<()> {
    if !system::is_root() {
        return Err("installing the service needs root (sudo)".into());
    }
    if system::status().is_none() {
        return Err("systemd is not running on this host; start the server with `reality-ktls run`".into());
    }
    if system::ensure_account()? {
        t.ok(&format!("created the system account {}", system::ACCOUNT));
    }
    let bin = system::install_binary()?;
    t.ok(&format!("binary at {}", bin.display()));
    let config_path = absolute_path(config_path)?;
    if let Err(e) = system::give_group(&config_path, system::ACCOUNT) {
        t.warn(&e);
    }
    // Only our own directory is regrouped; a directory shared with other
    // files keeps its group.
    if let Some(dir) = config_path.parent() {
        if own_dir || Path::new(system::DEFAULT_CONFIG).parent() == Some(dir) {
            if let Err(e) = system::give_group(dir, system::ACCOUNT) {
                t.warn(&e);
            }
        } else if std::fs::metadata(dir).is_ok_and(|m| {
            use std::os::unix::fs::MetadataExt;
            let ours = system::group_id(system::ACCOUNT) == Some(m.gid());
            m.mode() & 0o001 == 0 && !(ours && m.mode() & 0o010 != 0)
        }) {
            t.warn(&format!(
                "{} is not searchable by the {} account; the service cannot read its config",
                dir.display(),
                system::ACCOUNT
            ));
        }
    }
    // Only regroup/chmod key and certificate files that live inside our own
    // config directory (or /etc/reality-ktls); never alter permissions on files
    // managed by another service elsewhere on the host.
    let owned_file = |p: &Path| {
        absolute_path(p).is_ok_and(|path| {
            let dir = path.parent();
            dir == config_path.parent() || dir == Some(Path::new(CERT_DIR))
        })
    };
    if let Some(f) = config
        .and_then(|c| c.reality.as_ref())
        .and_then(|r| r.private_key_file.as_ref())
        && owned_file(f)
    {
        share_file(t, f);
    }
    if let Some(k) = config.and_then(|c| c.ktls.as_ref()) {
        if owned_file(&k.cert) {
            share_file(t, &k.cert);
        }
        if owned_file(&k.key) {
            share_file(t, &k.key);
        }
    }
    system::write_unit(&bin, &config_path)?;
    t.ok(&format!("installed {}", system::UNIT_PATH));
    if !system::tls_module_loaded() {
        t.note("Kernel TLS needs the `tls` module; without it TLS runs in userspace (slower).");
        if t.confirm("Load the tls module now and at every boot?", true)? {
            match system::load_tls_module() {
                Ok(()) => t.ok("tls module loaded"),
                Err(e) => t.warn(&format!("could not load it: {e}")),
            }
        }
    }
    if !system::tuning_installed() {
        t.note("Network tuning for a proxy: BBR congestion control, larger socket buffers,");
        t.note(&format!("longer accept queues ({}; system-wide).", system::SYSCTL_PATH));
        if t.confirm("Install the network tuning now?", true)? {
            match system::install_tuning() {
                Ok(()) => {
                    t.ok("network tuning applied");
                    t.note("The fq qdisc reaches network interfaces at the next reboot; BBR is on now.");
                }
                Err(e) => t.warn(&format!("installed, but not every setting applied: {e}")),
            }
        }
    }
    system::systemctl(&["enable", SERVICE])?;
    t.ok("enabled at boot");
    Ok(())
}

/// Starts (or restarts) the service and reports whether it came up.
pub fn start_service<R: BufRead, W: Write>(t: &mut Term<R, W>) -> Res<()> {
    let running = system::status().is_some_and(|s| s.active == "active");
    system::systemctl(&[if running { "restart" } else { "start" }, SERVICE])
        .map_err(|e| format!("{e}\n  see: journalctl -u {SERVICE} -n 30"))?;
    std::thread::sleep(std::time::Duration::from_millis(800));
    match system::status() {
        Some(s) if s.active == "active" => {
            t.ok("the service is running");
            Ok(())
        }
        _ => {
            let log =
                system::run("journalctl", &["-u", SERVICE, "-n", "15", "--no-pager", "-o", "cat"]).unwrap_or_default();
            Err(format!("the service did not stay up. Last log lines:\n{log}"))
        }
    }
}

/// After setup: install and start the service when possible, else explain.
/// `own_dir`: the config's directory was created by this setup.
pub fn offer_service<R: BufRead, W: Write>(
    t: &mut Term<R, W>,
    config_path: &Path,
    config: &Config,
    own_dir: bool,
) -> Res<bool> {
    t.heading("Service");
    if !system::is_root() || system::status().is_none() {
        t.note("Start the server with:");
        t.note(&format!("  reality-ktls run -c {}", config_path.display()));
        if system::status().is_some() {
            t.note("or rerun `sudo reality-ktls setup` to install it as a systemd service.");
        }
        return Ok(false);
    }
    if !t.confirm("Install reality-ktls as a systemd service?", true)? {
        return Ok(false);
    }
    install_service(t, config_path, Some(config), own_dir)?;
    Ok(true)
}

/// For kTLS: get a certificate with certbot when it is missing, and install
/// the renewal hook that copies it where the service can read it.
/// The deploy hook with this install's lineage and config path filled in: it
/// must check the config the service runs with, and renew only its own
/// certificate.
/// The certbot lineage for these domains: the first exact name, or the
/// first wildcard's parent when there are only wildcards.
fn lineage_name(domains: &[String]) -> Option<&str> {
    domains
        .iter()
        .find(|d| !d.starts_with("*."))
        .or_else(|| domains.first())
        .map(|d| d.strip_prefix("*.").unwrap_or(d))
}

/// Shell-safe representation of a word: bare if strictly `[A-Za-z0-9._-]`,
/// otherwise single-quoted with embedded single quotes escaped.
fn shell_word(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// The certbot command that requests one certificate for every domain into
/// the `lineage`; wildcards make it a manual DNS-01 request.
fn request_command(lineage: &str, domains: &[String]) -> String {
    let names: Vec<String> = request_names(domains)
        .iter()
        .map(|d| format!("-d '{}'", d.replace('\'', "'\\''")))
        .collect();
    let how = if domains.iter().any(|d| d.starts_with("*.")) {
        "--manual --preferred-challenges dns"
    } else {
        "--standalone"
    };
    format!(
        "certbot certonly {how} --cert-name {} {}",
        shell_word(lineage),
        names.join(" ")
    )
}

/// The names to request: Let's Encrypt refuses an order with an exact name
/// that a wildcard in it already covers, and the wildcard serves it anyway.
fn request_names(domains: &[String]) -> Vec<&str> {
    let covered = |d: &str| {
        d.split_once('.').is_some_and(|(_, parent)| {
            domains
                .iter()
                .any(|w| w.strip_prefix("*.").is_some_and(|p| p.eq_ignore_ascii_case(parent)))
        })
    };
    domains
        .iter()
        .map(String::as_str)
        .filter(|d| d.starts_with("*.") || !covered(d))
        .collect()
}

/// A `key = value` from a certbot renewal config.
fn conf_value<'a>(conf: &'a str, key: &str) -> Option<&'a str> {
    conf.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == key)
            .then(|| v.trim())
            .filter(|v| !v.is_empty() && *v != "None")
    })
}

/// Whether a certbot renewal config is for a lineage validated by hand
/// (`--manual` with no auth hook), which `certbot renew` cannot renew.
fn manual_without_hook(conf: &str) -> bool {
    conf_value(conf, "authenticator") == Some("manual") && conf_value(conf, "manual_auth_hook").is_none()
}

/// The certbot arguments that renew `lineage`, given its renewal config:
/// `renew`, which decides whether it is due, or for a lineage validated by
/// hand, `certonly` in the foreground so certbot can ask for the challenge.
/// No `-d`: certbot takes the lineage's own names (which may include ones
/// other services use), and the saved challenge and key settings are passed
/// on, since `certonly` does not read them back as `renew` does.
fn renew_args(lineage: &str, conf: Option<&str>) -> Vec<String> {
    let Some(conf) = conf.filter(|c| manual_without_hook(c)) else {
        return ["renew", "--cert-name", lineage].map(String::from).to_vec();
    };
    let mut args: Vec<String> = ["certonly", "--manual", "--cert-name", lineage]
        .map(String::from)
        .to_vec();
    // Saved as "dns-01, http-01,"; joined without spaces it stays one word
    // when the command is printed for pasting.
    let challenges: Vec<&str> = conf_value(conf, "pref_challs")
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .collect();
    if !challenges.is_empty() {
        args.extend(["--preferred-challenges".into(), challenges.join(",")]);
    }
    if conf_value(conf, "reuse_key").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        args.push("--reuse-key".into());
    }
    let key_type = conf_value(conf, "key_type");
    if let Some(k) = key_type {
        args.extend(["--key-type".into(), k.into()]);
    }
    let size = match key_type {
        Some("ecdsa") => ("elliptic_curve", "--elliptic-curve"),
        _ => ("rsa_key_size", "--rsa-key-size"),
    };
    if let Some(v) = conf_value(conf, size.0) {
        args.extend([size.1.into(), v.into()]);
    }
    args
}

fn renewal_conf(lineage: &str) -> Option<String> {
    std::fs::read_to_string(Path::new("/etc/letsencrypt/renewal").join(format!("{lineage}.conf"))).ok()
}

fn renew_lineage<R: BufRead, W: Write>(t: &mut Term<R, W>, lineage: &str) -> Res<()> {
    let args = renew_args(lineage, renewal_conf(lineage).as_deref());
    if args[0] == "certonly" {
        t.note("It was validated by hand, which `certbot renew` cannot repeat;");
        t.note("certbot will ask for the challenge again.");
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    system::run_foreground_checked("certbot", &refs)
}

fn hook_for(domain: &str, config_path: &Path, bin: &Path) -> Res<String> {
    // Absolute: certbot runs hooks from its own working directory.
    let config_path = absolute_path(config_path)?;
    let quote = |p: &Path| p.display().to_string().replace('\'', "'\\''");
    let (domain, config, bin) = (shell_word(domain), quote(&config_path), quote(bin));
    Ok(CERTBOT_HOOK.replacen(
        "set -eu\n",
        &format!("set -eu\nDOMAIN=${{DOMAIN:-{domain}}}\nCONFIG=${{CONFIG:-'{config}'}}\nBIN=${{BIN:-'{bin}'}}\n"),
        1,
    ))
}

pub fn offer_certbot_hook<R: BufRead, W: Write>(
    t: &mut Term<R, W>,
    config: &Config,
    config_path: &Path,
    renew: bool,
) -> Res<()> {
    use crate::ktls::accept::{CertIssue, check_pair};
    let Some(k) = &config.ktls else { return Ok(()) };
    let Some(domain) = lineage_name(&k.domains) else {
        return Ok(());
    };
    let default_paths =
        k.cert == Path::new(CERT_DIR).join("fullchain.pem") && k.key == Path::new(CERT_DIR).join("privkey.pem");
    // A pair that is there, matches and covers the domains needs nothing at
    // setup; one for other names (the domains changed), or whose key is not
    // the certificate's, is replaced like a missing one.
    let pair = check_pair(k);
    match &pair {
        Ok(()) if !renew => return Ok(()),
        Ok(()) => t.ok("the certificate in place is valid for every domain and not expired"),
        Err(CertIssue::Unusable(e) | CertIssue::Expired(e)) if k.cert.exists() || k.key.exists() => t.warn(e),
        Err(_) => {}
    }
    t.heading(&format!("Certificate for {domain}"));
    if !system::is_root() || !default_paths {
        if pair.is_ok() {
            t.note("Renew it the way it was obtained; certbot is only managed here as root, at the default paths.");
        } else {
            t.note("Put the certificate chain and key at the configured paths, then start the server.");
        }
        t.note("deploy/certbot-deploy-hook.sh automates this for certbot.");
        return Ok(());
    }
    let wildcard = k.domains.iter().any(|d| d.starts_with("*."));
    let live = Path::new("/etc/letsencrypt/live").join(domain);
    if !live.exists() {
        // --standalone answers HTTP-01 only; a wildcard needs DNS-01, which
        // needs the operator's DNS (by hand or a provider plugin).
        if wildcard {
            t.note("A `*.` domain can only be validated over DNS (DNS-01). Request it with, e.g.:");
            t.note(&format!("  {}", request_command(domain, &k.domains)));
            t.note("(or a DNS plugin such as certbot-dns-cloudflare, for unattended renewals),");
            t.note("then run this again to install the renewal hook and copy the certificate.");
            return Ok(());
        }
        if !system::have("certbot") {
            t.note("certbot is not installed (e.g. `apt install certbot`). Then run:");
            t.note(&format!("  {}", request_command(domain, &k.domains)));
            t.note("and run this again, or copy the files by hand.");
            return Ok(());
        }
        t.note(&format!(
            "{} must point to this server, and port 80 must be free for a moment.",
            k.domains.join(", ")
        ));
        // A working pair from elsewhere is only replaced when asked.
        if !t.confirm("Request a Let's Encrypt certificate with certbot now?", pair.is_err())? {
            return Ok(());
        }
        // One lineage named after the first domain, valid for them all: the
        // hook's `check` refuses a certificate missing any of them.
        // ECDSA P-256: signing a handshake costs a fraction of RSA-2048.
        // certbot 2.0+ defaults to it; older releases are asked when they can.
        let mut args = vec!["certonly", "--standalone", "--cert-name", domain];
        for d in request_names(&k.domains) {
            args.extend(["-d", d]);
        }
        if system::run("certbot", &["--version"]).is_ok_and(|v| system::certbot_has_key_type(&v)) {
            args.extend(["--key-type", "ecdsa"]);
        }
        system::run_foreground_checked("certbot", &args)?;
        if !live.exists() {
            return Err("certbot did not produce a certificate".into());
        }
    } else {
        let mut lineage = k.clone();
        lineage.cert = live.join("fullchain.pem");
        lineage.key = live.join("privkey.pem");
        match check_pair(&lineage) {
            // certbot decides whether it is due, so this renews only when it
            // should; the copy below deploys whatever the lineage holds.
            Ok(()) if renew => {
                let renewal = renew_lineage(t, domain);
                check_pair(&lineage).map_err(|e| match e {
                    CertIssue::Expired(e) | CertIssue::Unusable(e) => format!("not usable after renewal: {e}"),
                })?;
                if let Err(e) = renewal {
                    t.warn(&format!("certbot renewal failed: {e}. Using the valid lineage pair."));
                }
            }
            Ok(()) => {}
            // An existing lineage is copied as it is, and `check` only warns
            // about an expired one: renew it first, or the copy fixes nothing.
            Err(CertIssue::Expired(e)) => {
                t.warn(&format!("the certbot lineage has expired: {e}"));
                if !t.confirm("Renew it with certbot now?", true)? {
                    let args = renew_args(domain, renewal_conf(domain).as_deref());
                    t.note(&format!("Renew it (certbot {}), then run this again.", args.join(" ")));
                    return Ok(());
                }
                renew_lineage(t, domain)?;
                check_pair(&lineage).map_err(|e| match e {
                    CertIssue::Expired(e) | CertIssue::Unusable(e) => format!("still not usable after renewal: {e}"),
                })?;
            }
            // Renewal keeps the lineage's names, so it cannot add a missing
            // one: the certificate has to be requested again for them all.
            Err(CertIssue::Unusable(e)) => {
                t.warn(&format!("the certbot lineage cannot be used: {e}"));
                t.note("Renewal keeps the names it has. Request it again for every [ktls] domain:");
                t.note(&format!("  {}", request_command(domain, &k.domains)));
                t.note("then run this again.");
                return Ok(());
            }
        }
    }
    system::ensure_account()?;
    // The hook checks each renewal with the binary, months from now and as
    // root, so it needs a root-owned copy that stays, even when the service
    // unit was declined; another install's binary is never replaced.
    let bin = system::binary_for_hook()?;
    if bin != Path::new(system::BIN_PATH) {
        t.note(&format!(
            "{} belongs to another install; the renewal hook uses its own copy at {}.",
            system::BIN_PATH,
            bin.display()
        ));
    }
    // The hook installs into CERT_DIR; ensure it exists and is searchable by
    // the service group even if created earlier as root:root.
    let cert_dir = Path::new(CERT_DIR);
    if !cert_dir.exists() {
        std::fs::create_dir_all(cert_dir).map_err(|e| format!("{CERT_DIR}: {e}"))?;
        std::fs::set_permissions(cert_dir, std::fs::Permissions::from_mode(0o750)).map_err(|e| e.to_string())?;
        system::give_group(cert_dir, system::ACCOUNT)?;
    } else if std::fs::metadata(cert_dir).is_ok_and(|m| {
        use std::os::unix::fs::MetadataExt;
        m.uid() == 0 && (m.gid() == 0 || m.mode() & 0o010 == 0)
    }) {
        system::give_group(cert_dir, system::ACCOUNT)?;
        let _ = std::fs::set_permissions(cert_dir, std::fs::Permissions::from_mode(0o750));
    }
    let hook = hook_for(domain, config_path, &bin)?;
    if let Some(dir) = Path::new(HOOK_PATH).parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    system::write_system_file(HOOK_PATH, &hook, 0o755)?;
    t.ok(&format!("installed the renewal hook {HOOK_PATH}"));
    // `certbot renew` runs the hook itself after a renewal; a pair that is
    // already the lineage's is not copied (and the service reloaded) again.
    let same = |name: &str| {
        matches!(
            (std::fs::read(live.join(name)), std::fs::read(cert_dir.join(name))),
            (Ok(a), Ok(b)) if a == b
        )
    };
    // The hook also gives the files to the service group (0640): a copy made
    // by hand that root alone can read still needs it.
    let in_place = same("fullchain.pem") && same("privkey.pem") && check_pair(k).is_ok();
    let mask = system::ServicePathMask::effective();
    if in_place && service_pair_access(k, &mask).is_ok() {
        t.ok(&format!("{CERT_DIR} already holds the lineage's current certificate"));
        return Ok(());
    }
    // Run it once now to copy the current certificate.
    let out = std::process::Command::new(HOOK_PATH)
        .env("RENEWED_LINEAGE", &live)
        .output()
        .map_err(|e| format!("{HOOK_PATH}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "the hook failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    t.ok(&format!("copied the certificate to {CERT_DIR}"));
    // The hook checks the pair as root; the service opens it as its account.
    service_pair_access(k, &mask)
}

/// Whether the service could start with the kTLS pair as it is now, by the
/// unit's own criteria: it loads (an expired one still does, and keeps
/// REALITY up) and, as root, the service account can read it.
pub fn ktls_ready(config: &Config) -> Result<(), String> {
    use crate::ktls::accept::{CertIssue, check_pair};
    let Some(k) = &config.ktls else { return Ok(()) };
    match check_pair(k) {
        Ok(()) | Err(CertIssue::Expired(_)) => {}
        Err(CertIssue::Unusable(e)) => return Err(e),
    }
    service_pair_access(k, &system::ServicePathMask::effective())
}

fn service_pair_access(k: &crate::config::Ktls, mask: &system::ServicePathMask) -> Res<()> {
    for path in [&k.cert, &k.key] {
        if mask.hides(path) {
            return Err(format!(
                "{} is hidden by the effective systemd unit; move it to a service-visible directory",
                path.display()
            ));
        }
    }
    if system::is_root() && !service_can_read(k) {
        return Err(unreadable_by_service(k));
    }
    Ok(())
}

/// Whether the service account can open the configured pair. Directories
/// and their modes are not changed here: other users may rely on them, and
/// a group's write bit must not pass to the service group.
fn service_can_read(k: &crate::config::Ktls) -> bool {
    system::readable_by(system::ACCOUNT, &[&k.cert, &k.key])
}

fn unreadable_by_service(k: &crate::config::Ktls) -> String {
    let dir = k.key.parent().unwrap_or(Path::new("/"));
    format!(
        "the {acct} account cannot read {} or {}, so the service cannot start with them. \
         Let it search {} (and every directory above), e.g. `setfacl -n -m g:{acct}:x {}`: \
         -n keeps the ACL mask, which must then allow x",
        k.cert.display(),
        k.key.display(),
        dir.display(),
        dir.display(),
        acct = system::ACCOUNT
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::term::tests::{output, scripted};

    #[test]
    fn sharing_a_certificate_leaves_external_files_and_directories_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let external = dir.path().join("managed-by-another-service");
        let link = dir.path().join("linked.pem");
        let alias = dir.path().join("alias.pem");
        let subdir = dir.path().join("subdir");
        let local = dir.path().join("local.pem");
        std::fs::write(&external, "external").unwrap();
        std::fs::write(&local, "ours").unwrap();
        std::fs::create_dir(&subdir).unwrap();
        let mode = |p: &Path| p.metadata().unwrap().permissions().mode() & 0o777;
        for path in [&external, &local] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::set_permissions(&subdir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&external, &link).unwrap();
        std::fs::hard_link(&external, &alias).unwrap();
        let mut t = scripted("");
        share_file(&mut t, &local);
        assert_eq!(mode(&local), 0o640);
        share_file(&mut t, &dir.path().join("missing.pem"));
        assert!(output(&t).is_empty());
        for path in [&link, &alias, &subdir] {
            share_file(&mut t, path);
            assert_eq!(mode(&external), 0o600);
            assert_eq!(mode(&subdir), 0o700);
            assert!(output(&t).contains(path.to_str().unwrap()));
        }
    }

    #[test]
    fn the_hook_and_service_keep_the_config_directory_for_relative_certificate_paths() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let target = elsewhere.join("current.toml");
        std::fs::write(&target, "settings").unwrap();
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let hook = hook_for("vpn.example.org", &link, Path::new("/bin/true")).unwrap();
        assert_eq!(absolute_path(&link).unwrap(), link);
        assert!(hook.contains(link.to_str().unwrap()));
        assert!(!hook.contains(target.to_str().unwrap()));
    }

    /// One lineage for every domain; wildcards make it a DNS-01 request and
    /// name it after their parent when there is no exact name.
    #[test]
    fn certbot_requests_cover_every_domain() {
        let d = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let two = d(&["vpn.example.org", "cdn.example.org"]);
        assert_eq!(lineage_name(&two), Some("vpn.example.org"));
        assert_eq!(
            request_command("vpn.example.org", &two),
            "certbot certonly --standalone --cert-name vpn.example.org -d 'vpn.example.org' -d 'cdn.example.org'"
        );
        let wild = d(&["*.example.org"]);
        assert_eq!(lineage_name(&wild), Some("example.org"));
        assert_eq!(
            request_command("example.org", &wild),
            "certbot certonly --manual --preferred-challenges dns --cert-name example.org -d '*.example.org'"
        );
        assert_eq!(lineage_name(&d(&["*.a.test", "b.test"])), Some("b.test"));
        assert_eq!(lineage_name(&[]), None);
        // A name the wildcard covers is left out of the order; a deeper one
        // or another parent's is not.
        let mixed = d(&["vpn.example.org", "*.example.org", "a.b.example.org", "example.org"]);
        assert_eq!(
            request_names(&mixed),
            ["*.example.org", "a.b.example.org", "example.org"]
        );
        assert_eq!(
            request_command("vpn.example.org", &mixed),
            "certbot certonly --manual --preferred-challenges dns --cert-name vpn.example.org -d '*.example.org' -d 'a.b.example.org' -d 'example.org'"
        );
    }

    /// A lineage validated by hand is renewed with its own names (no `-d`),
    /// challenge and key settings; any other with `certbot renew`.
    #[test]
    fn renewal_keeps_the_lineage_settings() {
        assert_eq!(
            renew_args("vpn.example.org", None),
            ["renew", "--cert-name", "vpn.example.org"]
        );
        let auto = "[renewalparams]\nauthenticator = standalone\nreuse_key = True\n";
        assert_eq!(renew_args("v", Some(auto)), ["renew", "--cert-name", "v"]);
        let dns = "[renewalparams]\nauthenticator = manual\npref_challs = dns-01,\nreuse_key = True\nkey_type = ecdsa\nelliptic_curve = secp384r1\nrsa_key_size = 2048\n";
        assert_eq!(
            renew_args("v", Some(dns)),
            [
                "certonly",
                "--manual",
                "--cert-name",
                "v",
                "--preferred-challenges",
                "dns-01",
                "--reuse-key",
                "--key-type",
                "ecdsa",
                "--elliptic-curve",
                "secp384r1"
            ]
        );
        let http = "[renewalparams]\nauthenticator = manual\npref_challs = http-01, dns-01,\nkey_type = rsa\nrsa_key_size = 4096\n";
        assert_eq!(
            renew_args("v", Some(http)),
            [
                "certonly",
                "--manual",
                "--cert-name",
                "v",
                "--preferred-challenges",
                "http-01,dns-01",
                "--key-type",
                "rsa",
                "--rsa-key-size",
                "4096"
            ]
        );
        let old = "[renewalparams]\nauthenticator = manual\nmanual_auth_hook = None\n";
        assert_eq!(renew_args("v", Some(old)), ["certonly", "--manual", "--cert-name", "v"]);
    }

    #[test]
    fn a_manual_lineage_without_a_hook_is_recognised() {
        let manual = "version = 2.9.0\n[renewalparams]\nauthenticator = manual\npref_challs = dns-01,\n";
        assert!(manual_without_hook(manual));
        assert!(!manual_without_hook(&format!(
            "{manual}manual_auth_hook = /root/dns.sh\n"
        )));
        assert!(!manual_without_hook("[renewalparams]\nauthenticator = standalone\n"));
        assert!(!manual_without_hook(
            "[renewalparams]\nauthenticator = dns-cloudflare\n"
        ));
    }

    fn run_hook(script: &str, dest: &Path, lineage: &Path) -> std::process::Output {
        let group = std::process::Command::new("id").arg("-gn").output().unwrap();
        std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("systemctl() {{ return 1; }}\n{script}"))
            .env_remove("DOMAIN")
            .env_remove("CONFIG")
            .env_remove("BIN")
            .env("DEST", dest)
            .env("GROUP", String::from_utf8_lossy(&group.stdout).trim())
            .env("RENEWED_LINEAGE", lineage)
            .output()
            .unwrap()
    }

    #[test]
    fn the_renewal_hook_asks_the_binary_to_reload_only_the_checked_config() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("dest");
        let live = dir.path().join("vpn.example.org");
        std::fs::create_dir(&dest).unwrap();
        std::fs::create_dir(&live).unwrap();
        std::fs::write(live.join("fullchain.pem"), "renewed cert").unwrap();
        std::fs::write(live.join("privkey.pem"), "renewed key").unwrap();
        let bin = dir.path().join("service helper");
        std::fs::write(&bin, "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$DEST/actions\"\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = dir.path().join("operator's file.toml");
        let hook = hook_for("vpn.example.org", &config, &bin).unwrap();
        let out = run_hook(&hook, &dest, &live);
        assert!(out.status.success(), "{:?}", out.stderr);
        let actions = std::fs::read_to_string(dest.join("actions")).unwrap();
        let name = config.to_str().unwrap();
        assert_eq!(
            actions.lines().collect::<Vec<_>>(),
            ["check", "--ignore-bind-overlap", "-c", name, "reload", "-c", name,]
        );
    }

    #[test]
    fn the_hook_rolls_back_a_failed_second_rename_and_preserves_linked_originals() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("certificate directory");
        let live = dir.path().join("vpn.example.org");
        std::fs::create_dir(&dest).unwrap();
        std::fs::create_dir(&live).unwrap();
        let cert = dest.join("fullchain.pem");
        let key = dest.join("privkey.pem");
        std::fs::write(live.join("fullchain.pem"), "new cert").unwrap();
        std::fs::write(live.join("privkey.pem"), "new key").unwrap();
        std::fs::write(dest.join("old cert"), "old cert").unwrap();
        std::os::unix::fs::symlink("old cert", &cert).unwrap();
        std::fs::write(&key, "old key").unwrap();
        let hook = hook_for("vpn.example.org", &dest.join("config.toml"), Path::new("/bin/true")).unwrap();
        let fail_key = r#"
mv() {
    case "$*" in
        *privkey.pem.new*) echo "simulated key failure" >&2; return 1 ;;
        *) command mv "$@" ;;
    esac
}
"#;
        let failed = run_hook(&format!("{fail_key}\n{hook}"), &dest, &live);
        assert!(!failed.status.success());
        assert!(String::from_utf8_lossy(&failed.stderr).contains("simulated key failure"));
        assert_eq!(std::fs::read_to_string(&cert).unwrap(), "old cert");
        assert_eq!(std::fs::read_link(&cert).unwrap(), Path::new("old cert"));
        assert_eq!(std::fs::read_to_string(&key).unwrap(), "old key");
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 3);
    }

    #[test]
    fn renewal_uses_private_staging_and_leaves_existing_scratch_names_alone() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("dest");
        let live = dir.path().join("vpn.example.org");
        std::fs::create_dir(&dest).unwrap();
        std::fs::create_dir(&live).unwrap();
        let marker = dest.join("unrelated");
        std::fs::write(&marker, "leave alone").unwrap();
        std::os::unix::fs::symlink(&marker, dest.join("privkey.pem.old")).unwrap();
        std::fs::write(dest.join("fullchain.pem.new"), "unrelated").unwrap();
        for file in ["fullchain.pem", "privkey.pem"] {
            std::fs::write(live.join(file), format!("renewed {file}")).unwrap();
            std::fs::write(dest.join(file), "old").unwrap();
        }
        let hook = hook_for("vpn.example.org", &dest.join("config.toml"), Path::new("/bin/true")).unwrap();
        let renewed = run_hook(&hook, &dest, &live);
        assert!(renewed.status.success(), "{:?}", renewed.stderr);
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "leave alone");
        assert!(dest.join("privkey.pem.old").is_symlink());
        assert_eq!(
            std::fs::read_to_string(dest.join("fullchain.pem.new")).unwrap(),
            "unrelated"
        );
        for file in ["fullchain.pem", "privkey.pem"] {
            let installed = dest.join(file);
            assert_eq!(std::fs::read_to_string(&installed).unwrap(), format!("renewed {file}"));
            assert_eq!(installed.metadata().unwrap().permissions().mode() & 0o777, 0o640);
        }
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 5);
    }

    /// The installed hook names its lineage and config, and the hook leaves
    /// the certificate alone for any other lineage, or with no DOMAIN at all.
    #[test]
    fn the_hook_renews_only_its_own_lineage() {
        let dir = std::env::temp_dir().join(format!("rk-hook-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (dest, other) = (dir.join("dest"), dir.join("live/web.example.org"));
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("fullchain.pem"), "web").unwrap();
        std::fs::write(other.join("privkey.pem"), "web").unwrap();
        std::fs::write(dest.join("fullchain.pem"), "ours").unwrap();
        let config = dest.join("config.toml");
        std::fs::write(&config, "").unwrap();

        let hook = hook_for("vpn.example.org", &config, Path::new("/usr/bin/false")).unwrap();
        assert!(hook.contains("DOMAIN=${DOMAIN:-vpn.example.org}"), "{hook}");
        assert!(
            hook.contains(&format!("CONFIG=${{CONFIG:-'{}'}}", config.display())),
            "{hook}"
        );
        assert!(hook.contains("BIN=${BIN:-'/usr/bin/false'}"), "{hook}");
        let out = run_hook(&hook, &dest, &other);
        assert!(out.status.success(), "another lineage is skipped quietly");

        let out = run_hook(CERTBOT_HOOK, &dest, &other);
        assert!(!out.status.success(), "no DOMAIN is an error");
        assert!(String::from_utf8_lossy(&out.stderr).contains("DOMAIN is not set"));

        assert_eq!(std::fs::read_to_string(dest.join("fullchain.pem")).unwrap(), "ours");
        assert!(!dest.join("fullchain.pem.new").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A pair that `check` rejects is never left in place: the previous pair
    /// comes back, and with none, nothing stays (so setup copies again later).
    #[test]
    fn a_rejected_certificate_is_rolled_back() {
        let dir = std::env::temp_dir().join(format!("rk-hook-rb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (dest, live) = (dir.join("dest"), dir.join("live/vpn.example.org"));
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::create_dir_all(&live).unwrap();
        std::fs::write(live.join("fullchain.pem"), "wrong").unwrap();
        std::fs::write(live.join("privkey.pem"), "wrong").unwrap();
        let config = dest.join("config.toml");
        std::fs::write(&config, "").unwrap();
        let hook = hook_for("vpn.example.org", &config, Path::new("/usr/bin/false")).unwrap();
        let run = |bin: &str| {
            let group = std::process::Command::new("id").arg("-gn").output().unwrap();
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&hook)
                .env("DEST", &dest)
                .env("GROUP", String::from_utf8_lossy(&group.stdout).trim())
                .env("RENEWED_LINEAGE", &live)
                .env("BIN", bin)
                .output()
                .unwrap()
        };
        let names = |d: &Path| {
            let mut v: Vec<String> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            v.sort();
            v
        };

        let out = run("/nonexistent/reality-ktls");
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("not found"));
        assert_eq!(
            names(&dest),
            ["config.toml"],
            "no binary to check with: nothing is touched"
        );

        assert!(!run("/usr/bin/false").status.success());
        assert_eq!(names(&dest), ["config.toml"], "a first pair that fails leaves nothing");

        std::fs::write(dest.join("fullchain.pem"), "ours").unwrap();
        std::fs::write(dest.join("privkey.pem"), "ours").unwrap();
        assert!(!run("/usr/bin/false").status.success());
        assert_eq!(names(&dest), ["config.toml", "fullchain.pem", "privkey.pem"]);
        assert_eq!(std::fs::read_to_string(dest.join("fullchain.pem")).unwrap(), "ours");
        assert_eq!(std::fs::read_to_string(dest.join("privkey.pem")).unwrap(), "ours");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
