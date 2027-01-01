use super::super::super::programs::tests::{ORDER, SERVICE};
use super::*;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The keys the values of a `Mac` are under.
pub const HTTP_KINDS: [&str; 2] = [KINDS[0][0], KINDS[1][0]];
pub const SOCKS_KIND: &str = KINDS[2][0];

/// Imitates the parts of macOS this module talks to.
#[derive(Default)]
pub struct Mac {
    pub values: Mutex<BTreeMap<String, String>>,
    /// Commands that fail from now on.
    pub broken: Mutex<Vec<&'static str>>,
    pub changes: Mutex<Vec<String>>,
}

impl Mac {
    pub fn new() -> Arc<Self> {
        let mac = Arc::new(Self::default());
        for [get, ..] in KINDS {
            mac.put(get, "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n");
        }
        mac.put("bypass", "*.local\n169.254/16\n");
        mac
    }

    pub fn put(&self, key: &str, value: &str) {
        self.values.lock().unwrap().insert(key.into(), value.into());
    }

    pub fn get(&self, key: &str) -> String {
        self.values.lock().unwrap()[key].clone()
    }

    pub fn runner(self: &Arc<Self>) -> Runner {
        let mac = Arc::clone(self);
        Box::new(move |program, args| mac.answer(program, args))
    }

    fn answer(&self, program: &str, args: &[&str]) -> Result<String, String> {
        if self.broken.lock().unwrap().iter().any(|b| args.contains(b)) {
            return Err("** Error: Command requires admin privileges.".into());
        }
        if program == ROUTE {
            return Ok(
                "   route to: default\ndestination: default\n    gateway: 192.168.1.1\n  \
                       interface: en0\n      flags: <UP,GATEWAY,DONE>\n"
                    .into(),
            );
        }
        assert_eq!(program, NETWORKSETUP);
        if args == ["-listnetworkserviceorder"] {
            return Ok(ORDER.into());
        }
        if args[1] != SERVICE {
            return Err(format!("{} is not a recognized network service.", args[1]));
        }
        match args[0] {
            "-getproxybypassdomains" => return Ok(self.get("bypass")),
            "-setproxybypassdomains" => {
                let list = match &args[2..] {
                    ["Empty"] => format!("There aren't any bypass domains set on {SERVICE}.\n"),
                    list => list.join("\n") + "\n",
                };
                self.put("bypass", &list);
            }
            option => {
                let [get, set, _] = KINDS.into_iter().find(|kind| kind.contains(&option)).unwrap();
                if option == get {
                    return Ok(self.get(get));
                }
                let old = self.get(get);
                let rest = old.split_once('\n').unwrap().1;
                let new = if option == set {
                    assert_eq!(args.len(), 4);
                    let (server, port) = (args[2], args[3]);
                    format!("Enabled: Yes\nServer: {server}\nPort: {port}\nAuthenticated Proxy Enabled: 0\n")
                } else {
                    let on = if args[2] == "on" { "Yes" } else { "No" };
                    format!("Enabled: {on}\n{rest}")
                };
                self.put(get, &new);
            }
        }
        self.changes.lock().unwrap().push(args.join(" "));
        Ok(String::new())
    }
}

const SOCKS: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1080);
const HTTP: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8080);

/// A proxy of the user's own, which has to come back.
fn office(mac: &Mac) {
    mac.put(
        KINDS[0][0],
        "Enabled: Yes\nServer: proxy.office.test\nPort: 3128\nAuthenticated Proxy Enabled: 0\n",
    );
    mac.put(
        KINDS[2][0],
        "Enabled: No\nServer: old.test\nPort: 1\nAuthenticated Proxy Enabled: 0\n",
    );
}

#[test]
fn everything_points_at_the_client_and_then_back() {
    for bypass in ["*.local\n169.254/16\n", "There aren't any bypass domains set on x.\n"] {
        let dir = crate::test_dir();
        let mac = Mac::new();
        office(&mac);
        mac.put("bypass", bypass);
        let before = mac.values.lock().unwrap().clone();
        let proxy = SystemProxy::new(mac.runner(), dir.path());
        proxy.enable(SOCKS, Some(HTTP)).unwrap();
        assert!(proxy.is_on());
        for (kind, port) in KINDS.iter().zip([8080, 8080, 1080]) {
            let now = mac.get(kind[0]);
            assert!(
                now.starts_with(&format!("Enabled: Yes\nServer: 127.0.0.1\nPort: {port}\n")),
                "{now}"
            );
        }
        let direct = mac.get("bypass");
        assert!(
            LOCAL.iter().all(|host| direct.lines().any(|line| line == *host)),
            "{direct}"
        );
        assert_eq!(direct.matches("*.local").count(), 1);

        proxy.restore().unwrap();
        assert!(!proxy.is_on());
        let mut after = mac.values.lock().unwrap().clone();
        // An address cannot be cleared, only switched off.
        assert!(after[KINDS[1][0]].starts_with("Enabled: No\n"));
        after.insert(KINDS[1][0].into(), before[KINDS[1][0]].clone());
        if bypass.starts_with("There") {
            assert!(after["bypass"].starts_with("There aren't any"));
            after.insert("bypass".into(), bypass.into());
        }
        assert_eq!(after, before);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        let done = mac.changes.lock().unwrap().len();
        proxy.restore().unwrap();
        assert_eq!(mac.changes.lock().unwrap().len(), done, "nothing left to restore");
    }
}

#[test]
fn without_an_http_listener_only_socks_is_used() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    office(&mac);
    let proxy = SystemProxy::new(mac.runner(), dir.path());
    proxy.enable(SOCKS, None).unwrap();
    // Web traffic would otherwise still go to the office.
    assert!(
        mac.get(KINDS[0][0])
            .starts_with("Enabled: No\nServer: proxy.office.test\n")
    );
    assert!(
        mac.get(KINDS[2][0])
            .starts_with("Enabled: Yes\nServer: 127.0.0.1\nPort: 1080\n")
    );
    proxy.restore().unwrap();
    assert!(
        mac.get(KINDS[0][0])
            .starts_with("Enabled: Yes\nServer: proxy.office.test\n")
    );
    assert!(
        mac.get(KINDS[2][0])
            .starts_with("Enabled: No\nServer: old.test\nPort: 1\n")
    );
}

#[test]
fn what_the_user_changed_meanwhile_is_left_alone() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    let proxy = SystemProxy::new(mac.runner(), dir.path());
    proxy.enable(SOCKS, Some(HTTP)).unwrap();
    let theirs = "Enabled: Yes\nServer: new.test\nPort: 9\nAuthenticated Proxy Enabled: 0\n";
    mac.put(KINDS[0][0], theirs);
    let secret = "Enabled: Yes\nServer: new.test\nPort: 9\nAuthenticated Proxy Enabled: 1\n";
    mac.put(KINDS[1][0], secret);
    proxy.restore().unwrap();
    assert_eq!(mac.get(KINDS[0][0]), theirs);
    assert_eq!(mac.get(KINDS[1][0]), secret);
    assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\n"));
}

#[test]
fn a_change_that_fails_halfway_is_undone() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    office(&mac);
    let before = mac.get(KINDS[0][0]);
    mac.broken.lock().unwrap().push(KINDS[2][1]);
    let proxy = SystemProxy::new(mac.runner(), dir.path());
    let error = proxy.enable(SOCKS, Some(HTTP)).unwrap_err();
    assert!(error.contains("admin privileges"), "{error}");
    assert!(!proxy.is_on());
    assert_eq!(mac.get(KINDS[0][0]), before);
    assert!(mac.get(KINDS[1][0]).starts_with("Enabled: No\n"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_failed_restore_can_be_repeated() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    let proxy = SystemProxy::new(mac.runner(), dir.path());
    proxy.enable(SOCKS, Some(HTTP)).unwrap();
    mac.broken.lock().unwrap().push(KINDS[0][2]);
    assert!(proxy.restore().is_err());
    assert!(proxy.is_on());
    // The others are done at once.
    assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\n"));
    mac.broken.lock().unwrap().clear();
    proxy.restore().unwrap();
    assert!(mac.get(KINDS[0][0]).starts_with("Enabled: No\n"));
    assert!(!proxy.is_on());
}

#[test]
fn the_next_client_cleans_up_after_one_that_was_killed() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    office(&mac);
    let before = mac.get(KINDS[0][0]);
    SystemProxy::new(mac.runner(), dir.path())
        .enable(SOCKS, Some(HTTP))
        .unwrap();

    let next = SystemProxy::new(mac.runner(), dir.path());
    mac.broken.lock().unwrap().push(KINDS[0][1]);
    assert!(next.recover().is_err());
    // Taking the client's own address for the user's would be the end of it.
    assert!(next.enable(SOCKS, Some(HTTP)).is_err());
    mac.broken.lock().unwrap().clear();
    assert!(next.recover().unwrap());
    assert_eq!(mac.get(KINDS[0][0]), before);
    assert!(!next.recover().unwrap());
    next.enable(SOCKS, Some(HTTP)).unwrap();
    next.restore().unwrap();
    assert_eq!(mac.get(KINDS[0][0]), before);
}

#[test]
fn an_address_of_ours_without_a_record_counts_as_off() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    mac.put(
        KINDS[2][0],
        "Enabled: Yes\nServer: 127.0.0.1\nPort: 1080\nAuthenticated Proxy Enabled: 0\n",
    );
    let proxy = SystemProxy::new(mac.runner(), dir.path());
    proxy.enable(SOCKS, Some(HTTP)).unwrap();
    proxy.restore().unwrap();
    assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\n"));
}

#[test]
fn a_closed_proxy_stays_off() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    let proxy = SystemProxy::new(mac.runner(), dir.path());
    proxy.enable(SOCKS, Some(HTTP)).unwrap();
    proxy.close().unwrap();
    assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\n"));
    assert!(proxy.enable(SOCKS, Some(HTTP)).is_err());
    proxy.close().unwrap();
}

#[test]
fn a_proxy_with_a_password_is_not_touched() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    mac.put(
        KINDS[1][0],
        "Enabled: Yes\nServer: a.test\nPort: 1\nAuthenticated Proxy Enabled: 1\n",
    );
    let proxy = SystemProxy::new(mac.runner(), dir.path());
    assert!(proxy.enable(SOCKS, Some(HTTP)).unwrap_err().contains("password"));
    assert!(mac.changes.lock().unwrap().is_empty());
}

#[test]
fn a_record_of_a_deleted_service_is_dropped() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    SystemProxy::new(mac.runner(), dir.path())
        .enable(SOCKS, Some(HTTP))
        .unwrap();
    let file = dir.path().join("system-proxy.toml");
    let text = std::fs::read_to_string(&file).unwrap();
    let next = SystemProxy::new(mac.runner(), dir.path());

    std::fs::write(&file, "service = 1").unwrap();
    let error = next.recover().unwrap_err();
    assert!(error.contains("system-proxy.toml"), "{error}");
    std::fs::write(&file, text.replace(SERVICE, "Old dock")).unwrap();
    assert!(next.recover().unwrap());
    assert!(!file.exists());
}

#[test]
fn a_restore_that_stopped_after_the_address_is_finished_later() {
    let dir = crate::test_dir();
    let mac = Mac::new();
    office(&mac);
    let proxy = SystemProxy::new(mac.runner(), dir.path());
    proxy.enable(SOCKS, Some(HTTP)).unwrap();
    mac.broken.lock().unwrap().push(KINDS[2][2]);
    assert!(proxy.restore().is_err());
    assert!(mac.get(KINDS[2][0]).starts_with("Enabled: Yes\nServer: old.test\n"));
    mac.broken.lock().unwrap().clear();
    assert!(SystemProxy::new(mac.runner(), dir.path()).recover().unwrap());
    assert!(mac.get(KINDS[2][0]).starts_with("Enabled: No\nServer: old.test\n"));
}

#[test]
fn the_record_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_dir();
    let mac = Mac::new();
    let proxy = SystemProxy::new(mac.runner(), dir.path());
    proxy.enable(SOCKS, Some(HTTP)).unwrap();
    let meta = std::fs::metadata(dir.path().join("system-proxy.toml")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
}

#[test]
fn the_primary_service_is_the_one_with_the_default_route() {
    assert_eq!(interface("  interface: en0\n"), Some("en0"));
    assert_eq!(interface("route: writing to routing socket: not in table\n"), None);

    let other_vpn: Runner = Box::new(|program, _| {
        let answer = if program == ROUTE { "interface: utun3" } else { ORDER };
        Ok(answer.into())
    });
    assert!(primary_service(&other_vpn).unwrap_err().contains("utun3"));
    let mac = Mac::new();
    assert_eq!(primary_service(&mac.runner()).unwrap(), SERVICE);
}

#[test]
fn the_record_of_root_is_for_the_owner_in_the_home_of_a_user() {
    let Some((home, user)) = crate::home_of_a_user() else {
        return;
    };
    let mac = Mac::new();
    let proxy = SystemProxy::new(mac.runner(), home.path());
    proxy.enable(SOCKS, None).unwrap();
    let file = home.path().join("system-proxy.toml");
    assert_eq!(crate::owner_and_mode(&file), (user, 0o600));
    proxy.restore().unwrap();
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);

    // It is as little a way out as the directory of the profiles.
    let (outside, link) = (crate::test_dir(), home.path().join("link"));
    std::os::unix::fs::symlink(outside.path(), &link).unwrap();
    std::fs::write(outside.path().join("system-proxy.toml"), "").unwrap();
    let proxy = SystemProxy::new(mac.runner(), &link);
    assert!(proxy.enable(SOCKS, None).is_err());
    assert!(proxy.forget().is_err());
    assert_eq!(std::fs::read(outside.path().join("system-proxy.toml")).unwrap(), b"");
}
