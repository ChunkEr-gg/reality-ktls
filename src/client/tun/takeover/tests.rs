use super::super::services::tests::{LAN, Mac, WIFI};
use super::*;
use crate::client::programs::NETWORKSETUP;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

/// A system that writes down what it is told.
#[derive(Clone, Default)]
struct System {
    commands: Arc<Mutex<Vec<String>>>,
    /// Commands that contain this fail with that.
    broken: Arc<Mutex<Option<(&'static str, &'static str)>>>,
    mac: Mac,
}

impl System {
    fn runner(&self) -> Runner {
        let system = self.clone();
        Box::new(move |program, args| {
            if program == NETWORKSETUP {
                return system.mac.answer(args);
            }
            let command = format!("{program} {}", args.join(" "));
            if let Some((which, error)) = *system.broken.lock().unwrap()
                && command.contains(which)
            {
                return Err(error.into());
            }
            system.commands.lock().unwrap().push(command);
            Ok(String::new())
        })
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.commands.lock().unwrap())
    }

    fn fail(&self, which: &'static str, error: &'static str) {
        *self.broken.lock().unwrap() = Some((which, error));
    }
}

fn put(root: &Path, file: &str, text: &str) {
    let file = root.join(file);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, text).unwrap();
}

const ADDRESSES: [&str; 3] = [
    "ip addr add 198.18.0.1/15 dev tun7",
    "ip link set tun7 mtu 65535 up",
    "ip -6 addr add fd6e:6f72:7468::1/64 dev tun7 nodad",
];
const FLUSH: [&str; 2] = [
    "ip -4 route flush dev tun7 proto static",
    "ip -6 route flush dev tun7 proto static",
];

#[test]
fn linux_sends_everything_and_its_questions_to_the_device() {
    let (system, root) = (System::default(), crate::test_dir());
    put(
        root.path(),
        "etc/resolv.conf",
        "nameserver 192.168.1.1\nnameserver 127.0.0.1\nnameserver 2001:db8::53\n",
    );
    let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
    assert_eq!(system.take(), ADDRESSES);
    takeover.up().unwrap();
    assert_eq!(
        system.take(),
        [
            "ip -4 route add 0.0.0.0/1 dev tun7 proto static",
            "ip -4 route add 128.0.0.0/2 dev tun7 proto static",
            "ip -4 route add 192.0.0.0/3 dev tun7 proto static",
            "ip -6 route add ::/1 dev tun7 proto static",
            "ip -4 route add 192.168.1.1 dev tun7 proto static",
            "ip -6 route add 2001:db8::53 dev tun7 proto static",
        ]
    );
    takeover.down().unwrap();
    assert_eq!(system.take(), FLUSH);
}

/// Another network has others, and nobody tells.
#[test]
fn new_resolvers_nearby_are_not_asked_past_the_device() {
    let (system, root) = (System::default(), crate::test_dir());
    let conf = "etc/resolv.conf";
    put(root.path(), conf, "nameserver 192.168.1.1\n");
    let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
    takeover.follow_resolvers();
    assert_eq!(system.take(), ADDRESSES, "nothing goes to the device yet");
    takeover.up().unwrap();
    system.take();
    takeover.follow_resolvers();
    assert!(system.take().is_empty(), "nothing is new");

    put(root.path(), conf, "nameserver 10.7.0.1\nnameserver 2001:db8::53\n");
    system.fail("10.7.0.1", "RTNETLINK answers: No buffer space available");
    takeover.follow_resolvers();
    system.take();
    system.fail("nothing", "");
    takeover.follow_resolvers();
    let routes = [
        "ip -4 route add 10.7.0.1 dev tun7 proto static",
        "ip -6 route add 2001:db8::53 dev tun7 proto static",
    ];
    assert_eq!(system.take(), routes, "what failed is tried again");
    takeover.follow_resolvers();
    assert!(system.take().is_empty());

    takeover.down().unwrap();
    assert_eq!(system.take(), FLUSH);
    put(root.path(), conf, "nameserver 10.8.0.1\n");
    takeover.follow_resolvers();
    assert!(system.take().is_empty(), "it is not ours any more");
}

#[test]
fn systemd_resolved_asks_the_client_until_the_end() {
    let (system, root) = (System::default(), crate::test_dir());
    let resolved = root.path().join("run/systemd/resolve");
    std::fs::create_dir_all(&resolved).unwrap();
    std::fs::write(resolved.join("resolv.conf"), "").unwrap();
    let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
    takeover.up().unwrap();
    let commands = system.take();
    assert!(
        commands.contains(&"resolvectl dns tun7 198.18.0.2".into()),
        "{commands:?}"
    );
    assert!(commands.contains(&"resolvectl domain tun7 ~.".into()), "{commands:?}");
    takeover.down().unwrap();
    assert!(system.take().contains(&"resolvectl revert tun7".into()));
}

#[test]
fn a_change_that_fails_halfway_is_undone() {
    let (system, root) = (System::default(), crate::test_dir());
    put(root.path(), "proc/sys/net/ipv4/conf/all/rp_filter", "0\n");
    put(root.path(), "proc/sys/net/ipv4/conf/eth0/rp_filter", "1\n");
    let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
    system.take();
    system.fail("192.0.0.0/3", "RTNETLINK answers: File exists");
    assert!(takeover.up().unwrap_err().contains("Another VPN"));
    let commands = system.take();
    assert_eq!(commands[commands.len() - 2..], FLUSH);
    let all = root.path().join("proc/sys/net/ipv4/conf/all/rp_filter");
    assert_eq!(std::fs::read_to_string(all).unwrap(), "0");
}

#[test]
fn strict_checks_are_loosened_for_the_time_being() {
    let all = "proc/sys/net/ipv4/conf/all/rp_filter";
    for (before, eth0, during) in [
        ("0\n", "1\n", "2"),
        ("1\n", "0\n", "2"),
        ("0\n", "2\n", "0\n"),
        ("2\n", "1\n", "2\n"),
    ] {
        let (system, root) = (System::default(), crate::test_dir());
        put(root.path(), all, before);
        put(root.path(), "proc/sys/net/ipv4/conf/eth0/rp_filter", eth0);
        put(root.path(), "proc/sys/net/ipv4/conf/lo/rp_filter", "1\n");
        let now = || std::fs::read_to_string(root.path().join(all)).unwrap();
        let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
        takeover.up().unwrap();
        assert_eq!(now(), during, "{before:?} {eth0:?}");
        takeover.down().unwrap();
        assert_eq!(now().trim(), before.trim());
    }
}

#[test]
fn ipv6_never_goes_past_the_device() {
    let (system, root) = (System::default(), crate::test_dir());
    system.fail("-6 addr", "RTNETLINK answers: Permission denied");
    let mut takeover = Takeover::new(system.runner(), "tun7".into(), false, root.path()).unwrap();
    takeover.up().unwrap();
    assert!(
        !system.take().iter().any(|command| command.contains("-6")),
        "there is none"
    );
    takeover.down().unwrap();
    let zeros = "0".repeat(32);
    put(
        root.path(),
        "proc/net/ipv6_route",
        &format!(
            "{zeros} 00 {zeros} 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n"
        ),
    );
    assert!(takeover.up().unwrap_err().contains("IPv6"));
}

#[test]
fn a_mac_sends_everything_and_its_questions_to_the_device() {
    let (system, root) = (System::default(), crate::test_dir());
    system.mac.put(WIFI, &["9.9.9.9"]);
    let mut takeover = Takeover::new(system.runner(), "utun7".into(), true, root.path()).unwrap();
    assert_eq!(
        system.take(),
        [
            "/sbin/ifconfig utun7 inet 198.18.0.1 198.18.0.2 netmask 255.254.0.0 mtu 9000 up",
            "/sbin/ifconfig utun7 inet6 fd6e:6f72:7468::1 prefixlen 64",
        ]
    );
    takeover.up().unwrap();
    let commands = system.take();
    for net in [
        "-inet 198.18.0.0/15",
        "-inet 1.0.0.0/8",
        "-inet 192.0.0.0/3",
        "-inet6 2000::/3",
    ] {
        let command = format!("/sbin/route -n add {net} -interface utun7");
        assert!(commands.contains(&command), "{commands:?}");
    }
    assert_eq!(system.mac.get(WIFI), ["198.18.0.2"]);
    assert_eq!(system.mac.get(LAN), ["198.18.0.2"]);
    takeover.down().unwrap();
    assert_eq!(system.mac.get(WIFI), ["9.9.9.9"]);
    assert!(system.mac.get(LAN).is_empty());
    let commands = system.take();
    assert!(commands.contains(&"/sbin/route -n delete -inet 1.0.0.0/8 -interface utun7".into()));
    assert!(commands.contains(&"/usr/bin/killall -HUP mDNSResponder".into()));
}

/// Whether `net` has the address.
fn has(net: &str, ip: IpAddr) -> bool {
    let number = |ip| match ip {
        IpAddr::V4(ip) => u128::from(u32::from(ip)) << 96,
        IpAddr::V6(ip) => ip.into(),
    };
    let (start, bits) = net.split_once('/').unwrap();
    let (start, bits): (IpAddr, u32) = (start.parse().unwrap(), bits.parse().unwrap());
    start.is_ipv4() == ip.is_ipv4() && (number(start) ^ number(ip)) >> (128 - bits) == 0
}

#[test]
fn a_mac_still_finds_its_default_route() {
    let (system, root) = (System::default(), crate::test_dir());
    let mut takeover = Takeover::new(system.runner(), "utun7".into(), true, root.path()).unwrap();
    takeover.up().unwrap();
    let commands = system.take();
    let nets: Vec<&str> = commands
        .iter()
        .filter_map(|command| command.strip_prefix("/sbin/route -n add ")?.split(' ').nth(1))
        .collect();
    let is_ours = |ip: IpAddr| nets.iter().any(|net| has(net, ip));
    // It asks for these two when it looks for that route.
    for ip in ["0.0.0.0", "::", "::1", "224.0.0.251", "fe80::1", "ff02::fb"] {
        assert!(!is_ours(ip.parse().unwrap()), "{ip} of {nets:?}");
    }
    for first in 1..224 {
        let ip = Ipv4Addr::new(first, 2, 3, 4);
        assert!(is_ours(ip.into()), "{ip} of {nets:?}");
    }
    for first in (0x100..0x8000).chain([0x64]) {
        let ip = Ipv6Addr::new(first, 0xff9b, 0, 0, 0, 0, 0, 1);
        assert!(is_ours(ip.into()), "{ip} of {nets:?}");
    }
}

#[test]
fn a_mac_with_another_vpn_is_left_alone() {
    for (family, route) in [
        ("inet", "0/1    10.8.0.1    UGSc    utun3"),
        ("inet6", "::/1    utun3    USc    utun3"),
    ] {
        let (system, root) = (System::default(), crate::test_dir());
        let inner = system.runner();
        let run: Runner = Box::new(move |program, args| match args {
            ["-rn", "-f", its] if *its == family => Ok(format!("Routing tables\n\n{route}\n")),
            _ => inner(program, args),
        });
        let mut takeover = Takeover::new(run, "utun7".into(), true, root.path()).unwrap();
        assert!(takeover.up().unwrap_err().contains("Another VPN"));
        assert!(system.mac.get(WIFI).is_empty(), "nothing was changed");
        let commands = system.take();
        assert!(!commands.iter().any(|command| command.contains("add")), "{commands:?}");
    }
}

#[test]
fn a_mac_that_keeps_quiet_about_an_error_is_not_believed() {
    let (system, root) = (System::default(), crate::test_dir());
    let inner = system.runner();
    let run: Runner = Box::new(move |program, args| {
        let answer = inner(program, args)?;
        Ok(match args.contains(&"add") {
            true => "add net 1.0.0.0/8: gateway utun7: File exists\n".into(),
            false => answer,
        })
    });
    let mut takeover = Takeover::new(run, "utun7".into(), true, root.path()).unwrap();
    assert!(takeover.up().unwrap_err().contains("Another VPN"));
    assert!(system.mac.get(WIFI).is_empty(), "nothing was changed");
    // `route` does not look at whose route it deletes.
    let commands = system.take();
    assert!(
        !commands.iter().any(|command| command.contains("delete")),
        "{commands:?}"
    );
}
