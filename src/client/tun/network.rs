//! What the network is without the device.

use std::ffi::CString;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use super::services::Servers;
use crate::client::around::{Network, default_v4, default_v6, read_resolv_conf};
use crate::client::programs::{NETWORKSETUP, Runner, service_of};

const NETSTAT: &str = "/usr/sbin/netstat";
const IPCONFIG: &str = "/usr/sbin/ipconfig";

/// Looks at a Linux system, whose files are under `root`.
pub fn linux(root: &Path) -> Network {
    let read = |file| std::fs::read_to_string(root.join(file)).unwrap_or_default();
    let mut network = read_resolv_conf(&read("etc/resolv.conf"));
    if network.servers.is_empty() {
        // Whom systemd-resolved asks, if that is who answers here.
        let resolved = read_resolv_conf(&read("run/systemd/resolve/resolv.conf"));
        network.servers = resolved.servers;
        if network.domains.is_empty() {
            network.domains = resolved.domains;
        }
    }
    network.devices = [
        default_v4(&read("proc/net/route")),
        default_v6(&read("proc/net/ipv6_route")),
    ];
    network
}

/// Looks at a Mac, given what its resolvers were before the client came.
pub fn mac(run: &Runner, servers: &Servers) -> Network {
    let device = |family| default_mac(&run(NETSTAT, &["-rn", "-f", family]).unwrap_or_default());
    let mut network = Network {
        devices: [device("inet"), device("inet6")],
        ..Network::default()
    };
    let Some(device) = network.devices.iter().flatten().next() else {
        return network;
    };
    let device = device.to_string_lossy();
    let offer = run(IPCONFIG, &["getpacket", &device]).unwrap_or_default();
    let (offered, domains) = read_offer(&offer);
    let order = run(NETWORKSETUP, &["-listnetworkserviceorder"]).unwrap_or_default();
    let set = service_of(&order, &device).map_or(&[][..], |service| servers.of(service));
    let set: Vec<IpAddr> = set.iter().filter_map(|server| server.parse().ok()).collect();
    let servers = if set.is_empty() { offered } else { set };
    network.servers = servers
        .into_iter()
        .filter(|ip| !ip.is_loopback())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    network.domains = domains;
    network
}

/// The interface of the default route in the output of `netstat -rn`.
fn default_mac(routes: &str) -> Option<CString> {
    routes.lines().find_map(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        match words[..] {
            // With an I, it is only for programs that ask for the interface.
            ["default", _, flags, device, ..] if !flags.contains('I') => CString::new(device).ok(),
            _ => None,
        }
    })
}

/// Whether a VPN takes all traffic of a Mac by halves of the address space, as
/// OpenVPN and `wg-quick` do. Then our own connections find no default route.
pub fn mac_has_halves(run: &Runner) -> bool {
    [("inet", "0/1"), ("inet6", "::/1")].into_iter().any(|(family, half)| {
        let routes = run(NETSTAT, &["-rn", "-f", family]).unwrap_or_default();
        routes.lines().any(|line| line.split_whitespace().next() == Some(half))
    })
}

/// The resolvers and domains in the output of `ipconfig getpacket`: what the
/// network offered when the Mac joined it.
fn read_offer(offer: &str) -> (Vec<IpAddr>, Vec<String>) {
    let list = |key: &str| {
        let value = offer.lines().find_map(|line| {
            let (its, value) = line.split_once("): ")?;
            (its.split_once(" (")?.0 == key).then_some(value)
        });
        let words = value.unwrap_or_default().split([',', '{', '}', ' ']);
        words
            .map(|word| word.trim_end_matches('.'))
            .filter(|word| !word.is_empty())
    };
    let servers = list("domain_name_server").filter_map(|word| word.parse().ok());
    let mut domains: Vec<String> = list("domain_name")
        .chain(list("domain_search"))
        .map(String::from)
        .collect();
    domains.dedup();
    (servers.collect(), domains)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::programs::tests::{ORDER, SERVICE};

    fn at(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|server| server.parse().unwrap()).collect()
    }

    #[test]
    fn linux_names_its_interfaces_and_resolvers() {
        let root = crate::test_dir();
        let put = |file: &str, text: &str| {
            let file = root.path().join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        };
        assert_eq!(linux(root.path()), Network::default());
        put(
            "proc/net/route",
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
             northstar0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n\
             eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
        );
        put("etc/resolv.conf", "nameserver 192.168.1.1\nsearch lan\n");
        put(
            "run/systemd/resolve/resolv.conf",
            "nameserver 192.168.7.7\nsearch office\n",
        );
        let network = Network {
            devices: [Some(c"eth0".into()), None],
            servers: at(&["192.168.1.1:53"]),
            domains: vec!["lan".into()],
        };
        assert_eq!(linux(root.path()), network);
        put("etc/resolv.conf", "nameserver 127.0.0.53\noptions edns0\n");
        let network = linux(root.path());
        assert_eq!(network.servers, at(&["192.168.7.7:53"]), "behind systemd-resolved");
        assert_eq!(network.domains, ["office"]);
    }

    const ROUTES: &str = "Routing tables\n\nInternet:\n\
        Destination        Gateway            Flags               Netif Expire\n\
        2/7                utun5              USc                 utun5       \n\
        default            link#20            UCSIg           bridge100      !\n\
        default            192.168.1.1        UGScg                 en0       \n\
        127                127.0.0.1          UCS                   lo0       \n";
    const OFFER: &str = "op = BOOTREPLY\nyiaddr = 192.168.1.23\noptions:\nOptions count is 5\n\
        dhcp_message_type (uint8): ACK 0x5\nserver_identifier (ip): 192.168.1.1\n\
        router (ip_mult): {192.168.1.1}\n\
        domain_name_server (ip_mult): {192.168.1.1, 9.9.9.9}\n\
        domain_name (string): lan\nend (none): \n";

    #[test]
    fn a_mac_names_its_interface_and_resolvers() {
        let run: Runner = Box::new(|program, args| match (program, args) {
            (NETSTAT, ["-rn", "-f", "inet"]) => Ok(ROUTES.into()),
            (NETSTAT, _) => Ok("Internet6:\ndefault  fe80::%utun0  UGcIg  utun0\n".into()),
            (IPCONFIG, ["getpacket", "en0"]) => Ok(OFFER.into()),
            (NETWORKSETUP, ["-listnetworkserviceorder"]) => Ok(ORDER.into()),
            _ => panic!("{program} {args:?}"),
        });
        let mut network = Network {
            devices: [Some(c"en0".into()), None],
            servers: at(&["192.168.1.1:53", "9.9.9.9:53"]),
            domains: vec!["lan".into()],
        };
        assert_eq!(mac(&run, &Servers::default()), network);
        // What the user chose goes first.
        let set = Servers::from_iter([(SERVICE.to_string(), vec!["8.8.4.4".to_string()])]);
        network.servers = at(&["8.8.4.4:53"]);
        assert_eq!(mac(&run, &set), network);
        let offline: Runner = Box::new(|_, _| Err("no".into()));
        assert_eq!(mac(&offline, &set), Network::default());
    }
}
