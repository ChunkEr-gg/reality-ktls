//! Answers what apps ask about names.
//!
//! Only the name tells which rule is about a connection, and only the server
//! should look it up. So an app gets an address that stands for the name, and
//! whoever connects to that address connects to the name.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use super::super::route::{Route, Routes, Why};
use crate::session::vless::Address;

/// From 198.18.1.0 to 198.19.255.254: nobody has these addresses (RFC 2544).
/// Those before them are for the device itself, and the next one is for all.
const FIRST: u32 = u32::from_be_bytes([198, 18, 1, 0]);
const COUNT: u32 = 0x2_0000 - 0x100 - 1;

const HEADER: usize = 12;
const A: u16 = 1;
const AAAA: u16 = 28;
const OPT: u16 = 41;
const SVCB: u16 = 64;
const HTTPS: u16 = 65;
const NO_ERROR: u8 = 0;
const NO_SUCH_NAME: u8 = 3;

/// The addresses given out. Once all are, the oldest get other names.
pub struct Names {
    start: u32,
    ring: Vec<Arc<str>>,
    next: usize,
    addresses: HashMap<Arc<str>, Ipv4Addr>,
}

impl Names {
    /// Apps may remember addresses from the last time the client ran. Another
    /// `start` keeps those from being taken for other names.
    pub fn new(start: u32) -> Self {
        Names {
            start,
            ring: Vec::new(),
            next: 0,
            addresses: HashMap::new(),
        }
    }

    /// `name` in lower case.
    pub fn address(&mut self, name: &str) -> Ipv4Addr {
        if let Some(address) = self.addresses.get(name) {
            return *address;
        }
        let place = self.next;
        self.next = (place + 1) % COUNT as usize;
        let address = Ipv4Addr::from(FIRST + (self.start % COUNT + place as u32) % COUNT);
        let name: Arc<str> = name.into();
        match self.ring.get_mut(place) {
            Some(oldest) => {
                self.addresses.remove(oldest);
                *oldest = Arc::clone(&name);
            }
            None => self.ring.push(Arc::clone(&name)),
        }
        self.addresses.insert(name, address);
        address
    }

    /// The name that an address stands for.
    pub fn name(&self, address: Ipv4Addr) -> Option<&str> {
        if !is_placeholder(address) {
            return None;
        }
        let place = (u32::from(address) - FIRST + COUNT - self.start % COUNT) % COUNT;
        self.ring.get(place as usize).map(|name| &**name)
    }
}

pub fn is_placeholder(address: Ipv4Addr) -> bool {
    (FIRST..FIRST + COUNT).contains(&u32::from(address))
}

/// What becomes of a question.
#[derive(Debug, PartialEq)]
pub enum Reply {
    Message(Vec<u8>),
    /// Only the resolvers of the network know.
    Network,
    /// They are asked first, but a public one would know as well.
    Direct,
    /// A public resolver can tell, asked through the server.
    Public,
}

/// The network has announced the domains `announced`. Any network can do that
/// with any domain, so the user has to agree, and rules always come first.
/// Nothing for what is no question.
pub fn reply(message: &[u8], names: &mut Names, routes: &Routes, announced: &[String]) -> Option<Reply> {
    let question = Question::read(message)?;
    let name = question.name.as_str();
    let answer = |code, address| Some(Reply::Message(question.answer(code, address)));
    if name == "use-application-dns.net" {
        return answer(NO_SUCH_NAME, None);
    }
    let (route, why) = routes.why(&(Address::Domain(name.into()), 0));
    let is_local = || {
        why == Why::LocalNetwork
            || routes.network_domains && announced.iter().any(|domain| is_within(name, domain))
            || reversed(name).is_some_and(|ip| crate::net::is_private(ip.into()))
    };
    if !matches!(why, Why::Rule(_)) && is_local() {
        return Some(Reply::Network);
    }
    match question.kind {
        _ if !question.plain => Some(Reply::Public),
        A => answer(NO_ERROR, Some(names.address(name))),
        AAAA | SVCB | HTTPS => answer(NO_ERROR, None),
        _ => match route {
            Route::Proxy => Some(Reply::Public),
            Route::Direct => Some(Reply::Direct),
            Route::Block => answer(NO_SUCH_NAME, None),
        },
    }
}

fn is_within(name: &str, domain: &str) -> bool {
    let Some(start) = name.len().checked_sub(domain.len()) else {
        return false;
    };
    name.as_bytes()[start..].eq_ignore_ascii_case(domain.as_bytes())
        && (start == 0 || name.as_bytes()[start - 1] == b'.')
}

/// The address in a question for the name of an address.
fn reversed(name: &str) -> Option<Ipv4Addr> {
    let reversed: Ipv4Addr = name.strip_suffix(".in-addr.arpa")?.parse().ok()?;
    Some(u32::from(reversed).swap_bytes().into())
}

struct Question<'a> {
    message: &'a [u8],
    /// In lower case.
    name: String,
    /// Whether that is all of the name, and can be part of a request.
    plain: bool,
    kind: u16,
    /// Where the rest of the message starts.
    end: usize,
}

impl<'a> Question<'a> {
    fn read(message: &'a [u8]) -> Option<Self> {
        let head = message.first_chunk::<HEADER>()?;
        // An answer or something unusual, or not one question.
        if head[2] & 0xf8 != 0 || head[4..6] != [0, 1] {
            return None;
        }
        let (mut name, mut plain, mut at) = (String::new(), true, HEADER);
        loop {
            let length = usize::from(*message.get(at)?);
            at += 1;
            if length == 0 {
                break;
            }
            // Nothing before a question could be repeated in it.
            if length > 63 || name.len() + length > 253 {
                return None;
            }
            let label = message.get(at..at + length)?;
            at += length;
            plain &= label.iter().copied().all(crate::dns::is_label_byte);
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        }
        let &[high, low, 0, 1] = message.get(at..at + 4)? else {
            return None;
        };
        Some(Question {
            message,
            name,
            plain,
            kind: u16::from_be_bytes([high, low]),
            end: at + 4,
        })
    }

    fn answer(&self, code: u8, address: Option<Ipv4Addr>) -> Vec<u8> {
        let mut out = self.message[..self.end].to_vec();
        // An answer to what was asked, by somebody who can ask others.
        out[2] = 0x80 | (self.message[2] & 1);
        out[3] = 0x80 | code;
        out[6..HEADER].fill(0);
        if let Some(address) = address {
            out[7] = 1;
            // The name of the question. Remembered for no longer than a second,
            // because the client may be gone then.
            out.extend_from_slice(&[0xc0, HEADER as u8, 0, A as u8, 0, 1, 0, 0, 0, 1, 0, 4]);
            out.extend_from_slice(&address.octets());
        }
        // Who asks with extensions doubts answers without them.
        if self.message[10..HEADER] != [0, 0] {
            out[11] = 1;
            out.extend_from_slice(&[0, 0, OPT as u8, 4, 208, 0, 0, 0, 0, 0, 0]);
        }
        out
    }
}

#[cfg(test)]
pub mod tests {
    use super::super::super::route::Routing;
    use super::*;
    use std::path::Path;

    /// A question as resolvers send it, with an OPT record.
    pub fn question(name: &str, kind: u16) -> Vec<u8> {
        let mut message = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
        for label in name.split('.').filter(|label| !label.is_empty()) {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&kind.to_be_bytes());
        message.extend_from_slice(&[0, 1]);
        message.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        message
    }

    fn routes(block: &str, direct: &str) -> Routes {
        let routing = Routing {
            block: vec![block.into()],
            direct: vec![direct.into()],
            ..Routing::default()
        };
        Routes::new(&routing, Path::new("")).unwrap()
    }

    fn ask(names: &mut Names, name: &str, kind: u16) -> Reply {
        let routes = routes("ads.example", "corp.example");
        reply(&question(name, kind), names, &routes, &[]).unwrap()
    }

    fn message(reply: Reply) -> Vec<u8> {
        match reply {
            Reply::Message(message) => message,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_address_stands_for_one_name() {
        let mut names = Names::new(7);
        let first = names.address("example.com");
        assert_eq!(names.address("example.com"), first);
        let other = names.address("example.org");
        assert_ne!(first, other);
        assert_eq!(names.name(first), Some("example.com"));
        assert_eq!(names.name(other), Some("example.org"));
        assert!(is_placeholder(first) && is_placeholder(other));
        for nobodys in [
            [198, 18, 0, 1],
            [198, 18, 0, 2],
            [198, 19, 255, 255],
            [198, 20, 0, 0],
            [9, 9, 9, 9],
        ] {
            assert_eq!(names.name(nobodys.into()), None);
        }
        assert!(!is_placeholder([198, 18, 0, 255].into()) && !is_placeholder([198, 20, 0, 0].into()));
        assert!(is_placeholder([198, 18, 1, 0].into()) && is_placeholder([198, 19, 255, 254].into()));
    }

    #[test]
    fn the_oldest_names_make_room() {
        for start in [0, 5, COUNT - 1, u32::MAX] {
            let mut names = Names::new(start);
            let first = names.address("name0");
            for i in 1..COUNT {
                assert!(is_placeholder(names.address(&format!("name{i}"))));
            }
            assert_eq!(names.name(first), Some("name0"));
            assert_eq!(names.address("one more"), first);
            assert_eq!(names.name(first), Some("one more"));
            // The old name gets another address, and takes the next one's place.
            let again = names.address("name0");
            assert_ne!(again, first);
            assert_eq!(names.name(again), Some("name0"));
            assert_eq!(names.addresses.len(), COUNT as usize);
            assert_eq!(names.ring.len(), COUNT as usize);
        }
    }

    #[test]
    fn a_name_gets_a_placeholder() {
        let mut names = Names::new(0);
        let asked = question("WWW.Example.com", A);
        let answer = message(ask(&mut names, "WWW.Example.com", A));
        let end = asked.len() - 11;
        // The same number and question, recursion available, one answer and OPT.
        assert_eq!(answer[..12], [0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1]);
        assert_eq!(answer[12..end], asked[12..end]);
        let address = names.address("www.example.com").octets();
        assert_eq!(answer[end..end + 12], [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
        assert_eq!(answer[end + 12..end + 16], address);
        assert_eq!(answer[end + 16..], [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        // Whatever becomes of the connection, the rules decide then.
        for name in ["ads.example", "www.corp.example"] {
            assert_eq!(message(ask(&mut names, name, A))[7], 1, "{name}");
        }
        // Without OPT in the question there is none in the answer.
        let mut old = asked[..end].to_vec();
        old[11] = 0;
        let answer = message(reply(&old, &mut names, &Routes::default(), &[]).unwrap());
        assert_eq!((answer[11], answer.len()), (0, end + 16));
    }

    #[test]
    fn there_is_only_the_placeholder() {
        let mut names = Names::new(0);
        for kind in [AAAA, HTTPS, SVCB] {
            let answer = message(ask(&mut names, "example.com", kind));
            assert_eq!(answer[2..12], [0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 1], "{kind}");
            assert_eq!(answer.len(), question("example.com", kind).len());
        }
        // Firefox takes this as a request not to go around the system.
        let answer = message(ask(&mut names, "use-application-dns.net", A));
        assert_eq!(answer[2..8], [0x81, 0x83, 0, 1, 0, 0]);
    }

    #[test]
    fn other_records_come_from_where_the_name_is() {
        const MX: u16 = 15;
        let mut names = Names::new(0);
        assert_eq!(ask(&mut names, "example.com", MX), Reply::Public);
        assert_eq!(ask(&mut names, "corp.example", MX), Reply::Direct);
        assert_eq!(message(ask(&mut names, "ads.example", MX))[3], 0x83);
        assert_eq!(ask(&mut names, "4.4.8.8.in-addr.arpa", 12), Reply::Public);
    }

    #[test]
    fn the_network_knows_its_own_names() {
        let mut names = Names::new(0);
        for name in [
            "nas.lan",
            "printer",
            "My Printer._ipp._tcp.local",
            "1.1.168.192.in-addr.arpa",
        ] {
            for kind in [A, AAAA, 12] {
                assert_eq!(ask(&mut names, name, kind), Reply::Network, "{name}");
            }
        }
    }

    #[test]
    fn a_network_cannot_take_names_by_announcing_their_domains() {
        let announced = ["example".into(), "office.test".into()];
        let ask = |network_domains, name: &str, kind| {
            let routing = Routing {
                network_domains,
                block: vec!["ads.example".into()],
                direct: vec!["corp.example".into()],
                proxy: vec!["www.office.test".into()],
                ..Routing::default()
            };
            let routes = Routes::new(&routing, Path::new("")).unwrap();
            reply(&question(name, kind), &mut Names::new(0), &routes, &announced).unwrap()
        };
        const MX: u16 = 15;
        for name in ["pc.office.test", "Office.Test"] {
            assert_eq!(message(ask(false, name, A))[7], 1, "a placeholder for {name}");
            assert_eq!(ask(false, name, MX), Reply::Public);
            assert_eq!(ask(true, name, A), Reply::Network);
            assert_eq!(ask(true, name, MX), Reply::Network);
        }
        assert_eq!(message(ask(true, "backoffice.test", A))[7], 1);
        // What the user says about a name counts in any case.
        for trusted in [false, true] {
            for name in ["www.office.test", "ads.example", "corp.example"] {
                assert_eq!(message(ask(trusted, name, A))[7], 1, "a placeholder for {name}");
            }
            assert_eq!(ask(trusted, "www.office.test", MX), Reply::Public);
            assert_eq!(message(ask(trusted, "ads.example", MX))[3], 0x83);
            assert_eq!(ask(trusted, "corp.example", MX), Reply::Direct);
        }
    }

    #[test]
    fn names_that_no_request_can_carry_are_left_to_resolvers() {
        assert_eq!(ask(&mut Names::new(0), "with space.example.com", A), Reply::Public);
    }

    #[test]
    fn what_is_not_a_question_gets_no_answer() {
        let whole = question("example.com", A);
        let mut names = Names::new(0);
        let mut read = |message: &[u8]| reply(message, &mut names, &Routes::default(), &[]);
        for end in 0..whole.len() - 11 {
            assert_eq!(read(&whole[..end]), None, "{end}");
        }
        for (at, byte) in [(2, 0x81), (2, 0x29), (5, 0), (5, 2), (12, 0xc0), (12, 64)] {
            let mut message = whole.clone();
            message[at] = byte;
            assert_eq!(read(&message), None, "{at}: {byte}");
        }
    }
}
