use super::*;
use crate::reality::auth::tests as at;
use crate::tls::record::Opener;
use crate::util::unhex;

pub fn client_hello() -> ClientHello {
    let (mut h, _) = at::transcript(&at::Spec::default());
    h.alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    h
}

/// A syntactically valid cover ServerHello for `hello` using X25519.
pub fn server_hello_msg(hello: &ClientHello, suite: u16) -> Vec<u8> {
    build_server_hello(&hello.session_id, suite, crypto::X25519, &[0x42; 32])
}

fn h(s: &str) -> Vec<u8> {
    unhex(s).unwrap()
}

fn rfc8448() -> Schedule {
    Schedule::new(
        Hash::Sha256,
        &h("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"),
        &h("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"),
    )
}

#[test]
fn rfc8448_simple_1rtt_key_schedule() {
    let s = rfc8448();
    assert_eq!(
        s.client_hs,
        h("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
    );
    assert_eq!(
        s.server_hs,
        h("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    );
    assert_eq!(
        s.master,
        h("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")
    );
    let sk = DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &s.server_hs);
    assert_eq!(sk.key_bytes(), h("3fce516009c21727d0f2e4e86ee403bc").as_slice());
    assert_eq!(sk.iv.to_vec(), h("5d313eb2671276ee13000b30"));
    let ck = DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &s.client_hs);
    assert_eq!(ck.key_bytes(), h("dbfaa693d1762c5b666af5d950258d01").as_slice());
    assert_eq!(ck.iv.to_vec(), h("5bd3c71b836e0b76bb73265f"));

    let th = h("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
    assert_eq!(
        Schedule::finished(Hash::Sha256, &s.client_hs, &th),
        h("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61")
    );
    let (c, srv) = s.app_secrets(&th);
    assert_eq!(c, h("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"));
    assert_eq!(
        srv,
        h("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643")
    );
    let sk = DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &srv);
    assert_eq!(sk.key_bytes(), h("9f02283b6c9c07efc26bb9f2ac92e356").as_slice());
    assert_eq!(sk.iv.to_vec(), h("cf782b88dd83549aadf1e984"));
}

#[test]
fn template_parses_and_patches() {
    let hello = client_hello();
    let msg = server_hello_msg(&hello, 0x1301);
    let t = ServerHelloTemplate::parse(&msg, &hello).unwrap();
    assert_eq!((t.suite, t.group), (0x1301, crypto::X25519));
    let patched = t.patch(&hello.session_id, &[0x99; 32]).unwrap();
    assert_eq!(patched.len(), msg.len());
    assert_eq!(&patched[..msg.len() - 32 - 6], &msg[..msg.len() - 32 - 6]);
    assert!(patched.windows(32).any(|w| w == [0x99; 32]));
    assert!(t.patch(&hello.session_id, &[0; 31]).is_none());
    // HRR random, wrong session id, unoffered suite, group without client share.
    let mut hrr = msg.clone();
    hrr[6..38].copy_from_slice(&HRR_RANDOM);
    assert!(ServerHelloTemplate::parse(&hrr, &hello).is_none());
    let mut bad = msg.clone();
    bad[39] ^= 1;
    assert!(ServerHelloTemplate::parse(&bad, &hello).is_none());
    assert!(ServerHelloTemplate::parse(&server_hello_msg(&hello, 0x1302), &hello).is_none());
    let p256 = build_server_hello(&hello.session_id, 0x1301, crypto::SECP256R1, &[4; 65]);
    assert!(ServerHelloTemplate::parse(&p256, &hello).is_none());
    for cut in 0..msg.len() {
        assert!(ServerHelloTemplate::parse(&msg[..cut], &hello).is_none());
    }
}

fn flight_with(shape: Shape, emit_ccs: bool) -> (ServerFlight, ClientHello, CertTemplate) {
    let hello = client_hello();
    let template = ServerHelloTemplate::parse(&server_hello_msg(&hello, 0x1301), &hello).unwrap();
    let cover = CoverFlight {
        template: Some(template),
        emit_ccs,
        shape,
    };
    let cert = CertTemplate::new().unwrap();
    let authed = Authed {
        user: 1,
        auth_key: [0x5a; 32],
    };
    (build_flight(&cert, &hello, &authed, &cover).unwrap(), hello, cert)
}

fn records(mut wire: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let n = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        out.push(wire[..n].to_vec());
        wire = &wire[n..];
    }
    out
}

/// Decrypts the handshake records and returns the message types in order.
fn message_types(f: &ServerFlight, recs: &[Vec<u8>]) -> Vec<u8> {
    let mut opener = Opener::new(f.server_hs).unwrap();
    let mut types = Vec::new();
    for r in recs {
        let mut r = r.clone();
        let (ct, range) = opener.open(&mut r).unwrap();
        assert_eq!(ct, CT_HANDSHAKE);
        let mut p = &r[range];
        while !p.is_empty() {
            types.push(p[0]);
            let l = usize::from(p[1]) << 16 | usize::from(p[2]) << 8 | usize::from(p[3]);
            p = &p[4 + l..];
        }
    }
    types
}

#[test]
fn coalesced_flight_has_exact_wire_length() {
    let (f, _, _) = flight_with(Shape::Coalesced { wire_len: 2400 }, true);
    let recs = records(&f.wire);
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0][0], CT_HANDSHAKE);
    assert_eq!(recs[1], CCS_RECORD);
    assert_eq!(recs[2].len(), 2400);
    assert_eq!(message_types(&f, &recs[2..]), vec![8, 11, 15, 20]);
    assert_eq!(f.tx.seq, 0);
}

#[test]
fn positional_flight_has_exact_wire_lengths_and_nst() {
    let lens = [60, 400, 150, 80];
    let (f, hello, _) = flight_with(
        Shape::Positional {
            wire_lens: lens,
            pre_cfin_nst: Some(260),
        },
        false,
    );
    let recs = records(&f.wire);
    // ServerHello, no CCS, four records, NST.
    assert_eq!(recs.len(), 6);
    for (i, l) in lens.iter().enumerate() {
        assert_eq!(recs[1 + i].len(), *l);
    }
    assert_eq!(recs[5].len(), 260);
    assert_eq!(message_types(&f, &recs[1..5]), vec![8, 11, 15, 20]);
    assert_eq!(f.tx.seq, 1);
    // The ticket opens under the server application key at seq 0.
    let mut tx0 = f.tx;
    tx0.seq = 0;
    let mut nst = recs[5].clone();
    let (ct, range) = Opener::new(tx0).unwrap().open(&mut nst).unwrap();
    assert_eq!((ct, nst[range.start]), (CT_HANDSHAKE, 4));
    // ALPN "h2" fits slot 0 (60 >= 22 + 6 + 7).
    let mut o = Opener::new(f.server_hs).unwrap();
    let mut ee = recs[1].clone();
    let (_, r) = o.open(&mut ee).unwrap();
    assert!(ee[r].windows(2).any(|w| w == b"h2"));
    let _ = hello;
}

#[test]
fn positional_alpn_dropped_when_it_does_not_fit() {
    let (f, _, _) = flight_with(
        Shape::Positional {
            wire_lens: [30, 400, 150, 80],
            pre_cfin_nst: None,
        },
        true,
    );
    let recs = records(&f.wire);
    let mut o = Opener::new(f.server_hs).unwrap();
    let mut ee = recs[2].clone();
    let (_, r) = o.open(&mut ee).unwrap();
    assert_eq!(ee[r].len(), 6);
}

#[test]
fn flight_falls_back_to_unshaped_when_too_small() {
    for shape in [
        Shape::Coalesced { wire_len: 300 },
        Shape::Positional {
            wire_lens: [60, 100, 150, 80],
            pre_cfin_nst: Some(100),
        },
        Shape::None,
    ] {
        let (f, _, _) = flight_with(shape, true);
        let recs = records(&f.wire);
        assert_eq!(recs.len(), 3, "{shape:?}");
        assert_eq!(message_types(&f, &recs[2..]), vec![8, 11, 15, 20]);
        assert_eq!(f.tx.seq, 0);
    }
}

#[test]
fn flight_is_self_consistent_for_a_client() {
    let (f, hello, cert) = flight_with(Shape::None, true);
    let recs = records(&f.wire);
    // Client side: ServerHello key share -> shared secret -> same keys.
    let sh = &recs[0][5..];
    let share = &sh[sh.len() - 32 - 6..sh.len() - 6];
    let client = crypto::StaticX25519::new(&[0x22; 32]).unwrap();
    let shared = client.agree(share.try_into().unwrap()).unwrap();
    let mut transcript = hello.raw().to_vec();
    transcript.extend_from_slice(sh);
    let s = Schedule::new(Hash::Sha256, &shared, &crypto::digest(Hash::Sha256, &transcript));
    let mut o = Opener::new(DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &s.server_hs)).unwrap();
    let mut r = recs[2].clone();
    let (_, range) = o.open(&mut r).unwrap();
    let p = &r[range];
    // EE(6) then Certificate: cert DER carries the REALITY HMAC.
    let cert_start = 6 + 4 + 1 + 3 + 3;
    let der = &p[cert_start..];
    let mac = crypto::hmac_sha512(&[0x5a; 32], cert.public_key());
    assert!(der.windows(64).any(|w| w == mac));
    // The client's Finished verifies against our expectation.
    let th = {
        let mut t = transcript.clone();
        t.extend_from_slice(&p[..p.len()]);
        crypto::digest(Hash::Sha256, &t)
    };
    let expected = handshake_msg(20, &Schedule::finished(Hash::Sha256, &s.client_hs, &th));
    assert_eq!(expected, f.expected_client_finished);
}

#[test]
fn a_session_ticket_is_well_formed_and_random() {
    let parts = |message: Vec<u8>| {
        assert_eq!(message[0], 4);
        let body = &message[4..];
        assert_eq!(message[1..4], (body.len() as u32).to_be_bytes()[1..]);
        assert_eq!(body[..4], 7200_u32.to_be_bytes());
        assert_eq!(body[8], 8);
        assert_eq!(body[17..19], (NST_DEFAULT_TICKET as u16).to_be_bytes());
        let ticket = 19..19 + NST_DEFAULT_TICKET;
        assert_eq!(body[ticket.end..], [0, 0]);
        [body[4..8].to_vec(), body[9..17].to_vec(), body[ticket].to_vec()]
    };
    // Four tickets, as a pair may well draw the same four-byte offset.
    let tickets: Vec<_> = (0..4).map(|_| parts(new_session_ticket(0).0)).collect();
    let differ = |part: fn(&[Vec<u8>; 3]) -> &[u8]| tickets.iter().any(|t| part(t) != part(&tickets[0]));
    assert!(differ(|t| &t[0]));
    assert!(differ(|t| &t[1]));
    assert!(differ(|t| &t[2][..16]));
    assert!(differ(|t| &t[2][NST_DEFAULT_TICKET - 16..]));
}

#[test]
fn post_tickets_advance_sequence_and_match_profile() {
    let (mut f, _, _) = flight_with(Shape::None, true);
    let profile = TicketProfile {
        wire_lens: vec![230, 0, 312, HEADER_LEN + MAX_CIPHERTEXT],
    };
    let wire = post_tickets(&mut f.tx, &profile).unwrap();
    let recs = records(&wire);
    assert_eq!(recs.len(), 4);
    assert_eq!(recs[0].len(), 230);
    assert_eq!(recs[2].len(), 312);
    assert_eq!(recs[1].len(), 5 + NST_FIXED + NST_DEFAULT_TICKET + 17);
    // Oversized cover NST uses inner padding so plaintext stays <= MAX_PLAINTEXT.
    assert_eq!(recs[3].len(), HEADER_LEN + MAX_CIPHERTEXT);
    assert_eq!(f.tx.seq, 4);
}

#[test]
fn defaults_without_template_choose_client_group_and_suite() {
    let mut hello = client_hello();
    hello.cipher_suites = vec![0x1303, 0x1301];
    let cert = CertTemplate::new().unwrap();
    let authed = Authed {
        user: 0,
        auth_key: [1; 32],
    };
    let f = build_flight(&cert, &hello, &authed, &CoverFlight::default()).unwrap();
    let recs = records(&f.wire);
    assert_eq!(recs[1], CCS_RECORD);
    assert_eq!(&recs[0][5 + 4 + 2 + 32 + 1 + 32..][..2], &[0x13, 0x03]);
    assert_eq!(f.tx.aead, Aead::Chacha20Poly1305);
}
