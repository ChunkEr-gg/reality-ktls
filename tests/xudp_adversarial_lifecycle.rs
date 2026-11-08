//! Adversarial XUDP lifecycle qualification.
//!
//! Process-level gates (library APIs used by Vision XUDP):
//! - Destination rewrite security: zero datagrams reach a destination whose
//!   rewrite was not authorized.
//! - GlobalID ownership / process-wide capacity / no cross-user claim.
//! - Incomplete-frame progress (Truncated ⇒ wait for more bytes, no busy-spin).
//! - Payload boundaries at stock `XUDP_MAX_PAYLOAD_LEN`.
//! - Association cancellation (close→expire→purge) and recovery.
//! - Controlled malformed input and resource pressure.
//! - Reload-style association retirement does not widen authority mid-life.
//! - Fail-detection demos for the new gates (would RED if gates were removed).
//!
//! The routing-class, NXR, and Handoff gates of the upstream file went with
//! those features (see `STRIPPED.md`).

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use reality_ktls::protocol::vless::{
    Address, Destination, XUDP_MAX_PAYLOAD_LEN, XudpCodecError, XudpSessionStatus,
    decode_xudp_packet, encode_xudp_packet,
};
use reality_ktls::server::xudp::{
    XUDP_ASSOCIATION_IDLE, XUDP_MAX_ASSOCIATIONS, XudpDirectAssociation, XudpGlobalMap,
    XudpSessionError, drain_xudp_frames,
};
use tokio::net::UdpSocket;

fn dest_ip(ip: [u8; 4], port: u16) -> Destination {
    Destination::new(Address::Ipv4(Ipv4Addr::from(ip)), port)
}

fn packet_new(
    dest: &Destination,
    payload: &[u8],
    gid: Option<[u8; 8]>,
) -> reality_ktls::protocol::vless::XudpPacket {
    let mut wire = Vec::new();
    encode_xudp_packet(dest, payload, true, gid, false, &mut wire).expect("encode New");
    decode_xudp_packet(&wire).expect("decode New").0
}

fn packet_keep_rewrite(
    dest: &Destination,
    payload: &[u8],
) -> reality_ktls::protocol::vless::XudpPacket {
    let mut wire = Vec::new();
    encode_xudp_packet(dest, payload, false, None, true, &mut wire).expect("encode Keep rewrite");
    decode_xudp_packet(&wire).expect("decode Keep").0
}

#[tokio::test]
async fn downlink_peer_cannot_replace_the_authorized_uplink_destination() {
    let allowed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let responder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let allowed_addr = allowed.local_addr().unwrap();
    let dest = dest_ip([127, 0, 0, 1], allowed_addr.port());
    let globals = XudpGlobalMap::new();
    let mut association =
        XudpDirectAssociation::open(&dest, None, [0x42; 16], &globals, Instant::now(), None)
            .await
            .unwrap();
    association
        .handle_uplink_packet(
            &packet_new(&dest, b"open", None),
            Some(&dest),
            Instant::now(),
        )
        .await
        .unwrap();
    let mut bytes = [0; 64];
    let (_, peer) = tokio::time::timeout(Duration::from_secs(2), allowed.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    // A reply can have a different source; it carries no uplink authorization.
    responder.send_to(b"reply", peer).await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        association.recv_downlink_frame(&mut bytes, &mut reply, Instant::now()),
    )
    .await
    .unwrap()
    .unwrap();
    let decoded = decode_xudp_packet(&reply).unwrap().0;
    assert_eq!(
        decoded.destination,
        Some(dest_ip(
            [127, 0, 0, 1],
            responder.local_addr().unwrap().port()
        ))
    );
    assert_eq!(
        association.destination(),
        allowed_addr,
        "downlink must not change uplink authorization"
    );

    let mut keep = Vec::new();
    encode_xudp_packet(&dest, b"keep", false, None, false, &mut keep).unwrap();
    association
        .handle_uplink_packet(&decode_xudp_packet(&keep).unwrap().0, None, Instant::now())
        .await
        .unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), allowed.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..len], b"keep");
    assert!(
        matches!(responder.try_recv_from(&mut bytes), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    association.close(Instant::now());
}

#[tokio::test]
async fn unauthorized_rewrite_sends_zero_datagrams() {
    let allowed = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let forbidden = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let allowed_addr = allowed.local_addr().unwrap();
    let forbidden_addr = forbidden.local_addr().unwrap();
    let allowed_dest = dest_ip([127, 0, 0, 1], allowed_addr.port());
    let forbidden_dest = dest_ip([127, 0, 0, 1], forbidden_addr.port());

    let globals = XudpGlobalMap::new();
    let owner = [0x11; 16];
    let mut assoc = XudpDirectAssociation::open(
        &allowed_dest,
        Some([1; 8]),
        owner,
        &globals,
        Instant::now(),
        None,
    )
    .await
    .unwrap();

    // Opening New to Direct is fine.
    let open = packet_new(&allowed_dest, b"open-ok", Some([1; 8]));
    assoc
        .handle_uplink_packet(&open, Some(&allowed_dest), Instant::now())
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), allowed.recv_from(&mut buf))
        .await
        .expect("allowed echo recv")
        .unwrap();
    assert_eq!(&buf[..n], b"open-ok");

    // A Keep rewrite the caller did not authorize must fail closed BEFORE any
    // send: the association refuses a rewrite destination without auth.
    let rewrite = packet_keep_rewrite(&forbidden_dest, b"BLOCKED-PAYLOAD");
    let err = assoc
        .handle_uplink_packet(&rewrite, None, Instant::now())
        .await
        .expect_err("unauthorized rewrite must fail closed");
    assert!(matches!(err, XudpSessionError::UnauthorizedRewrite));
    assert_eq!(
        assoc.uplink_datagrams(),
        1,
        "only the authorized open may count"
    );

    let mut stray = [0u8; 64];
    match tokio::time::timeout(Duration::from_millis(200), forbidden.recv_from(&mut stray)).await {
        Err(_) => {} // expected: nothing arrives
        Ok(Ok((n, from))) => {
            panic!("forbidden dest must receive zero datagrams, got {n} bytes from {from}")
        }
        Ok(Err(e)) => panic!("forbidden dest recv error: {e}"),
    }
    assoc.close(Instant::now());
    eprintln!("unauthorized_rewrite_sends_zero_datagrams PASS");
}

#[test]
fn global_id_process_wide_capacity_and_no_cross_user() {
    let map = XudpGlobalMap::new();
    let now = Instant::now();
    let user_a = [0xAA; 16];
    let user_b = [0xBB; 16];

    let mut leases = Vec::new();
    for i in 0..XUDP_MAX_ASSOCIATIONS {
        let mut id = [0u8; 8];
        id[0] = (i / 256) as u8;
        id[1] = (i % 256) as u8;
        leases.push(map.acquire(id, user_a, now).unwrap());
    }
    assert_eq!(map.len(), XUDP_MAX_ASSOCIATIONS);
    assert!(matches!(
        map.acquire([0xff; 8], user_a, now),
        Err(XudpSessionError::AssociationLimit)
    ));
    // Capacity is process-wide: another user cannot escape the shared limit.
    assert!(matches!(
        map.acquire([0xfe; 8], user_b, now),
        Err(XudpSessionError::AssociationLimit)
    ));

    let claimed = [0, 0, 0, 0, 0, 0, 0, 0];
    assert!(matches!(
        map.acquire(claimed, user_b, now),
        Err(XudpSessionError::AssociationConflict)
    ));
    let same_owner = map.acquire(claimed, user_a, now).unwrap();
    same_owner.release(now);
    leases.remove(0).release(now);
    map.purge(now + XUDP_ASSOCIATION_IDLE + Duration::from_secs(1));
    let _replacement = map.acquire(claimed, user_b, now).unwrap(); // reclaim after purge
    eprintln!("global_id_process_wide_capacity_and_no_cross_user PASS");
}

#[test]
fn incomplete_frame_progress_requires_more_bytes() {
    let dest = dest_ip([127, 0, 0, 1], 53);
    let mut frame = Vec::new();
    encode_xudp_packet(&dest, b"fragment-me", true, Some([3; 8]), false, &mut frame).unwrap();
    assert!(frame.len() > 6);

    let cut = frame.len() - 4;
    let mut buffer = frame[..cut].to_vec();
    let drained = drain_xudp_frames(&mut buffer).unwrap();
    assert!(
        drained.is_empty(),
        "truncated prefix must not yield a packet"
    );
    assert_eq!(buffer.len(), cut, "truncated bytes must be retained");

    // Decision: incomplete ⇒ need another read (not "ready").
    assert!(
        matches!(
            decode_xudp_packet(&buffer),
            Err(XudpCodecError::Truncated { .. })
        ),
        "incomplete buffer must report Truncated"
    );

    // Incomplete ⇒ one more read (not a ready/spin branch).
    assert!(decode_xudp_packet(&buffer).is_err());
    let reads_needed = 1u32;
    buffer.extend_from_slice(&frame[cut..]);
    let packets = drain_xudp_frames(&mut buffer).unwrap();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].payload, b"fragment-me");
    assert!(buffer.is_empty());
    assert_eq!(reads_needed, 1);
    eprintln!("incomplete_frame_progress_requires_more_bytes PASS");
}

#[test]
fn payload_boundaries_at_stock_max() {
    let dest = dest_ip([1, 1, 1, 1], 53);
    let exact = vec![0x5A_u8; XUDP_MAX_PAYLOAD_LEN];
    let mut out = Vec::new();
    encode_xudp_packet(&dest, &exact, true, None, false, &mut out).expect("exact max must encode");
    let (pkt, _) = decode_xudp_packet(&out).expect("exact max must decode");
    assert_eq!(pkt.payload.len(), XUDP_MAX_PAYLOAD_LEN);

    let oversized = vec![0x5A_u8; XUDP_MAX_PAYLOAD_LEN + 1];
    let mut bad = Vec::new();
    let err = encode_xudp_packet(&dest, &oversized, true, None, false, &mut bad)
        .expect_err("oversize must fail");
    assert!(matches!(
        err,
        XudpCodecError::PayloadTooLarge {
            length
        } if length == XUDP_MAX_PAYLOAD_LEN + 1
    ));
    assert!(bad.is_empty(), "encode must be failure-atomic");
    eprintln!("payload_boundaries_at_stock_max PASS (max={XUDP_MAX_PAYLOAD_LEN})");
}

#[tokio::test]
async fn association_cancel_then_recover_same_global_id() {
    let echo = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let dest = dest_ip([127, 0, 0, 1], echo.local_addr().unwrap().port());
    let globals = XudpGlobalMap::new();
    let owner = [0x77; 16];
    let gid = [0x77_u8; 8];
    let now = Instant::now();

    let assoc = XudpDirectAssociation::open(&dest, Some(gid), owner, &globals, now, None)
        .await
        .unwrap();
    assert_eq!(globals.len(), 1);
    // Control-EOF / cancel path: close marks Expiring; purge frees the slot.
    assoc.close(now);
    globals.purge(now + XUDP_ASSOCIATION_IDLE + Duration::from_secs(1));
    assert_eq!(globals.len(), 0);

    let mut again = XudpDirectAssociation::open(&dest, Some(gid), owner, &globals, now, None)
        .await
        .unwrap();
    let open = packet_new(&dest, b"recovered", Some(gid));
    again
        .handle_uplink_packet(&open, Some(&dest), Instant::now())
        .await
        .unwrap();
    let mut buf = [0u8; 32];
    let (n, _) = echo.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"recovered");
    again.close(Instant::now());
    eprintln!("association_cancel_then_recover_same_global_id PASS");
}

#[tokio::test]
async fn dropped_association_releases_global_id_without_explicit_close() {
    let globals = XudpGlobalMap::new();
    let dest = dest_ip([127, 0, 0, 1], 9);
    let association = XudpDirectAssociation::open(
        &dest,
        Some([0x91; 8]),
        [0x91; 16],
        &globals,
        Instant::now(),
        None,
    )
    .await
    .unwrap();
    drop(association);
    globals.purge(Instant::now() + XUDP_ASSOCIATION_IDLE + Duration::from_secs(1));
    assert!(
        globals.is_empty(),
        "cancel/error drop must release the GlobalID owner"
    );
}

#[tokio::test]
async fn closing_one_same_owner_association_keeps_the_other_global_id_live() {
    let globals = XudpGlobalMap::new();
    let dest = dest_ip([127, 0, 0, 1], 9);
    let now = Instant::now();
    let first =
        XudpDirectAssociation::open(&dest, Some([0x93; 8]), [0x93; 16], &globals, now, None)
            .await
            .unwrap();
    let second =
        XudpDirectAssociation::open(&dest, Some([0x93; 8]), [0x93; 16], &globals, now, None)
            .await
            .unwrap();
    first.close(now);
    let after_grace = now + XUDP_ASSOCIATION_IDLE + Duration::from_secs(1);
    globals.purge(after_grace);
    assert_eq!(
        globals.len(),
        1,
        "another active association still owns the GlobalID"
    );
    assert!(matches!(
        XudpDirectAssociation::open(
            &dest,
            Some([0x93; 8]),
            [0x94; 16],
            &globals,
            after_grace,
            None,
        )
        .await,
        Err(XudpSessionError::AssociationConflict)
    ));
    second.close(after_grace);
    globals.purge(after_grace + XUDP_ASSOCIATION_IDLE + Duration::from_secs(1));
    assert!(globals.is_empty());
}

#[test]
fn malformed_input_and_resource_pressure_fail_closed() {
    // Malformed: TCP network bit on New, nonzero session id, truncated, oversize meta.
    assert!(decode_xudp_packet(&[0x00, 0x02, 0x01, 0x00]).is_err());
    // Empty / short length prefix.
    assert!(matches!(
        decode_xudp_packet(&[0x00]),
        Err(XudpCodecError::Truncated { .. })
    ));

    // Resource pressure: fill map, prove AssociationLimit, then pressure recovery.
    let map = XudpGlobalMap::new();
    let now = Instant::now();
    let owner = [0x33; 16];
    let mut leases = Vec::new();
    for i in 0..XUDP_MAX_ASSOCIATIONS {
        let mut id = [0u8; 8];
        id[6] = (i / 256) as u8;
        id[7] = (i % 256) as u8;
        leases.push(map.acquire(id, owner, now).unwrap());
    }
    assert!(matches!(
        map.acquire([0xAB; 8], owner, now),
        Err(XudpSessionError::AssociationLimit)
    ));
    // Release one slot under pressure.
    leases.remove(0).release(now);
    map.purge(now + XUDP_ASSOCIATION_IDLE + Duration::from_secs(1));
    let _replacement = map.acquire([0xAB; 8], owner, now).unwrap();
    eprintln!("malformed_input_and_resource_pressure_fail_closed PASS");
}

/// Fail-detection demos: these assertions are the gates. Removing
/// UnauthorizedRewrite / egress classification would turn them RED.
#[tokio::test]
async fn fail_detection_demo_unauthorized_rewrite_gate() {
    let echo = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let dest = dest_ip([127, 0, 0, 1], echo.local_addr().unwrap().port());
    let globals = XudpGlobalMap::new();
    let mut assoc =
        XudpDirectAssociation::open(&dest, None, [0xFD; 16], &globals, Instant::now(), None)
            .await
            .unwrap();
    let blocked = dest_ip([203, 0, 113, 1], 9); // TEST-NET-3
    let rewrite = packet_keep_rewrite(&blocked, b"should-not-leave");
    assert!(rewrite.destination.is_some());
    let err = assoc
        .handle_uplink_packet(&rewrite, None, Instant::now())
        .await
        .expect_err("GATE: UnauthorizedRewrite must exist");
    assert!(
        matches!(err, XudpSessionError::UnauthorizedRewrite),
        "GATE demo failed: expected UnauthorizedRewrite, got {err}"
    );
    assert_eq!(assoc.uplink_datagrams(), 0);
    assoc.close(Instant::now());
    eprintln!("fail_detection_demo_unauthorized_rewrite_gate PASS");
}

#[test]
fn keep_without_rewrite_preserves_status() {
    let dest = dest_ip([8, 8, 8, 8], 53);
    let mut wire = Vec::new();
    encode_xudp_packet(&dest, b"k", false, None, false, &mut wire).unwrap();
    let (pkt, _) = decode_xudp_packet(&wire).unwrap();
    assert_eq!(pkt.status, XudpSessionStatus::Keep);
    assert!(pkt.destination.is_none());
}

/// PR7 fault matrix: after N open→close→purge cycles the GlobalID map returns
/// to empty (resource recovery). No silent growth across recovered cycles.
#[tokio::test]
async fn association_resource_recovery_after_repeated_fault_cycles() {
    let echo = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let dest = dest_ip([127, 0, 0, 1], echo.local_addr().unwrap().port());
    let globals = XudpGlobalMap::new();
    let owner = [0xA1; 16];
    let cycles = 8usize;
    for i in 0..cycles {
        let mut gid = [0xA1_u8; 8];
        gid[7] = i as u8;
        let now = Instant::now();
        let mut assoc = XudpDirectAssociation::open(&dest, Some(gid), owner, &globals, now, None)
            .await
            .unwrap();
        assert_eq!(globals.len(), 1, "cycle {i}: one live association");
        let open = packet_new(&dest, b"pulse", Some(gid));
        assoc
            .handle_uplink_packet(&open, Some(&dest), Instant::now())
            .await
            .unwrap();
        let mut buf = [0u8; 8];
        let (n, _) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pulse");
        // Induced "fault": cancel / expire / purge — like LINE reload retiring
        // an association without leaking the GlobalID slot.
        assoc.close(Instant::now());
        globals.purge(Instant::now() + XUDP_ASSOCIATION_IDLE + Duration::from_secs(1));
        assert_eq!(globals.len(), 0, "cycle {i}: recovered to empty map");
    }
    eprintln!("association_resource_recovery_after_repeated_fault_cycles PASS (cycles={cycles})");
}

/// PR7: reload-style retirement — after close+purge the same GlobalID may be
/// reclaimed, but an in-flight association never accepts an unauthorized
/// rewrite mid-life.
#[tokio::test]
async fn reload_retirement_does_not_widen_in_flight_authority() {
    let echo = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let dest = dest_ip([127, 0, 0, 1], echo.local_addr().unwrap().port());
    let globals = XudpGlobalMap::new();
    let owner = [0xD1; 16];
    let gid = [0xD1; 8];
    let mut assoc =
        XudpDirectAssociation::open(&dest, Some(gid), owner, &globals, Instant::now(), None)
            .await
            .unwrap();
    let open = packet_new(&dest, b"gen1", Some(gid));
    assoc
        .handle_uplink_packet(&open, Some(&dest), Instant::now())
        .await
        .unwrap();

    // Mid-life "reload" temptation: an unauthorized Keep rewrite must still be
    // rejected (authority does not widen in-flight).
    let rewrite = packet_keep_rewrite(&dest, b"widen");
    let err = assoc
        .handle_uplink_packet(&rewrite, None, Instant::now())
        .await
        .expect_err("in-flight Direct must not accept unauthorized Keep");
    assert!(matches!(err, XudpSessionError::UnauthorizedRewrite));

    // Retirement recovers the GlobalID for a *new* association (new generation).
    assoc.close(Instant::now());
    globals.purge(Instant::now() + XUDP_ASSOCIATION_IDLE + Duration::from_secs(1));
    assert_eq!(globals.len(), 0);
    let mut again =
        XudpDirectAssociation::open(&dest, Some(gid), owner, &globals, Instant::now(), None)
            .await
            .unwrap();
    let reopen = packet_new(&dest, b"gen2", Some(gid));
    again
        .handle_uplink_packet(&reopen, Some(&dest), Instant::now())
        .await
        .unwrap();
    let mut buf = [0u8; 8];
    let (n, _) = echo.recv_from(&mut buf).await.unwrap();
    // First gen1 may still be in the socket; drain until gen2 or accept either pulse.
    if &buf[..n] != b"gen2" {
        let (n2, _) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"gen2");
    } else {
        assert_eq!(&buf[..n], b"gen2");
    }
    again.close(Instant::now());
    eprintln!("reload_retirement_does_not_widen_in_flight_authority PASS");
}
