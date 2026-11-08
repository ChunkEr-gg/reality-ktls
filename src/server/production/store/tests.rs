use std::sync::{Arc, atomic::Ordering};

use crate::{
    runtime::AdmissionKind,
    server::production::{
        ProductionServer, RuntimeUpdateError,
        fixture::{
            cold_variant, entry_config, only_listener, tiny_ceiling_config, unused_loopback_port,
            with_extra_user,
        },
    },
};

#[test]
fn atomically_publishes_hot_runtime_generation() {
    let config = entry_config(8443);
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");
    let previous = server.runtime.load();
    let replacement = with_extra_user(8443, 0x22);

    assert_eq!(
        server
            .runtime
            .publish(replacement)
            .expect("compatible snapshot must publish"),
        1
    );
    let current = server.runtime.load();
    assert_eq!(previous.generation, 0);
    assert_eq!(current.generation, 1);
    assert!(!Arc::ptr_eq(&previous, &current));
}

#[test]
fn a_rejected_publication_must_not_advance_the_generation_counter() {
    let config = entry_config(unused_loopback_port());
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");
    let before = server.runtime.generation.load(Ordering::Acquire);

    let incompatible = cold_variant(config.node().listeners()[0].port);
    assert!(matches!(
        server.runtime.publish(incompatible),
        Err(RuntimeUpdateError::NetworkDialPolicyChanged)
    ));

    assert_eq!(
        server.runtime.generation.load(Ordering::Acquire),
        before,
        "a rejected candidate must leave the generation counter untouched, or the \
             next accepted publication silently skips a generation number"
    );
    assert_eq!(
        server.runtime.load().generation,
        before,
        "the live snapshot must still report the last good generation"
    );
}

#[test]
fn generations_increment_by_exactly_one_and_never_repeat() {
    let config = entry_config(unused_loopback_port());
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");
    let mut seen = vec![server.runtime.load().generation];

    for round in 1..=4u64 {
        let accepted =
            with_extra_user(config.node().listeners()[0].port, 0x20 + round as u8);
        let published = server
            .runtime
            .publish(accepted)
            .expect("an added user is a hot-compatible change");
        assert_eq!(
            published, round,
            "each accepted publication must advance the generation by exactly one"
        );

        let rejected = cold_variant(config.node().listeners()[0].port);
        assert!(server.runtime.publish(rejected).is_err());

        seen.push(published);
    }

    let mut unique = seen.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        unique.len(),
        seen.len(),
        "a generation number must never be reused: {seen:?}"
    );
    assert_eq!(seen, vec![0, 1, 2, 3, 4]);
}

#[test]
fn retired_connection_runtime_is_released_after_its_last_connection() {
    let config = entry_config(unused_loopback_port());
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");
    let snapshot = server.runtime.load();
    let old_snapshot = Arc::downgrade(&snapshot);
    let connection = only_listener(&snapshot);
    let old_runtime = Arc::downgrade(&connection);
    drop(snapshot);

    server
        .runtime
        .publish(with_extra_user(config.node().listeners()[0].port, 0x33))
        .expect("hot publication must succeed");
    assert!(old_snapshot.upgrade().is_none());
    assert!(old_runtime.upgrade().is_some());
    drop(connection);
    assert!(old_runtime.upgrade().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn reload_cannot_multiply_the_connection_ceiling() {
    let server = ProductionServer::from_config(tiny_ceiling_config()).expect("must compile");
    let governor = server.runtime.authorities.governor.clone();
    let permit_a = governor
        .try_acquire(AdmissionKind::Connection)
        .expect("first connection must be admitted");
    let permit_b = governor
        .try_acquire(AdmissionKind::Connection)
        .expect("second connection must be admitted");
    assert!(
        governor.try_acquire(AdmissionKind::Connection).is_err(),
        "the ceiling must hold before any reload"
    );

    for generation in 1..=10 {
        server
            .runtime
            .refresh()
            .unwrap_or_else(|error| panic!("reload {generation} must succeed: {error}"));
    }

    assert!(
        server
            .runtime
            .authorities
            .governor
            .try_acquire(AdmissionKind::Connection)
            .is_err(),
        "ten reloads must not multiply the connection ceiling"
    );
    drop(permit_a);
    assert!(
        server
            .runtime
            .authorities
            .governor
            .try_acquire(AdmissionKind::Connection)
            .is_ok(),
        "releasing an old-generation permit must free capacity after reloads"
    );
    drop(permit_b);
}

#[tokio::test(flavor = "current_thread")]
async fn reload_cannot_reset_the_direct_dial_rate_gate() {
    let server = ProductionServer::from_config(tiny_ceiling_config()).expect("must compile");
    // The barrier is derived, so its width is whatever the machine
    // supports; exhaust exactly that many permits rather than assuming one.
    let width = server.runtime.policy.direct_barrier.max_concurrent;
    let mut held: Vec<_> = (0..width.saturating_sub(1))
        .map(|_| {
            server
                .runtime
                .authorities
                .direct_barrier
                .try_acquire()
                .expect("every derived direct permit must be acquirable")
        })
        .collect();
    let permit = server
        .runtime
        .authorities
        .direct_barrier
        .try_acquire()
        .expect("the last direct concurrency permit must be acquirable");
    assert!(
        server
            .runtime
            .authorities
            .direct_barrier
            .try_acquire()
            .is_err()
    );

    for _ in 0..10 {
        server.runtime.refresh().expect("reload must succeed");
    }

    assert!(
        server
            .runtime
            .authorities
            .direct_barrier
            .try_acquire()
            .is_err(),
        "ten reloads must not reset direct concurrency"
    );
    drop(permit);
    assert!(
        server
            .runtime
            .authorities
            .direct_barrier
            .try_acquire()
            .is_ok(),
        "releasing the permit must free the rate gate after reloads"
    );
    held.clear();
}
