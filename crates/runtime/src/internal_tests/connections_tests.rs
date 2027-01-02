use super::*;

fn identity() -> Identity {
    Identity {
        domain: "d".into(),
        services: vec![ServiceKey {
            domain: "d".into(),
            service_id: 1,
            instance_id: 1,
            major: 1,
        }],
        role: "outbound",
        transport: "tcp",
        local: Some("127.0.0.1:0".parse().unwrap()),
        peer: Some("127.0.0.1:1234".parse().unwrap()),
        recoverable: true,
    }
}

#[test]
fn multicast_withdrawal_does_not_remove_shared_unicast_recovery() {
    let monitor = Monitor::default();
    let service = identity().services[0].clone();
    let unicast = monitor.register(identity());
    let mut spec = identity();
    spec.role = "event_multicast";
    spec.transport = "udp";
    spec.local = Some("0.0.0.0:30500".parse().unwrap());
    let multicast = monitor.register(spec);
    unicast.failed(io::ErrorKind::ConnectionReset);
    multicast.failed(io::ErrorKind::AddrNotAvailable);
    assert_eq!(monitor.snapshot()["health"]["unresolved"], 2);
    monitor.forget_multicast(&service);
    let view = monitor.snapshot();
    assert_eq!(view["health"]["unresolved"], 1);
    assert_eq!(view["health"]["affected"][0]["role"], "outbound");
    assert_eq!(view["metrics"]["abandoned_recoveries"], 1);
    unicast.ready(None, None);
    assert_eq!(monitor.snapshot()["metrics"]["recoveries"], 1);
    assert_eq!(monitor.snapshot()["health"]["unresolved"], 0);
}

#[test]
fn shared_fault_membership_changes_preserve_remaining_service_and_one_recovery() {
    for add_after_failure in [false, true] {
        let monitor = Monitor::default();
        let mut spec = identity();
        let first = spec.services[0].clone();
        let mut second = first.clone();
        second.service_id += 1;
        if !add_after_failure {
            spec.services.push(second.clone());
        }
        let connection = monitor.register(spec);
        connection.failed(io::ErrorKind::ConnectionReset);
        if add_after_failure {
            connection.services(vec![first.clone(), second.clone()]);
        }
        assert_eq!(monitor.snapshot()["health"]["unresolved"], 1);
        assert_eq!(
            monitor.snapshot()["health"]["affected"][0]["services"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        monitor.forget_service(&first);
        let view = monitor.snapshot();
        assert_eq!(view["health"]["unresolved"], 1);
        assert_eq!(
            view["health"]["affected"][0]["services"][0]["service_id"],
            second.service_id
        );
        assert_eq!(
            view["health"]["affected"][0]["services"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(view["metrics"]["abandoned_recoveries"], 0);
        connection.services(vec![second]);
        connection.ready(Some("127.0.0.1:40001".parse().unwrap()), None);
        connection.ready(None, None);
        let view = monitor.snapshot();
        assert_eq!(view["health"]["unresolved"], 0);
        assert_eq!(view["metrics"]["recoveries"], 1);
        assert_eq!(view["metrics"]["failure_events"], 1);
    }
}

#[test]
fn local_link_local_zones_remain_distinct_when_ports_are_normalized() {
    let mut first = identity();
    first.local = Some("[fe80::1%1]:40000".parse().unwrap());
    let mut second = first.clone();
    second.local = Some("[fe80::1%2]:40001".parse().unwrap());
    assert_ne!(first.key(), second.key());
    let mut same_zone = first.clone();
    same_zone.local = Some("[fe80::1%1]:50000".parse().unwrap());
    assert_eq!(first.key(), same_zone.key());
}

#[test]
fn failure_recovery_is_scoped_bounded_and_releases_objects() {
    let monitor = Monitor::default();
    let one = monitor.register(identity());
    let mut other = identity();
    other.domain = "other".into();
    other.peer = Some("127.0.0.1:5678".parse().unwrap());
    let two = monitor.register(other);
    one.handshaking();
    one.failed(io::ErrorKind::PermissionDenied);
    one.failed(io::ErrorKind::PermissionDenied);
    two.ready(None, None);
    assert_eq!(monitor.snapshot()["health"]["unresolved"], 1);
    assert_eq!(monitor.snapshot()["metrics"]["handshake_failures"], 1);
    drop(one);
    let next = monitor.register(identity());
    next.ready(Some("127.0.0.1:40000".parse().unwrap()), None);
    assert_eq!(monitor.snapshot()["metrics"]["recoveries"], 1);
    assert_eq!(monitor.snapshot()["health"]["unresolved"], 0);
    next.failed(io::ErrorKind::ConnectionReset);
    monitor.forget_service(&identity().services[0]);
    assert_eq!(monitor.snapshot()["metrics"]["abandoned_recoveries"], 1);
    drop(next);
    drop(two);
    assert_eq!(monitor.snapshot()["active_count"], 0);
    let all: Vec<_> = (0..TRACKED + 1)
        .map(|_| monitor.register(identity()))
        .collect();
    let view = monitor.snapshot();
    assert_eq!(view["active"].as_array().unwrap().len(), DIAGNOSTIC_OBJECTS);
    assert_eq!(view["active_count"], TRACKED);
    assert_eq!(
        view["active"].as_array().unwrap().len() + view["truncated"].as_u64().unwrap() as usize,
        TRACKED
    );
    assert_eq!(view["health"]["status"], "healthy");
    assert!(monitor.healthy(&identity().services[0]));
    drop(all);
    assert_eq!(monitor.snapshot()["active_count"], 0);
    // Verify lock-free has_faults transitions cleanly across failure -> recovery.
    let conn = monitor.register(identity());
    assert!(monitor.healthy(&identity().services[0]));
    conn.failed(io::ErrorKind::ConnectionReset);
    assert!(!monitor.healthy(&identity().services[0]));
    conn.ready(None, None);
    assert!(monitor.healthy(&identity().services[0]));
    drop(conn);
    assert_eq!(monitor.snapshot()["active_count"], 0);
}

#[test]
fn retained_datagram_bytes_follow_the_last_payload_reference() {
    let monitor = Monitor::default();
    let connection = monitor.register(identity());
    let retained = || monitor.snapshot()["active"][0]["datagram_retained_bytes"].clone();
    assert!(retained().is_null());
    let budget = someipx_wire::ByteBudget::new(128);
    connection.observe_datagram_budget(&budget);
    let payload = budget
        .retain(bytes::Bytes::from_static(b"test"), 0)
        .unwrap();
    let slice = payload.slice(1..2);
    drop(payload);
    assert_eq!(retained(), 4);
    drop(slice);
    assert_eq!(retained(), 0);
}

#[test]
fn concurrent_snapshots_preserve_cumulative_recovery_metrics() {
    let monitor = Monitor::default();
    let start = Instant::now();
    std::thread::scope(|scope| {
        for i in 0..4 {
            let m = monitor.clone();
            scope.spawn(move || {
                let mut spec = identity();
                spec.peer = Some(SocketAddr::from(([127, 0, 0, 1], 10000 + i)));
                let c = m.register(spec);
                for _ in 0..250 {
                    c.failed(io::ErrorKind::ConnectionReset);
                    c.ready(None, None);
                }
            });
        }
        for _ in 0..4 {
            let m = monitor.clone();
            scope.spawn(move || {
                for _ in 0..250 {
                    let _ = m.snapshot();
                }
            });
        }
    });
    monitor.domain_state("d", true);
    monitor.domain_state("d", false);
    monitor.domain_state("d", false);
    monitor.domain_state("d", true);
    let snapshot = monitor.snapshot();
    assert_eq!(snapshot["metrics"]["interface_outages"], 1);
    assert_eq!(snapshot["metrics"]["interface_recoveries"], 1);
    assert_eq!(snapshot["metrics"]["recoveries"], 1000);
    assert_eq!(snapshot["metrics"]["failure_events"], 1000);
    assert_eq!(snapshot["active_count"], 0);
    eprintln!(
        "1000 fault/recovery cycles + 1000 concurrent snapshots: {}us",
        start.elapsed().as_micros()
    );
}
