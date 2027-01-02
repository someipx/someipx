#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn b4_full_stack_mixed_workload_a1_to_b3_pressure_isolation_and_recovery() {
    use super::super::super::application::{CALLBACK_RESULT_BYTES, CALLBACK_SLOTS};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};

    let _serial = APPLICATION_TEST_LOCK.lock();
    let daemon = daemon_mode(false);
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let udp1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let p1 = udp1.local_addr().unwrap().port();
    let p2 = udp2.local_addr().unwrap().port();
    drop(udp1);
    drop(udp2);

    let cfg = format!(
        r#"schema_version = 1
[[domains]]
name = "local"
interface = "{iface}"
address = "127.0.0.1"

[[services]]
domain = "local"
service_id = 0x6201
instance_id = 1
major = 1
minor = 0
udp_port = {p1}
[[services.methods]]
id = 1
transport = "udp"
[[services.methods]]
id = 2
transport = "udp"
fire_and_forget = true

[[services]]
domain = "local"
service_id = 0x6202
instance_id = 1
major = 1
minor = 0
udp_port = {p2}
groups = [1]
[[services.methods]]
id = 1
transport = "udp"
[[services.methods]]
id = 2
transport = "udp"
fire_and_forget = true
[[services.methods]]
id = 4
transport = "udp"
[[services.methods]]
id = 0x0010
transport = "udp"
[[services.methods]]
id = 0x0011
transport = "udp"
[[services.events]]
id = 0x8001
transport = "udp"
groups = [1]
[[services.events]]
id = 0x8010
transport = "udp"
groups = [1]
[[services.fields]]
name = "f1"
getter = 0x0010
setter = 0x0011
notifier = 0x8010
"#
    );

    let direct_svc = ServiceId {
        service_id: 0x6201,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let central_svc = ServiceId {
        service_id: 0x6202,
        instance_id: 1,
        major: 1,
        minor: 0,
    };

    let direct_prov = Application::connect_blocking(
        &daemon.path,
        "b4-direct-prov",
        Config::from_toml(cfg.clone()).unwrap(),
    )
    .unwrap();
    let central_prov = Application::connect_blocking(
        &daemon.path,
        "b4-central-prov",
        Config::from_toml(cfg.clone()).unwrap(),
    )
    .unwrap();
    let central_collab = Application::connect_blocking(
        &daemon.path,
        "b4-central-collab",
        Config::from_toml(cfg.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &daemon.path,
        "b4-consumer",
        Config::from_toml(cfg.clone()).unwrap(),
    )
    .unwrap();
    let sub2 =
        Application::connect_blocking(&daemon.path, "b4-sub2", Config::from_toml(cfg).unwrap())
            .unwrap();

    let direct_ff_hits = Arc::new(AtomicUsize::new(0));
    let direct_ff_hits_cb = Arc::clone(&direct_ff_hits);
    let central_ff_hits = Arc::new(AtomicUsize::new(0));
    let central_ff_hits_cb = Arc::clone(&central_ff_hits);

    // Direct single-provider service (B3): RR + FF
    direct_prov
        .register_request_handler(direct_svc, 1, move |req| {
            let mut body = req.payload.as_slice().to_vec();
            body.reverse();
            MethodResponse::response(ReturnCode::Ok, Payload::from(body))
        })
        .unwrap();
    direct_prov
        .register_request_handler(direct_svc, 2, move |_req| {
            direct_ff_hits_cb.fetch_add(1, Ordering::AcqRel);
            MethodResponse::response(ReturnCode::Ok, Payload::new())
        })
        .unwrap();
    direct_prov.offer_service(direct_svc).unwrap();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = std::sync::Mutex::new(release_rx);
    // Collaborative centralized service (A1/A2/B1): RR + FF + Event + Field
    central_prov
        .register_request_handler(central_svc, 1, move |req| {
            if req.payload.as_slice().first() == Some(&0xaa) {
                entered_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv_timeout(WAIT).unwrap();
            }
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    central_prov
        .register_request_handler(central_svc, 2, move |_req| {
            central_ff_hits_cb.fetch_add(1, Ordering::AcqRel);
            MethodResponse::response(ReturnCode::Ok, Payload::new())
        })
        .unwrap();
    central_prov
        .register_field(
            central_svc,
            FieldAccessors {
                getter: Some(0x0010),
                setter: Some(0x0011),
                notifier: Some(0x8010),
            },
            Some(Payload::from(vec![0x11u8; 4096])),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
    central_collab
        .register_request_handler(central_svc, 4, |_| {
            MethodResponse::response(ReturnCode::Ok, Payload::new())
        })
        .unwrap();
    central_collab.offer_service(central_svc).unwrap();
    central_prov.offer_service(central_svc).unwrap();

    let tok_direct = consumer
        .resolve_service_blocking(direct_svc.into(), WAIT)
        .unwrap();
    let tok_central = consumer
        .resolve_service_blocking(central_svc.into(), WAIT)
        .unwrap();
    let tok_sub2 = sub2
        .resolve_service_blocking(central_svc.into(), WAIT)
        .unwrap();

    // Wait for direct method channel on 0x6201 to come online; 0x6202 stays centralized.
    let deadline = Instant::now() + WAIT;
    while consumer.method_path(&tok_direct, 1).route != MethodRoute::DirectOnline {
        assert!(Instant::now() < deadline, "direct method path did not open");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        consumer.method_path(&tok_central, 1).route,
        MethodRoute::Centralized
    );

    // Subscribe two consumers to Event 0x8001 + Field Notifier 0x8010 (B1 fan-out).
    let (ev1_tx, ev1_rx) = mpsc::channel();
    let (ev2_tx, ev2_rx) = mpsc::channel();
    consumer
        .subscribe(
            &tok_central,
            0x8001,
            move |n| {
                let _ = ev1_tx.send(n.payload.len());
            },
            |_| {},
        )
        .and_then(|s| s.wait_active_blocking(WAIT))
        .unwrap();
    sub2.subscribe(
        &tok_sub2,
        0x8001,
        move |n| {
            let _ = ev2_tx.send(n.payload.len());
        },
        |_| {},
    )
    .and_then(|s| s.wait_active_blocking(WAIT))
    .unwrap();

    let call_sync = |tok: &ServiceToken, method: u16, payload: Payload| -> RequestOutcome {
        let (tx, rx) = mpsc::channel();
        let _ = consumer
            .call_with(
                tok,
                method,
                payload,
                WAIT,
                0,
                Some(move |r: MethodResult| {
                    let _ = tx.send(r.outcome);
                }),
            )
            .unwrap();
        rx.recv_timeout(WAIT).unwrap()
    };

    let observer = Client::connect(&daemon.path, "b4-observer", "").unwrap();
    let snapshot = || {
        let Reply::Snapshot { value } = observer.execute(Command::Snapshot, WAIT).unwrap() else {
            panic!("expected snapshot")
        };
        value
    };
    let app = |snap: &serde_json::Value, name: &str| {
        snap["objects"]["applications"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == name)
            .unwrap()
            .clone()
    };
    let (slots, bytes) = consumer.results_semaphores_for_test();

    // Hold the direct result in its callback and a centralized request at its
    // provider. The two synchronization points make the accounting cut stable.
    let (held_tx, held_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    consumer
        .call_with(
            &tok_direct,
            1,
            Payload::from(vec![0x55; 65536]),
            WAIT,
            100,
            Some(move |r: MethodResult| {
                let RequestOutcome::Response(reply) = r.outcome else {
                    panic!("direct response expected");
                };
                assert_eq!(reply.payload.len(), 65536);
                held_tx.send(()).unwrap();
                resume_rx.recv_timeout(WAIT).unwrap();
            }),
        )
        .unwrap();
    held_rx.recv_timeout(WAIT).unwrap();
    let (done_tx, done_rx) = mpsc::channel();
    consumer
        .call_with(
            &tok_central,
            1,
            Payload::from(vec![0xaa; 32768]),
            WAIT,
            101,
            Some(move |r: MethodResult| done_tx.send(r.outcome).unwrap()),
        )
        .unwrap();
    entered_rx.recv_timeout(WAIT).unwrap();
    let held = snapshot();
    let capacity = &held["capacity"];
    let caller = app(&held, "b4-consumer");
    let provider = app(&held, "b4-central-prov");
    assert_eq!(caller["pending_calls"], 1);
    assert_eq!(caller["retained_field_bytes"], 0);
    assert_eq!(provider["retained_field_bytes"], 4096 + 128);
    assert_eq!(provider["centralized_memory_bytes"], 4096 + 128);
    assert_eq!(held["pending_calls"], 1);
    assert_eq!(
        capacity["centralized_calls_bytes_used"],
        caller["centralized_memory_bytes"]
    );
    assert!(capacity["centralized_calls_bytes_used"].as_u64().unwrap() > 32768);
    assert!(capacity["registrations_used"].as_u64().unwrap() > 0);
    assert_eq!(slots.available_permits(), CALLBACK_SLOTS - 2);
    assert_eq!(
        bytes.available_permits(),
        CALLBACK_RESULT_BYTES - 65536 - 512 - 2 * 256
    );
    eprintln!(
        "mixed hold registrations={} centralized={} field={} results={}",
        capacity["registrations_used"],
        capacity["centralized_calls_bytes_used"],
        provider["retained_field_bytes"],
        CALLBACK_RESULT_BYTES - bytes.available_permits()
    );
    // Fill only the remaining slots. Other applications still have their own
    // pools, and a fan-out can proceed while the two calls above are held.
    let pressure = slots
        .clone()
        .try_acquire_many_owned((CALLBACK_SLOTS - 2) as u32)
        .unwrap();
    let rejected = consumer
        .call_with(&tok_central, 1, Payload::new(), WAIT, 102, Some(|_| {}))
        .unwrap_err();
    assert_eq!(rejected.resource_cause, Some(ResourceCause::ItemsExhausted));
    central_prov
        .publish_event(central_svc, 0x8001, Payload::from(vec![0x61; 16384]))
        .and_then(|p| p.wait_blocking(WAIT))
        .unwrap();
    assert_eq!(ev2_rx.recv_timeout(WAIT).unwrap(), 16384);
    assert_eq!(snapshot()["pending_calls"], 1);
    drop(pressure);
    release_tx.send(()).unwrap();
    assert!(
        matches!(done_rx.recv_timeout(WAIT).unwrap(),RequestOutcome::Response(r) if r.payload.len()==32768)
    );
    let deadline = Instant::now() + WAIT;
    loop {
        let after = snapshot();
        if slots.available_permits() == CALLBACK_SLOTS - 1
            && bytes.available_permits() == CALLBACK_RESULT_BYTES - 65536 - 768
            && after["network_publication_queue"] == 0
        {
            assert_eq!(
                after["capacity"]["centralized_calls_bytes_used"], 0,
                "centralized bytes must return while the direct result is held"
            );
            assert_eq!(app(&after, "b4-consumer")["centralized_memory_bytes"], 0);
            assert_eq!(
                app(&after, "b4-central-prov")["retained_field_bytes"],
                4096 + 128
            );

            break;
        }
        assert!(
            Instant::now() < deadline,
            "centralized completion failed to drain"
        );
        std::thread::yield_now();
    }
    let retry = call_sync(&tok_central, 1, Payload::from(b"retry"));
    assert!(matches!(retry, RequestOutcome::Response(r) if r.payload.as_slice() == b"retry"));
    resume_tx.send(()).unwrap();
    assert_eq!(ev1_rx.recv_timeout(WAIT).unwrap(), 16384);

    // Repeat the traffic after recovery.
    // - 8 Direct RR + 8 Direct FF (B3)
    // - 8 Centralized RR + 8 Centralized FF (A2)
    for i in 0..8u8 {
        assert!(matches!(
            call_sync(&tok_direct, 1, Payload::from(vec![i; 64 * 1024])),
            RequestOutcome::Response(MethodResponse { payload, .. }) if payload.len() == 64 * 1024
        ));
        assert!(matches!(
            call_sync(&tok_direct, 2, Payload::from(vec![i; 1024])),
            RequestOutcome::Sent
        ));
        assert!(matches!(
            call_sync(&tok_central, 1, Payload::from(vec![i; 32 * 1024])),
            RequestOutcome::Response(MethodResponse { payload, .. }) if payload.len() == 32 * 1024
        ));
        assert!(matches!(
            call_sync(&tok_central, 2, Payload::from(vec![i; 512])),
            RequestOutcome::Sent
        ));
    }

    // Cached Field Getter returns initial 4 KiB value; Setter updates to 8 KiB.
    assert!(matches!(
        call_sync(&tok_central, 0x0010, Payload::new()),
        RequestOutcome::Response(MethodResponse { payload, .. }) if payload.len() == 4096
    ));
    assert!(matches!(
        call_sync(&tok_central, 0x0011, Payload::from(vec![0x22u8; 8192])),
        RequestOutcome::Response(MethodResponse { payload, .. }) if payload.len() == 8192
    ));
    assert!(matches!(
        call_sync(&tok_central, 0x0010, Payload::new()),
        RequestOutcome::Response(MethodResponse { payload, .. }) if payload.len() == 8192
    ));

    assert_eq!(
        app(&snapshot(), "b4-central-prov")["retained_field_bytes"],
        8192 + 128
    );

    // Event fan-out reaches both subscribers with identical payload length (shared Bytes).
    central_prov
        .publish_event(central_svc, 0x8001, Payload::from(vec![0x33u8; 16 * 1024]))
        .and_then(|p| p.wait_blocking(WAIT))
        .unwrap();
    assert_eq!(ev1_rx.recv_timeout(WAIT).unwrap(), 16 * 1024);
    assert_eq!(ev2_rx.recv_timeout(WAIT).unwrap(), 16 * 1024);

    let ff_end = Instant::now() + WAIT;
    while (direct_ff_hits.load(Ordering::Acquire) < 8
        || central_ff_hits.load(Ordering::Acquire) < 8)
        && Instant::now() < ff_end
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(direct_ff_hits.load(Ordering::Acquire), 8);
    assert_eq!(central_ff_hits.load(Ordering::Acquire), 8);

    // Verify shared SDK result pool on consumer returned to exact baseline (128 slots / 64 MiB).
    let (res_slots, res_bytes) = consumer.results_semaphores_for_test();
    let pool_end = Instant::now() + WAIT;
    while (res_slots.available_permits() != CALLBACK_SLOTS
        || res_bytes.available_permits() != CALLBACK_RESULT_BYTES)
        && Instant::now() < pool_end
    {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(res_slots.available_permits(), CALLBACK_SLOTS);
    assert_eq!(res_bytes.available_permits(), CALLBACK_RESULT_BYTES);

    // Unload in stages: unsubscribe -> release tokens -> shutdown all apps.
    consumer.unsubscribe(&tok_central, 0x8001).unwrap();
    sub2.unsubscribe(&tok_sub2, 0x8001).unwrap();
    consumer.release_service(&tok_direct).unwrap();
    consumer.release_service(&tok_central).unwrap();
    sub2.release_service(&tok_sub2).unwrap();

    sub2.shutdown_blocking().unwrap();
    consumer.shutdown_blocking().unwrap();
    direct_prov.shutdown_blocking().unwrap();
    central_prov.shutdown_blocking().unwrap();
    central_collab.shutdown_blocking().unwrap();

    // Final real-daemon state after full unload returns cleanly to 0 app resources & 0 pending calls.

    let deadline = Instant::now() + WAIT;
    loop {
        let Reply::Snapshot { value: snap } = observer.execute(Command::Snapshot, WAIT).unwrap()
        else {
            panic!("expected Snapshot reply");
        };
        if snap["applications"] == 1 && snap["resources"] == 0 && snap["pending_calls"] == 0 {
            assert_eq!(snap["capacity"]["registrations_used"], 0);
            assert_eq!(snap["capacity"]["centralized_calls_bytes_used"], 0);
            assert_eq!(snap["network_publication_queue"], 0);
            assert_eq!(snap["direct"]["active_grants"], 0);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not drain cleanly after mixed A1-B3 unload: {snap}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(observer);
}
