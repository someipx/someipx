use super::*;
use std::io::{Read, Write};
#[test]
fn large_payloads_and_retained_response_exhaustion_recover_without_losing_terminals() {
    let _serial = APPLICATION_TEST_LOCK.lock();
    let daemon = daemon_mode(false);
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    let config = include_str!("../../../../examples/sdk-example.toml")
        .replace("30401", &udp.local_addr().unwrap().port().to_string())
        .replace("[[services]]", &format!("[[services]]\ntcp_port={port}"))
        .replace("id = 1\ntransport = \"udp\"", "id = 1\ntransport = \"tcp\"")
        .replace(
            "lo0",
            if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            },
        );
    drop(udp);
    drop(tcp);
    let provider = Application::connect_blocking(
        &daemon.path,
        "large-provider",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    // A second provider owning method 4 makes the service collaborative so
    // method 1 exercises the centralized daemon data_budget without switches.
    let collab_holder = Application::connect_blocking(
        &daemon.path,
        "large-collab-holder",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &daemon.path,
        "large-consumer",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();
    let service = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let large: Payload = (0..5 * 1024 * 1024)
        .map(|n| (n % 251) as u8)
        .collect::<Vec<_>>()
        .into();
    let reply = large.clone();
    provider
        .register_request_handler(service, 1, move |request| {
            let mut response = request.defer().unwrap();
            if request.payload.as_slice() == b"exhaust-reply" {
                let held =
                    response.reserve_send_budget_for_test(someipx_ipc::IPC_QUEUE_BYTES as u32);
                assert_eq!(
                    response
                        .respond_blocking(MethodResponse::response(
                            crate::ReturnCode::Ok,
                            reply.clone()
                        ))
                        .unwrap_err()
                        .code,
                    ErrorCode::ResourceExhausted
                );
                assert!(response.expects_response());
                drop(held);
                response
                    .respond_blocking(MethodResponse::response(
                        crate::ReturnCode::Ok,
                        b"recovered",
                    ))
                    .unwrap();
            } else {
                response
                    .respond_blocking(MethodResponse::response(
                        crate::ReturnCode::Ok,
                        if request.payload.is_empty() {
                            reply.clone()
                        } else {
                            request.payload
                        },
                    ))
                    .unwrap();
            }
        })
        .unwrap();
    collab_holder
        .register_request_handler(service, 4, |_| {
            MethodResponse::response(crate::ReturnCode::Ok, Payload::new())
        })
        .unwrap();
    collab_holder.offer_service(service).unwrap();
    let field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(32770),
    };
    provider
        .register_field(
            service,
            field,
            Some(vec![1; 1024 * 1024].into()),
            Some(Setter::new(|request| {
                MethodResponse::response(crate::ReturnCode::Ok, request.payload)
            })),
        )
        .unwrap();
    provider.offer_service(service).unwrap();
    let token = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    for method in [1, 2, 3] {
        let tx = tx.clone();
        let done_tx = done_tx.clone();
        consumer
            .register_method_result_handler(&token, method, move |result| {
                let id = result.request_id;
                tx.send(result).unwrap();
                done_tx.send(id).unwrap();
            })
            .unwrap();
    }
    // The actual response is much larger than the empty request. Keep it alive
    // outside the callback, so the next receive must compete for the same bytes.
    let first = consumer
        .call_with(&token, 1, Payload::new(), WAIT, 1, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), first);
    let second = consumer
        .call_with(&token, 1, Payload::new(), WAIT, 2, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), second);
    let a = rx.recv_timeout(WAIT).unwrap();
    let b = rx.recv_timeout(WAIT).unwrap();
    assert!(matches!(&a.outcome,RequestOutcome::Response(response) if response.payload==large));
    assert!(matches!(
        b.outcome,
        RequestOutcome::Failed(Error {
            code: ErrorCode::ResourceExhausted,
            ..
        })
    ));
    drop(a);
    let third = consumer
        .call_with(&token, 1, large.clone(), WAIT, 3, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), third);
    let result = rx.recv_timeout(WAIT).unwrap();
    assert!(
        matches!(&result.outcome,RequestOutcome::Response(response) if response.payload==large)
    );
    drop(result);
    assert!(rx.try_recv().is_err());
    // Local delayed-response admission failure preserves the reply capability;
    // the business worker retries once its held byte reservation is released.
    let exhausted = consumer
        .call_with(
            &token,
            1,
            Payload::from(b"exhaust-reply"),
            WAIT,
            6,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), exhausted);
    assert!(matches!(
        rx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Response(MethodResponse {
            kind:ResponseKind::Response, return_code:ReturnCode::Ok, payload,
        }) if payload.as_slice()==b"recovered"
    ));
    // Independent TCP peer verifies >4 MiB input/output through the real gateway.
    let mut peer = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    peer.set_read_timeout(Some(WAIT)).unwrap();
    peer.set_write_timeout(Some(WAIT)).unwrap();
    let mut header = [0u8; 16];
    header[..2].copy_from_slice(&4660u16.to_be_bytes());
    header[2..4].copy_from_slice(&1u16.to_be_bytes());
    header[4..8].copy_from_slice(&((large.len() + 8) as u32).to_be_bytes());
    header[8..10].copy_from_slice(&1u16.to_be_bytes());
    header[10..12].copy_from_slice(&1u16.to_be_bytes());
    header[12] = 1;
    header[13] = 1;
    peer.write_all(&header).unwrap();
    peer.write_all(large.as_slice()).unwrap();
    peer.read_exact(&mut header).unwrap();
    assert_eq!(&header[14..], &[0x80, 0]);
    assert_eq!(
        u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize,
        large.len() + 8
    );
    let mut received = vec![0; large.len()];
    peer.read_exact(&mut received).unwrap();
    assert_eq!(received.as_slice(), large.as_slice());
    drop(peer);
    // An untrusted TCP length must fail admission before its body is allocated.
    let mut rejected = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    rejected.set_read_timeout(Some(WAIT)).unwrap();
    header[4..8].copy_from_slice(&(9 * 1024 * 1024 + 8u32).to_be_bytes());
    header[14] = 0;
    header[15] = 0;
    rejected.write_all(&header).unwrap();
    rejected.read_exact(&mut header).unwrap();
    assert_eq!(&header[14..], &[0x81, 4]);
    drop(rejected);
    let mut healthy = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    healthy.set_read_timeout(Some(WAIT)).unwrap();
    header[4..8].copy_from_slice(&10u32.to_be_bytes());
    header[14] = 0;
    header[15] = 0;
    healthy.write_all(&header).unwrap();
    healthy.write_all(b"ok").unwrap();
    healthy.read_exact(&mut header).unwrap();
    let mut body = [0; 2];
    healthy.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"ok");
    drop(healthy);
    // Event and Field use the same complete-payload API beyond the former ceiling.
    let (event_tx, event_rx) = std::sync::mpsc::channel();
    consumer
        .subscribe(
            &token,
            32769,
            move |event| event_tx.send(event.payload).unwrap(),
            |_| {},
        )
        .and_then(|subscription| subscription.wait_active_blocking(WAIT))
        .unwrap();

    assert_eq!(
        provider
            .publish_event(service, 32769, vec![0; someipx_ipc::IPC_QUEUE_BYTES].into())
            .and_then(|publication| publication.wait_blocking(WAIT))
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    provider
        .publish_event(service, 32769, large.clone())
        .and_then(|publication| publication.wait_blocking(WAIT))
        .unwrap();
    let event = event_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(event, large);
    drop(event);
    let value: Payload = vec![2; 1024 * 1024].into();
    let setter = consumer
        .call_with(&token, 3, value.clone(), WAIT, 4, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), setter);
    let result = rx.recv_timeout(WAIT).unwrap();
    assert!(matches!(result.outcome,RequestOutcome::Response(response) if response.payload==value));
    let getter = consumer
        .call_with(&token, 2, Payload::new(), WAIT, 5, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), getter);
    assert!(
        matches!(rx.recv_timeout(WAIT).unwrap().outcome,RequestOutcome::Response(response) if response.payload==value)
    );
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn real_default_result_pool_shared_between_direct_and_centralized_calls() {
    use super::super::application::{
        CALLBACK_PAYLOAD_OVERHEAD, CALLBACK_RESULT_BYTES, CALLBACK_SLOTS,
    };
    use std::sync::atomic::Ordering;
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
    let config = format!(
        r#"schema_version = 1
[[domains]]
name = "local"
interface = "{iface}"
address = "127.0.0.1"

[[services]]
domain = "local"
service_id = 4660
instance_id = 1
major = 1
minor = 0
udp_port = {p1}
[[services.methods]]
id = 1
transport = "udp"
[[services.methods]]
id = 4
transport = "udp"

[[services]]
domain = "local"
service_id = 4661
instance_id = 1
major = 1
minor = 0
udp_port = {p2}
[[services.methods]]
id = 1
transport = "udp"
"#
    );

    let central_svc = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let direct_svc = ServiceId {
        service_id: 4661,
        instance_id: 1,
        major: 1,
        minor: 0,
    };

    let central_prov = Application::connect_blocking(
        &daemon.path,
        "shared-central-prov",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let central_collab = Application::connect_blocking(
        &daemon.path,
        "shared-central-collab",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let direct_prov = Application::connect_blocking(
        &daemon.path,
        "shared-direct-prov",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &daemon.path,
        "shared-consumer",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = std::sync::Mutex::new(release_rx);
    let (requests_tx, requests_rx) = std::sync::mpsc::channel();
    let central_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let central_hits_cb = Arc::clone(&central_hits);
    let two_mib: Payload = vec![0x33u8; 2 * 1024 * 1024].into();
    let central_reply = two_mib.clone();
    central_prov
        .register_request_handler(central_svc, 1, move |req| {
            central_hits_cb.fetch_add(1, Ordering::SeqCst);
            requests_tx.send(req.payload.as_slice().to_vec()).unwrap();
            if req.payload.as_slice() == b"big" {
                started_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv_timeout(WAIT).unwrap();
                MethodResponse::response(ReturnCode::Ok, central_reply.clone())
            } else {
                MethodResponse::response(ReturnCode::Ok, b"ok")
            }
        })
        .unwrap();
    central_collab
        .register_request_handler(central_svc, 4, |_| {
            MethodResponse::response(ReturnCode::Ok, Payload::new())
        })
        .unwrap();
    central_collab.offer_service(central_svc).unwrap();
    central_prov.offer_service(central_svc).unwrap();

    let direct_reply = two_mib.clone();
    direct_prov
        .register_request_handler(direct_svc, 1, move |_| {
            MethodResponse::response(ReturnCode::Ok, direct_reply.clone())
        })
        .unwrap();
    direct_prov.offer_service(direct_svc).unwrap();

    let tok_central = consumer
        .resolve_service_blocking(central_svc.into(), WAIT)
        .unwrap();
    let tok_direct = consumer
        .resolve_service_blocking(direct_svc.into(), WAIT)
        .unwrap();
    // Wait until the single-provider direct route is online while collaborative stays centralized.
    let deadline = Instant::now() + WAIT;
    while consumer.method_path(&tok_direct, 1).route != MethodRoute::DirectOnline {
        assert!(
            Instant::now() < deadline,
            "direct route did not come online"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        consumer.method_path(&tok_central, 1).route,
        MethodRoute::Centralized
    );

    // Real direct call held inside its result callback consumes 1 real slot + (2 MiB + 768 B)
    // on the default `consumer.inner.pools.results` (128 slots, 64 MiB).
    let (direct_entered_tx, direct_entered_rx) = std::sync::mpsc::channel();
    let (direct_release_tx, direct_release_rx) = std::sync::mpsc::channel();
    let (direct_done_tx, direct_done_rx) = std::sync::mpsc::channel();
    let _direct_id = consumer
        .call_with(
            &tok_direct,
            1,
            Payload::new(),
            WAIT,
            1,
            Some(move |res: MethodResult| {
                let _ = direct_entered_tx.send(());
                let _ = direct_release_rx.recv();
                let _ = direct_done_tx.send(res);
            }),
        )
        .unwrap();
    direct_entered_rx.recv_timeout(WAIT).unwrap();

    let (results_slots, results_bytes) = consumer.results_semaphores_for_test();
    let direct_bytes_used = CALLBACK_RESULT_BYTES - results_bytes.available_permits();
    assert_eq!(results_slots.available_permits(), CALLBACK_SLOTS - 1);
    assert_eq!(
        direct_bytes_used,
        256 + 2 * 1024 * 1024 + CALLBACK_PAYLOAD_OVERHEAD
    );

    // Hold controlled background headroom on the SAME default pool leaving exactly 1 slot and 1 MiB.
    let bg_slots = results_slots
        .clone()
        .try_acquire_many_owned((CALLBACK_SLOTS - 2) as u32)
        .unwrap();
    let leave_bytes = 1024 * 1024usize;
    let avail_bytes = results_bytes.available_permits();
    let bg_bytes = results_bytes
        .clone()
        .try_acquire_many_owned((avail_bytes - leave_bytes) as u32)
        .unwrap();
    assert_eq!(results_slots.available_permits(), 1);
    assert_eq!(results_bytes.available_permits(), leave_bytes);

    // Centralized RR1 takes the final slot; a second call is rejected at SDK without hitting provider.
    let (rr1_tx, rr1_rx) = std::sync::mpsc::channel();
    let _rr1_id = consumer
        .call_with(
            &tok_central,
            1,
            Payload::from(b"big"),
            WAIT,
            2,
            Some(move |res: MethodResult| {
                let _ = rr1_tx.send(res);
            }),
        )
        .unwrap();
    started_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(results_slots.available_permits(), 0);
    assert_eq!(requests_rx.recv_timeout(WAIT).unwrap(), b"big");
    let slot_reject = consumer
        .call_with(
            &tok_central,
            1,
            Payload::from(b"must-not-arrive"),
            WAIT,
            3,
            Some(|_| {}),
        )
        .unwrap_err();
    assert_eq!(slot_reject.code, ErrorCode::ResourceExhausted);
    assert_eq!(
        slot_reject.resource_cause,
        Some(ResourceCause::ItemsExhausted)
    );

    // RR1's 2 MiB response exceeds the remaining ~1 MiB on the shared default pool -> explicit ResourceExhausted.
    release_tx.send(()).unwrap();
    let rr1_res = rr1_rx.recv_timeout(WAIT).unwrap();
    assert!(matches!(
        rr1_res.outcome,
        RequestOutcome::Failed(Error {
            code: ErrorCode::ResourceExhausted,
            resource_cause: Some(ResourceCause::BytesExhausted),
            ..
        })
    ));
    assert!(
        central_hits.load(Ordering::SeqCst) == 1,
        "SDK-rejected second call must never reach provider"
    );

    // Release controlled background + unblock real direct callback -> default pool returns to full capacity.
    drop(bg_slots);
    drop(bg_bytes);
    direct_release_tx.send(()).unwrap();
    let direct_res = direct_done_rx.recv_timeout(WAIT).unwrap();
    assert!(matches!(
        direct_res.outcome,
        RequestOutcome::Response(MethodResponse { payload, .. }) if payload.len() == 2 * 1024 * 1024
    ));
    let drain_deadline = Instant::now() + WAIT;
    while results_slots.available_permits() != CALLBACK_SLOTS
        || results_bytes.available_permits() != CALLBACK_RESULT_BYTES
    {
        assert!(
            Instant::now() < drain_deadline,
            "default result pool did not recover to full capacity"
        );
        std::thread::yield_now();
    }

    // Both real direct and real centralized calls succeed again on the recovered default pool.
    let (ok_c_tx, ok_c_rx) = std::sync::mpsc::channel();
    let _ = consumer
        .call_with(
            &tok_central,
            1,
            Payload::from(b"small"),
            WAIT,
            4,
            Some(move |r| {
                let _ = ok_c_tx.send(r);
            }),
        )
        .unwrap();
    assert!(matches!(
        ok_c_rx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Response(MethodResponse { payload, .. }) if payload.as_slice() == b"ok"
    ));
    assert_eq!(requests_rx.recv_timeout(WAIT).unwrap(), b"small");
    assert_eq!(central_hits.load(Ordering::SeqCst), 2);
    let (ok_d_tx, ok_d_rx) = std::sync::mpsc::channel();
    let _ = consumer
        .call_with(
            &tok_direct,
            1,
            Payload::new(),
            WAIT,
            5,
            Some(move |r| {
                let _ = ok_d_tx.send(r);
            }),
        )
        .unwrap();
    assert!(matches!(
        ok_d_rx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Response(MethodResponse { payload, .. }) if payload.len() == 2 * 1024 * 1024
    ));

    consumer.shutdown_blocking().unwrap();
    direct_prov.shutdown_blocking().unwrap();
    central_prov.shutdown_blocking().unwrap();
    central_collab.shutdown_blocking().unwrap();
}

#[test]
fn b4_full_stack_mixed_workload_a1_to_b3_pressure_isolation_and_recovery() {
    use super::super::application::{CALLBACK_RESULT_BYTES, CALLBACK_SLOTS};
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
    assert!(capacity["registry_bytes_used"].as_u64().unwrap() > 0);
    assert_eq!(slots.available_permits(), CALLBACK_SLOTS - 2);
    assert_eq!(
        bytes.available_permits(),
        CALLBACK_RESULT_BYTES - 65536 - 512 - 2 * 256
    );
    eprintln!(
        "mixed hold registry={} centralized={} field={} results={}",
        capacity["registry_bytes_used"],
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
            assert_eq!(snap["capacity"]["registry_bytes_used"], 0);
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
