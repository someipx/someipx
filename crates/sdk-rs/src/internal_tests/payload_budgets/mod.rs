use super::*;
use std::io::{Read, Write};
#[test]
fn large_payloads_and_retained_response_exhaustion_recover_without_losing_terminals() {
    let _serial = APPLICATION_TEST_LOCK.lock();
    let daemon = daemon_mode(false);
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    let config = include_str!("../../../../../examples/sdk-example.toml")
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

mod mixed_workload;
