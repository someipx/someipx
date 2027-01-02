#[allow(unused_imports)]
use super::*;

#[test]
fn direct_e2e_timeout_delivers_e2e_status_in_method_result() {
    let sock = unique_path("sx-direct-e2e-to", "sock");
    let _daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x2235,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserve.local_addr().unwrap().port();
    drop(reserve);
    let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[services]]\ndomain = 'local'\nservice_id = 0x2235\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04m', data_id = 81, min_data_length = 128, max_data_length = 512, max_delta_counter = 2, {sm} }}\n"
    ))
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x2235\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04m', data_id = 81, source_id = 7, min_data_length = 128, max_data_length = 512, max_delta_counter = 2, {sm} }}\n"
    ))
    .unwrap();

    let held = Arc::new(std::sync::Mutex::new(Vec::new()));
    let held_cb = held.clone();
    let provider = Application::connect_blocking(&sock, "e2e-to-provider", prov_cfg).unwrap();
    provider
        .register_request_handler(svc, 1, move |req| {
            let sender = req.defer().unwrap();
            held_cb.lock().unwrap().push(sender);
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let consumer = Application::connect_blocking(&sock, "e2e-to-consumer", cons_cfg).unwrap();
    let tok = consumer.resolve_service_blocking(svc.into(), WAIT).unwrap();
    let deadline = Instant::now() + WAIT;
    while consumer.method_path(&tok, 1).route != MethodRoute::DirectOnline {
        assert!(Instant::now() < deadline, "direct route not established");
        std::thread::sleep(Duration::from_millis(10));
    }

    let (tx, rx) = std::sync::mpsc::channel();
    consumer
        .call_with(
            &tok,
            1,
            b"ping".as_slice().into(),
            Duration::from_millis(80),
            99,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
    let res = rx.recv_timeout(WAIT).unwrap();
    match &res.outcome {
        RequestOutcome::Failed(error) => {
            assert_eq!(error.code, ErrorCode::Timeout);
            let expected = error.e2e.expect("timeout Error must carry E2E status");
            assert_eq!(expected.profile, ProfileCheckStatus::NoNewData);
            assert!(expected.state.is_some());
            assert_eq!(
                res.e2e,
                Some(expected),
                "direct MethodResult.e2e must match Error.e2e on timeout"
            );
        }
        other => panic!("expected Timeout failure, got {other:?}"),
    }

    held.lock().unwrap().clear();
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn direct_concurrent_e2e_rr_and_ff_preserve_counter_order() {
    let sock = unique_path("sx-direct-e2e-conc", "sock");
    let _daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x2236,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserve.local_addr().unwrap().port();
    drop(reserve);
    // max_delta_counter = 1 rejects any out-of-order counter n+1 arriving before n.
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[services]]\ndomain = 'local'\nservice_id = 0x2236\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04m', data_id = 91, min_data_length = 128, max_data_length = 32768, max_delta_counter = 1, on_error = 'deliver' }}\n\
        [[services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n\
        e2e = {{ profile = 'p04m', data_id = 92, min_data_length = 128, max_data_length = 32768, max_delta_counter = 1, on_error = 'deliver' }}\n"
    ))
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x2236\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04m', data_id = 91, source_id = 11, min_data_length = 128, max_data_length = 32768, max_delta_counter = 1, on_error = 'deliver' }}\n\
        [[remote_services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n\
        e2e = {{ profile = 'p04m', data_id = 92, source_id = 12, min_data_length = 128, max_data_length = 32768, max_delta_counter = 1, on_error = 'deliver' }}\n"
    ))
    .unwrap();

    let rr_bad = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ff_ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ff_bad = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rr_bad_cb = rr_bad.clone();
    let ff_ok_cb = ff_ok.clone();
    let ff_bad_cb = ff_bad.clone();

    let provider = Application::connect_blocking(&sock, "e2e-conc-provider", prov_cfg).unwrap();
    provider
        .register_request_handler(svc, 1, move |req| {
            let status = req.e2e.expect("RR request must have E2E status").profile;
            if status != ProfileCheckStatus::Ok {
                rr_bad_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider
        .register_request_handler(svc, 2, move |req| {
            let status = req.e2e.expect("FF request must have E2E status").profile;
            if status == ProfileCheckStatus::Ok {
                ff_ok_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else {
                ff_bad_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let consumer =
        Arc::new(Application::connect_blocking(&sock, "e2e-conc-consumer", cons_cfg).unwrap());
    let tok = Arc::new(consumer.resolve_service_blocking(svc.into(), WAIT).unwrap());
    let deadline = Instant::now() + WAIT;
    while consumer.method_path(&tok, 1).route != MethodRoute::DirectOnline
        || consumer.method_path(&tok, 2).route != MethodRoute::DirectOnline
    {
        assert!(Instant::now() < deadline, "direct routes not established");
        std::thread::sleep(Duration::from_millis(10));
    }

    const THREADS: usize = 8;
    const ITERS: usize = 40;
    let barrier = Arc::new(std::sync::Barrier::new(THREADS));
    let mut joins = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
        let consumer = consumer.clone();
        let tok = tok.clone();
        let barrier = barrier.clone();
        joins.push(std::thread::spawn(move || {
            let body = vec![(t as u8).wrapping_add(1); 2048];
            barrier.wait();
            for iter in 0..ITERS {
                let (tx, rx) = std::sync::mpsc::channel();
                consumer
                    .call_with(
                        &tok,
                        1,
                        body.as_slice().into(),
                        WAIT,
                        iter as u64,
                        Some(move |r: MethodResult| {
                            let _ = tx.send(r);
                        }),
                    )
                    .unwrap();
                consumer
                    .call_with(
                        &tok,
                        2,
                        body.as_slice().into(),
                        WAIT,
                        10_000 + iter as u64,
                        Some(|r: MethodResult| assert!(matches!(r.outcome, RequestOutcome::Sent))),
                    )
                    .unwrap();
                let res = rx.recv_timeout(WAIT).unwrap();
                assert_eq!(res.e2e.unwrap().profile, ProfileCheckStatus::Ok);
                match res.outcome {
                    RequestOutcome::Response(resp) => assert_eq!(resp.payload.as_slice(), body),
                    other => panic!("concurrent E2E RR failed: {other:?}"),
                }
            }
        }));
    }
    for j in joins {
        j.join().unwrap();
    }
    let expected_ff = THREADS * ITERS;
    let deadline = Instant::now() + WAIT;
    while ff_ok.load(std::sync::atomic::Ordering::Relaxed)
        + ff_bad.load(std::sync::atomic::Ordering::Relaxed)
        < expected_ff
    {
        assert!(Instant::now() < deadline, "missing FF deliveries");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        rr_bad.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "concurrent direct E2E RR had out-of-order counters"
    );
    assert_eq!(
        ff_bad.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "concurrent direct E2E FF had out-of-order counters"
    );
    assert_eq!(
        ff_ok.load(std::sync::atomic::Ordering::Relaxed),
        expected_ff
    );

    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn io_workers_gt_one_distributes_lanes_and_direct_connections() {
    let sock = unique_path("sx-io-workers", "sock");
    let _daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x2237,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserve.local_addr().unwrap().port();
    drop(reserve);
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[services]]\ndomain = 'local'\nservice_id = 0x2237\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[services.methods]]\nid = 1\ntransport = 'tcp'\n"
    ))
    .unwrap()
    .with_worker_counts(4, 2, 2, 2)
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x2237\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n"
    ))
    .unwrap();

    let provider = Application::connect_blocking(&sock, "io4-provider", prov_cfg).unwrap();
    provider
        .register_request_handler(svc, 1, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    // Control and data lanes must land on distinct I/O threads when io_workers > 1.
    let deadline = Instant::now() + WAIT;
    let (control_tid, data_tid) = loop {
        if let (Some(c), Some(d)) = provider.lane_io_threads_for_test() {
            break (c, d);
        }
        assert!(Instant::now() < deadline, "lane threads did not start");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_ne!(
        control_tid, data_tid,
        "control and data lanes should run on distinct I/O workers when io_workers = 4"
    );

    // 4 distinct clients establish 4 direct connections to the provider.
    let mut clients = Vec::new();
    let mut tokens = Vec::new();
    for i in 0..4 {
        let c =
            Application::connect_blocking(&sock, format!("io4-c{i}"), cons_cfg.clone()).unwrap();
        let tok = c.resolve_service_blocking(svc.into(), WAIT).unwrap();
        clients.push(c);
        tokens.push(tok);
    }
    let deadline = Instant::now() + WAIT;
    while provider.direct_connection_count_for_test() < 4
        || clients
            .iter()
            .zip(&tokens)
            .any(|(c, t)| c.method_path(t, 1).route != MethodRoute::DirectOnline)
    {
        assert!(Instant::now() < deadline, "direct connections not ready");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Verify all 4 direct connections actually serve traffic on their target reactors.
    for (i, (c, tok)) in clients.iter().zip(&tokens).enumerate() {
        let tag = format!("io4-ping-{i}");
        let (tx, rx) = std::sync::mpsc::channel();
        c.call_with(
            tok,
            1,
            tag.as_bytes().into(),
            WAIT,
            i as u64,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
        match rx.recv_timeout(WAIT).unwrap().outcome {
            RequestOutcome::Response(resp) => assert_eq!(resp.payload.as_slice(), tag.as_bytes()),
            other => panic!("direct call on worker {i} failed: {other:?}"),
        }
    }

    let deadline = Instant::now() + WAIT;
    let direct_tids: std::collections::HashSet<_> = loop {
        let tids = provider.direct_connection_io_threads_for_test();
        if tids.len() == 4 && tids.iter().all(Option::is_some) {
            break tids.into_iter().flatten().collect();
        }
        assert!(Instant::now() < deadline, "direct I/O threads not recorded");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(
        direct_tids.len(),
        4,
        "4 direct connections with io_workers=4 should distribute across all 4 I/O threads"
    );

    for c in clients {
        c.shutdown_blocking().unwrap();
    }
    provider.shutdown_blocking().unwrap();
}

#[test]
fn queued_field_and_event_publications_cannot_cross_daemon_restart_or_stop_offer() {
    let sock = unique_path("sx-queued-restart", "sock");
    let svc = ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let udp_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let base_toml = format!(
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
udp_port = {udp_port}
groups = [1]
[[services.methods]]
id = 1
transport = "udp"
fire_and_forget = true
[[services.methods]]
id = 2
transport = "udp"
[[services.events]]
id = 32769
transport = "udp"
groups = [1]
[[services.events]]
id = 32770
transport = "udp"
groups = [1]
[[services.fields]]
name = "value"
getter = 2
notifier = 32769
"#
    );
    let provider_cfg =
        Config::from_toml(format!("{base_toml}\n[sdk]\nbusiness_workers = 1\n")).unwrap();
    let consumer_cfg = Config::from_toml(base_toml).unwrap();
    let call_getter = |app: &Application, tok: &ServiceToken| -> Vec<u8> {
        let (tx, rx) = std::sync::mpsc::channel();
        app.call_with(
            tok,
            2,
            Payload::new(),
            WAIT,
            0,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
        match rx.recv_timeout(WAIT).unwrap().outcome {
            RequestOutcome::Response(resp) => resp.payload.as_slice().to_vec(),
            other => panic!("getter failed: {other:?}"),
        }
    };

    let daemon1 = daemon_spawn(&sock);
    let provider = Application::connect_blocking(&sock, "provider", provider_cfg).unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let release_gate = Arc::new(std::sync::Barrier::new(2));
    let worker_gate = release_gate.clone();
    provider
        .register_request_handler(svc, 1, move |req| {
            let _ = entered_tx.send(());
            worker_gate.wait();
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    let field = FieldAccessors {
        getter: Some(2),
        setter: None,
        notifier: Some(32769),
    };
    provider
        .register_field(svc, field, Some(vec![41u8].into()), None)
        .unwrap();
    provider.offer_service(svc).unwrap();

    // Occupy the single business worker with a blocked FF request so subsequent
    // publish_field / publish_event stay queued in the old session.
    let c1 = Application::connect_blocking(&sock, "consumer-1", consumer_cfg.clone()).unwrap();
    let tok1 = c1.resolve_service_blocking(svc.into(), WAIT).unwrap();
    c1.call_with(&tok1, 1, vec![7u8].into(), WAIT, 0, Some(|_| {}))
        .unwrap();
    entered_rx.recv_timeout(WAIT).unwrap();

    let old_field_pub = provider
        .publish_field(svc, field, vec![99u8].into())
        .unwrap();
    let old_event_pub = provider
        .publish_event(svc, 32770, vec![87u8].into())
        .unwrap();
    c1.shutdown_blocking().unwrap();

    // Restart daemon (new daemon allocates identical numeric handles 32/64/96).
    drop(daemon1);
    let deadline = Instant::now() + WAIT;
    while provider.is_connected() {
        assert!(Instant::now() < deadline, "provider never saw disconnect");
        std::thread::sleep(Duration::from_millis(5));
    }
    let _daemon2 = daemon_spawn(&sock);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !provider.is_connected() {
        assert!(Instant::now() < deadline, "provider never reconnected");
        std::thread::sleep(Duration::from_millis(5));
    }

    let c2 = Application::connect_blocking(&sock, "consumer-2", consumer_cfg).unwrap();
    let tok2 = c2.resolve_service_blocking(svc.into(), WAIT).unwrap();
    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let sub2 = c2
        .subscribe(
            &tok2,
            32770,
            move |ev| {
                let _ = ev_tx.send(ev.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    sub2.wait_active_blocking(WAIT).unwrap();

    // Confirmed recovery value [41] is restored before releasing the blocked worker.
    assert_eq!(call_getter(&c2, &tok2), vec![41u8]);

    // Unblock worker -> queued old-session publications must fail with StaleHandle
    // and never mutate the new daemon or deliver [87] to consumer-2!
    release_gate.wait();
    assert_eq!(
        old_field_pub.wait_blocking(WAIT).unwrap_err().code,
        ErrorCode::StaleHandle
    );
    assert_eq!(
        old_event_pub.wait_blocking(WAIT).unwrap_err().code,
        ErrorCode::StaleHandle
    );
    assert!(
        ev_rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "stale pre-restart event must never reach new consumer"
    );
    assert_eq!(call_getter(&c2, &tok2), vec![41u8]);

    // Fresh publications in the new session work cleanly.
    provider
        .publish_field(svc, field, vec![55u8].into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    provider
        .publish_event(svc, 32770, vec![66u8].into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_rx.recv_timeout(WAIT).unwrap(), vec![66u8]);
    assert_eq!(call_getter(&c2, &tok2), vec![55u8]);

    c2.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}
