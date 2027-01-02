#[allow(unused_imports)]
use super::*;

#[test]
fn direct_ff_and_event_without_rr_auto_direct_and_granular_unsubscribe() {
    let sock = unique_path("sx-direct-ff-ev", "sock");
    let mut daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    // Interface has ONLY FF method 2 and event 0x8001 (no RR method at all).
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = 31234\ngroups = [1]\n[[services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n[[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n"
    ))
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = 31234\ngroups = [1]\n[[remote_services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n[[remote_services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n"
    ))
    .unwrap();

    let provider = Application::connect_blocking(&sock, "provider", prov_cfg).unwrap();
    let (ff_tx, ff_rx) = std::sync::mpsc::channel();
    provider
        .register_request_handler(svc, 2, move |req| {
            let _ = ff_tx.send(req.payload.as_slice().to_vec());
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let caller_direct =
        Application::connect_blocking(&sock, "caller-direct", cons_cfg.clone()).unwrap();
    let caller_central = Application::connect_blocking(&sock, "caller-central", cons_cfg).unwrap();
    let tok_direct = caller_direct
        .resolve_service_blocking(svc.into(), WAIT)
        .unwrap();
    let tok_central = caller_central
        .resolve_service_blocking(svc.into(), WAIT)
        .unwrap();

    let (ev_dir_tx, ev_dir_rx) = std::sync::mpsc::channel();
    let (ev_cen_tx, ev_cen_rx) = std::sync::mpsc::channel();
    let sub_direct = caller_direct
        .subscribe(
            &tok_direct,
            0x8001,
            move |n| {
                let _ = ev_dir_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    let sub_central = caller_central
        .subscribe(
            &tok_central,
            0x8001,
            move |n| {
                let _ = ev_cen_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();

    // Both subscriptions must be active before expecting the first publication on each.
    sub_direct.wait_active_blocking(WAIT).unwrap();
    sub_central.wait_active_blocking(WAIT).unwrap();

    let (incoming, results) = provider.publication_slots_for_test();
    let block_incoming = || {
        incoming
            .clone()
            .try_acquire_many_owned(incoming.available_permits() as u32)
            .unwrap()
    };
    let full = block_incoming();
    let rejected = provider.publish_event(svc, 0x8001, b"rejected".as_slice().into());
    assert!(matches!(rejected, Err(e) if e.code == ErrorCode::ResourceExhausted));
    drop(full);

    // First publication registers event 0x8001 on the daemon so the event grant installs.
    provider
        .publish_event(svc, 0x8001, b"warmup".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_dir_rx.recv_timeout(WAIT).unwrap(), b"warmup");
    assert_eq!(ev_cen_rx.recv_timeout(WAIT).unwrap(), b"warmup");

    let deadline = Instant::now() + WAIT;
    while provider.direct_grant_count_for_test() < 4
        || caller_direct.direct_grant_count_for_test() < 2
        || caller_central.direct_grant_count_for_test() < 2
    {
        assert!(
            Instant::now() < deadline,
            "direct grants did not attach: provider={} caller_a={} caller_b={}",
            provider.direct_grant_count_for_test(),
            caller_direct.direct_grant_count_for_test(),
            caller_central.direct_grant_count_for_test()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(provider.direct_connection_count_for_test(), 4);
    assert_eq!(caller_direct.direct_connection_count_for_test(), 2);
    assert_eq!(caller_central.direct_connection_count_for_test(), 2);
    assert_eq!(
        caller_direct.method_path(&tok_direct, 2).route,
        MethodRoute::DirectOnline
    );
    assert_eq!(
        caller_central.method_path(&tok_central, 2).route,
        MethodRoute::DirectOnline
    );

    // Result admission precedes delivery to either subscriber. Business
    // capacity, in contrast, is not needed after the grant is installed.
    let full = results
        .clone()
        .try_acquire_many_owned(results.available_permits() as u32)
        .unwrap();
    let rejected = provider.publish_event(svc, 0x8001, b"no-result-slot".as_slice().into());
    assert!(matches!(rejected, Err(e) if e.code == ErrorCode::ResourceExhausted));
    drop(full);
    let full = block_incoming();
    provider
        .publish_event(svc, 0x8001, b"inline".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_dir_rx.recv_timeout(WAIT).unwrap(), b"inline");
    assert_eq!(ev_cen_rx.recv_timeout(WAIT).unwrap(), b"inline");
    drop(full);

    // Pause daemon with SIGSTOP while keeping control sockets connected:
    // direct FF and direct Event must complete in FIFO order with zero daemon hop.
    let pid = daemon.child.id() as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    let mut publications = Vec::new();
    for i in 0u8..12 {
        let payload = vec![0xA0 + i; 64];
        caller_direct
            .call_with(
                &tok_direct,
                2,
                payload.into(),
                WAIT,
                i as u64,
                Some(|r: MethodResult| assert!(matches!(r.outcome, RequestOutcome::Sent))),
            )
            .unwrap();
        let ev_payload = vec![0xB0 + i; 64];
        publications.push(
            provider
                .publish_event(svc, 0x8001, ev_payload.into())
                .unwrap(),
        );
    }
    for publication in publications {
        publication.wait_blocking(WAIT).unwrap();
    }
    for i in 0u8..12 {
        assert_eq!(ff_rx.recv_timeout(WAIT).unwrap(), vec![0xA0 + i; 64]);
        assert_eq!(ev_dir_rx.recv_timeout(WAIT).unwrap(), vec![0xB0 + i; 64]);
        assert_eq!(ev_cen_rx.recv_timeout(WAIT).unwrap(), vec![0xB0 + i; 64]);
    }

    // Resume daemon: neither direct subscriber gets duplicates.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        ev_dir_rx.try_recv().is_err(),
        "duplicate direct event delivered"
    );
    assert!(
        ev_cen_rx.try_recv().is_err(),
        "duplicate direct event delivered"
    );

    // Unsubscribe first event: revokes only its event grant; FF method 2 and peer subscriber stay direct.
    drop(sub_direct);
    caller_direct.unsubscribe(&tok_direct, 0x8001).unwrap();
    let deadline = Instant::now() + WAIT;
    while provider.direct_grant_count_for_test() != 3
        || caller_direct.direct_grant_count_for_test() != 1
    {
        assert!(Instant::now() < deadline, "event grant did not detach");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(provider.direct_connection_count_for_test(), 3);
    assert_eq!(caller_direct.direct_connection_count_for_test(), 1);
    assert_eq!(
        caller_direct.method_path(&tok_direct, 2).route,
        MethodRoute::DirectOnline
    );
    provider
        .publish_event(svc, 0x8001, b"after-unsub".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_cen_rx.recv_timeout(WAIT).unwrap(), b"after-unsub");
    std::thread::sleep(Duration::from_millis(40));
    assert!(ev_dir_rx.try_recv().is_err());

    caller_direct
        .call_with(
            &tok_direct,
            2,
            b"ff-still-direct".as_slice().into(),
            WAIT,
            99,
            Some(|r: MethodResult| assert!(matches!(r.outcome, RequestOutcome::Sent))),
        )
        .unwrap();
    assert_eq!(ff_rx.recv_timeout(WAIT).unwrap(), b"ff-still-direct");

    caller_direct.shutdown_blocking().unwrap();
    caller_central.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
    let _ = daemon.child.kill();
    let _ = daemon.child.wait();
}

#[test]
fn direct_four_clients_1to1_concurrency_and_reconnect_fallback() {
    let sock = unique_path("sx-direct-4c", "sock");
    let mut daemon = daemon_spawn(&sock);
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
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = 31235\ngroups = [1]\n[[services.methods]]\nid = 1\ntransport = 'tcp'\n[[services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n[[services.methods]]\nid = 3\ntransport = 'tcp'\n[[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n"
    ))
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = 31235\ngroups = [1]\n[[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n[[remote_services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n[[remote_services.methods]]\nid = 3\ntransport = 'tcp'\n[[remote_services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n"
    ))
    .unwrap();

    let provider = Application::connect_blocking(&sock, "provider", prov_cfg).unwrap();
    let ff_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ff_counter = ff_hits.clone();
    provider
        .register_request_handler(svc, 1, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider
        .register_request_handler(svc, 2, move |_| {
            ff_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })
        .unwrap();
    provider
        .register_request_handler(svc, 3, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let mut clients = Vec::new();
    let mut tokens = Vec::new();
    let mut subs = Vec::new();
    let mut ev_counts = Vec::new();
    for i in 0..4 {
        let c = Arc::new(
            Application::connect_blocking(&sock, format!("client-{i}"), cons_cfg.clone()).unwrap(),
        );
        let tok = Arc::new(c.resolve_service_blocking(svc.into(), WAIT).unwrap());
        let cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cnt_cb = cnt.clone();
        let sub = c
            .subscribe(
                &tok,
                0x8001,
                move |_| {
                    cnt_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                },
                |_| {},
            )
            .unwrap();
        clients.push(c);
        tokens.push(tok);
        subs.push(sub);
        ev_counts.push(cnt);
    }
    // Each client must receive the initial event as well as the 16 concurrent publications.
    for sub in &subs {
        sub.wait_active_blocking(WAIT).unwrap();
    }
    provider
        .publish_event(svc, 0x8001, b"init".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();

    // All 4 clients attach 1 Methods grant (covering methods 1, 2, 3) and
    // 1 Events grant (covering 0x8001): 2 grants / 2 dedicated 1:1 socketpairs per client
    // (8 grants / 8 connections on provider).
    let deadline = Instant::now() + WAIT;
    while provider.direct_grant_count_for_test() < 8
        || clients.iter().any(|c| c.direct_grant_count_for_test() < 2)
    {
        assert!(
            Instant::now() < deadline,
            "provider grants={}",
            provider.direct_grant_count_for_test()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(provider.direct_connection_count_for_test(), 8);
    for c in &clients {
        assert_eq!(c.direct_connection_count_for_test(), 2);
    }
    // 4 concurrent clients submit 40 unpaced serialized FF calls each (160 total)
    // alongside RR calls; expand provider test slots beyond the 64-invocation
    // default (`CALLBACK_SLOTS / 2`) so loaded CI hosts never shed RR calls.
    provider.add_business_incoming_slots_for_test(4 * 40 * 2);

    // 4 concurrent clients hammering RR (1 & 3) + FF (2) while provider publishes events.
    let mut handles = Vec::new();
    for idx in 0..4usize {
        let c = clients[idx].clone();
        let tok = tokens[idx].clone();
        handles.push(std::thread::spawn(move || {
            for iter in 0u32..40 {
                let tag = format!("c{idx}-{iter}");
                let (tx1, rx1) = std::sync::mpsc::channel();
                c.call_with(
                    &tok,
                    1,
                    tag.as_bytes().into(),
                    WAIT,
                    iter as u64,
                    Some(move |r: MethodResult| {
                        let _ = tx1.send(r);
                    }),
                )
                .unwrap();
                c.call_with(
                    &tok,
                    2,
                    tag.as_bytes().into(),
                    WAIT,
                    1000 + iter as u64,
                    Some(|r: MethodResult| assert!(matches!(r.outcome, RequestOutcome::Sent))),
                )
                .unwrap();
                let (tx3, rx3) = std::sync::mpsc::channel();
                c.call_with(
                    &tok,
                    3,
                    tag.as_bytes().into(),
                    WAIT,
                    2000 + iter as u64,
                    Some(move |r: MethodResult| {
                        let _ = tx3.send(r);
                    }),
                )
                .unwrap();
                for rx in [rx1, rx3] {
                    match rx.recv_timeout(WAIT).unwrap().outcome {
                        RequestOutcome::Response(resp) => {
                            assert_eq!(
                                resp.return_code,
                                ReturnCode::Ok,
                                "client {idx} iter {iter} non-Ok response: {resp:?}"
                            );
                            assert_eq!(resp.payload.as_slice(), tag.as_bytes());
                        }
                        other => panic!("client {idx} iter {iter} failed: {other:?}"),
                    }
                }
            }
        }));
    }
    for iter in 0u8..16 {
        provider
            .publish_event(svc, 0x8001, vec![iter; 32].into())
            .unwrap()
            .wait_blocking(WAIT)
            .unwrap();
    }
    for h in handles {
        h.join().unwrap();
    }
    let deadline = Instant::now() + WAIT;
    while ff_hits.load(std::sync::atomic::Ordering::Relaxed) < 160
        || ev_counts
            .iter()
            .any(|c| c.load(std::sync::atomic::Ordering::Relaxed) < 17)
    {
        assert!(
            Instant::now() < deadline,
            "received {} of 160 FF calls, event counts per client (expected 17 each): {:?}",
            ff_hits.load(std::sync::atomic::Ordering::Relaxed),
            ev_counts
                .iter()
                .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // Drop client-0's subscription and verify RR methods 1 & 3 stay direct on its 1:1 methods socket.
    drop(subs.remove(0));
    clients[0].unsubscribe(&tokens[0], 0x8001).unwrap();
    let deadline = Instant::now() + WAIT;
    while clients[0].direct_grant_count_for_test() != 1 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(clients[0].direct_connection_count_for_test(), 1);
    assert_eq!(
        clients[0].method_path(&tokens[0], 1).route,
        MethodRoute::DirectOnline
    );
    assert_eq!(
        clients[0].method_path(&tokens[0], 3).route,
        MethodRoute::DirectOnline
    );

    // Control disconnect + daemon restart -> provider reconnects & caller automatically re-establishes direct grant!
    let _ = daemon.child.kill();
    let _ = daemon.child.wait();
    let _ = std::fs::remove_file(&sock);
    let deadline = Instant::now() + WAIT;
    while provider.control_state() == ControlState::Online
        || provider.direct_grant_count_for_test() != 0
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(provider.direct_grant_count_for_test(), 0);
    drop(subs);
    drop(tokens);
    for c in clients {
        let _ = c.shutdown_blocking();
    }

    let _restarted = daemon_spawn(&sock);
    let deadline = Instant::now() + Duration::from_secs(5);
    while provider.control_state() != ControlState::Online {
        assert!(Instant::now() < deadline, "provider failed to reconnect");
        std::thread::sleep(Duration::from_millis(20));
    }
    let reconnect_client =
        Application::connect_blocking(&sock, "client-reconnect", cons_cfg).unwrap();
    let reconnect_tok = reconnect_client
        .resolve_service_blocking(svc.into(), WAIT)
        .unwrap();
    let deadline = Instant::now() + WAIT;
    while reconnect_client.method_path(&reconnect_tok, 1).route != MethodRoute::DirectOnline {
        assert!(
            Instant::now() < deadline,
            "fresh direct grant not established after daemon restart"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    reconnect_client
        .call_with(
            &reconnect_tok,
            1,
            b"reconnected-ok".as_slice().into(),
            WAIT,
            1,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
    match rx.recv_timeout(WAIT).unwrap().outcome {
        RequestOutcome::Response(resp) => assert_eq!(resp.payload.as_slice(), b"reconnected-ok"),
        other => panic!("reconnect call failed: {other:?}"),
    }
    reconnect_client.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn reconnect_restores_fields_getter_setter_notifier_and_latest_value() {
    let sock = unique_path("sx-field-reconn", "sock");
    let mut daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x2234,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let plain_field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8002),
    };
    let e2e_field = FieldAccessors {
        getter: Some(4),
        setter: Some(5),
        notifier: Some(0x8003),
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
    let e2e_spec = format!(
        "e2e = {{ profile = 'p04', data_id = 71, min_data_length = 160, max_data_length = 512, max_delta_counter = 2, {sm} }}"
    );
    let make_cfg = |role: &str| {
        let addr = if role == "remote_services" {
            "address = '127.0.0.1'\n"
        } else {
            ""
        };
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [[{role}]]\ndomain = 'local'\n{addr}service_id = 0x2234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\ngroups = [1]\n\
            [[{role}.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[{role}.methods]]\nid = 2\ntransport = 'tcp'\n\
            [[{role}.methods]]\nid = 3\ntransport = 'tcp'\n\
            [[{role}.methods]]\nid = 4\ntransport = 'tcp'\n\
            [[{role}.methods]]\nid = 5\ntransport = 'tcp'\n\
            [[{role}.events]]\nid = 0x8002\ngroups = [1]\ntransport = 'tcp'\n\
            [[{role}.events]]\nid = 0x8003\ngroups = [1]\ntransport = 'tcp'\n\
            [[{role}.fields]]\ngetter = 2\nsetter = 3\nnotifier = 0x8002\n\
            [[{role}.fields]]\ngetter = 4\nsetter = 5\nnotifier = 0x8003\n{e2e_spec}\n"
        ))
        .unwrap()
    };
    let prov_cfg = make_cfg("services");
    let cons_cfg = make_cfg("remote_services");

    let provider = Application::connect_blocking(&sock, "field-provider", prov_cfg).unwrap();
    provider
        .register_request_handler(svc, 1, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider
        .register_field(
            svc,
            plain_field,
            Some(b"init-plain".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
    provider
        .register_field(
            svc,
            e2e_field,
            Some(b"init-e2e".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
    provider.offer_service(svc).unwrap();

    let call_sync = |app: &Application, tok: &ServiceToken, method: u16, body: &[u8]| {
        let (tx, rx) = std::sync::mpsc::channel();
        app.call_with(
            tok,
            method,
            body.into(),
            WAIT,
            method as u64,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
        rx.recv_timeout(WAIT).unwrap()
    };

    // Update plain field via Setter (proves non-E2E setter updates the unified cache)
    // and E2E field via Setter + publish_field before daemon restart.
    let c1 = Application::connect_blocking(&sock, "field-c1", cons_cfg.clone()).unwrap();
    let tok1 = c1.resolve_service_blocking(svc.into(), WAIT).unwrap();
    let r = call_sync(&c1, &tok1, 3, b"setter-plain");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"setter-plain"
    ));
    let r = call_sync(&c1, &tok1, 5, b"setter-e2e");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"setter-e2e"
    ));
    assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);
    provider
        .publish_field(svc, e2e_field, b"published-e2e".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    c1.shutdown_blocking().unwrap();

    // Restart the daemon on the same socket and wait for provider reconnect.
    let _ = daemon.child.kill();
    let _ = daemon.child.wait();
    let _ = std::fs::remove_file(&sock);
    let deadline = Instant::now() + WAIT;
    while provider.control_state() == ControlState::Online {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }

    let _restarted = daemon_spawn(&sock);
    let deadline = Instant::now() + Duration::from_secs(5);
    while provider.control_state() != ControlState::Online {
        assert!(Instant::now() < deadline, "provider failed to reconnect");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Fresh consumer on the restarted daemon verifies restored field values,
    // initial notifications, getters, setters, and post-reconnect publish_field.
    let c2 = Application::connect_blocking(&sock, "field-c2", cons_cfg).unwrap();
    let tok2 = c2.resolve_service_blocking(svc.into(), WAIT).unwrap();
    let (plain_tx, plain_rx) = std::sync::mpsc::channel();
    let _sub_plain = c2
        .subscribe(
            &tok2,
            0x8002,
            move |ev| {
                let _ = plain_tx.send(ev);
            },
            |_| {},
        )
        .unwrap();
    let (e2e_tx, e2e_rx) = std::sync::mpsc::channel();
    let _sub_e2e = c2
        .subscribe(
            &tok2,
            0x8003,
            move |ev| {
                let _ = e2e_tx.send(ev);
            },
            |_| {},
        )
        .unwrap();

    let init_plain = plain_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(init_plain.payload.as_slice(), b"setter-plain");
    let init_e2e = e2e_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(init_e2e.payload.as_slice(), b"published-e2e");
    // A brand-new subscriber starts its E2E RX sequence at counter max; receiving
    // the provider's ongoing counter (> max_delta_counter) synchronizes it with
    // WrongSequence, and subsequent notifications must check as Ok.
    assert!(matches!(
        init_e2e.e2e.unwrap().profile,
        ProfileCheckStatus::Ok | ProfileCheckStatus::WrongSequence
    ));

    // Getters return the latest cached values from before reconnect.
    let r = call_sync(&c2, &tok2, 2, &[]);
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"setter-plain"
    ));
    let r = call_sync(&c2, &tok2, 4, &[]);
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"published-e2e"
    ));
    assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);

    // Setters work after reconnect (handles in book.field_setters refreshed) and notify.
    let r = call_sync(&c2, &tok2, 3, b"after-setter-plain");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"after-setter-plain"
    ));
    assert_eq!(
        plain_rx.recv_timeout(WAIT).unwrap().payload.as_slice(),
        b"after-setter-plain"
    );
    let r = call_sync(&c2, &tok2, 5, b"after-setter-e2e");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"after-setter-e2e"
    ));
    assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);
    let ev = e2e_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(ev.payload.as_slice(), b"after-setter-e2e");
    assert_eq!(ev.e2e.unwrap().profile, ProfileCheckStatus::Ok);

    // publish_field works after reconnect (handles in book.fields refreshed).
    provider
        .publish_field(svc, plain_field, b"after-pub-plain".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(
        plain_rx.recv_timeout(WAIT).unwrap().payload.as_slice(),
        b"after-pub-plain"
    );
    provider
        .publish_field(svc, e2e_field, b"after-pub-e2e".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    let ev = e2e_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(ev.payload.as_slice(), b"after-pub-e2e");
    assert_eq!(ev.e2e.unwrap().profile, ProfileCheckStatus::Ok);

    // Plain method also works after reconnect.
    let r = call_sync(&c2, &tok2, 1, b"plain-method");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"plain-method"
    ));

    c2.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}
