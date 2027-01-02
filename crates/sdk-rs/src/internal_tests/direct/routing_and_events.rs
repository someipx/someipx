#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn provider_receive_rejection_sets_flag_and_service_revoke_isolates_independent_services() {
    let manager = Arc::new(DirectManager::new(
        "provider".into(),
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        test_pools(),
    ));
    let (conn, _peer, app) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        "caller-1",
    );
    let key1 = test_grant_key(71);
    let key2 = test_grant_key(72);
    conn.provider
        .lock()
        .install_slot(1, key1, test_service(), &[1].into_iter().collect());
    let (other, _other_peer, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        conn.peer_session,
        "caller-2",
    );
    other
        .provider
        .lock()
        .install_slot(1, key2, test_service_2(), &[1].into_iter().collect());
    for (k, s, endpoint) in [
        (key1, test_service(), &conn),
        (key2, test_service_2(), &other),
    ] {
        manager.state.lock().grants.insert(
            (k, 1),
            GrantRecord {
                subscription: None,
                role: DirectRole::Provider,
                service: s,
                methods: [1].into_iter().collect(),
                token_handle: 0,
                conn: endpoint.clone(),
            },
        );
    }
    let ld = local_deadline(Duration::from_secs(5));
    conn.handle_request(
        false,
        &app,
        1,
        DIRECT_OP_BIT | 1,
        1,
        ld,
        None,
        Payload::new(),
        Some(ByteBudgetRejection {
            used: IPC_QUEUE_BYTES,
            limit: IPC_QUEUE_BYTES,
            requested: 1024,
        }),
        1024,
    );
    assert_ne!(
        conn.rejected_flags.load(Ordering::Acquire) & REJ_RECEIVE_BYTES,
        0
    );
    assert!(manager.rejections().has_active());

    manager.revoke_provider_service(test_service());
    assert!(conn.is_closed_for_test());
    assert!(!other.is_closed_for_test());
    assert_eq!(manager.grant_count(), 1);
    assert!(manager.state.lock().grants.contains_key(&(key2, 1)));
}

#[test]
fn callback_slot_and_byte_rejections() {
    let ready = super::super::super::ThreadCallbacks::new(
        "test",
        super::super::super::SdkThreadRole::Business,
        1,
        None,
    )
    .unwrap();
    let pool = super::super::super::Callbacks::new(ready);
    let held = pool
        .incoming_slots
        .clone()
        .try_acquire_many_owned(super::super::super::CALLBACK_SLOTS as u32)
        .unwrap();
    let Err(slot_err) = pool.reserve_invocation(0) else {
        panic!("expected incoming slot exhaustion");
    };
    assert_eq!(slot_err.kind, ResourceKind::CallbackIncomingSlots);
    assert_eq!(slot_err.cause, ResourceCause::ItemsExhausted);
    assert_eq!(slot_err.used, super::super::super::CALLBACK_SLOTS as u64);
    assert_eq!(slot_err.limit, super::super::super::CALLBACK_SLOTS as u64);
    assert_eq!(slot_err.requested, 2);
    drop(held);

    let oversize = super::super::super::CALLBACK_INCOMING_BYTES;
    let Err(bytes_err) = pool.reserve_invocation(oversize) else {
        panic!("expected incoming byte oversize rejection");
    };
    assert_eq!(bytes_err.kind, ResourceKind::CallbackIncomingBytes);
    assert_eq!(bytes_err.cause, ResourceCause::SingleItemTooLarge);
    assert_eq!(
        bytes_err.limit,
        super::super::super::CALLBACK_INCOMING_BYTES as u64
    );
    assert_eq!(
        bytes_err.requested,
        ((oversize + super::super::super::CALLBACK_PAYLOAD_OVERHEAD) * 2) as u64
    );
    // Verify UnavailableReason export compiles cleanly.
}

#[test]
fn expired_request_in_serial_queue_never_invokes_handler() {
    let manager = Arc::new(DirectManager::new(
        "provider".into(),
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        test_pools(),
    ));
    let (conn, _peer, app) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        "caller",
    );
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let handler: RequestHandler = Arc::new(move |req, resp| {
        if hits_clone.fetch_add(1, Ordering::Relaxed) == 0 {
            entered_tx.send(()).unwrap();
            let _ = release_rx.lock().recv_timeout(Duration::from_secs(2));
        }
        resp.submit(MethodResponse::response(ReturnCode::Ok, req.payload));
    });
    {
        let mut book = app.book.lock();
        book.open_local_offer(test_service());
        book.requests.insert((test_service(), 1), (1, handler));
    }
    conn.provider.lock().install_slot(
        1,
        test_grant_key(88),
        test_service(),
        &[1].into_iter().collect(),
    );
    let long_ld = local_deadline(Duration::from_secs(5));
    let short_ld = local_deadline(Duration::from_millis(40));
    conn.handle_request(
        false,
        &app,
        1,
        DIRECT_OP_BIT | 1,
        1,
        long_ld,
        None,
        Payload::new(),
        None,
        0,
    );
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    // Queue second request while first holds serial worker, then wait past deadline.
    conn.handle_request(
        false,
        &app,
        1,
        DIRECT_OP_BIT | 2,
        1,
        short_ld,
        None,
        Payload::new(),
        None,
        0,
    );
    std::thread::sleep(Duration::from_millis(70));
    release_tx.send(()).unwrap();
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(hits.load(Ordering::Acquire), 1);
}

#[test]
fn revoke_token_grants_closes_all_caller_routes() {
    let manager = Arc::new(DirectManager::new(
        "caller".into(),
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        test_pools(),
    ));
    let svc = test_service();

    let (conn1, peer1, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 10,
            generation: 1,
        },
        "provider-1",
    );
    let (conn2, peer2, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 11,
            generation: 1,
        },
        "provider-2",
    );
    manager.install_test_caller_grant(test_grant_key(101), 1, svc, vec![1], 55, conn1.clone());
    manager.install_test_caller_grant(test_grant_key(102), 1, svc, vec![2], 55, conn2.clone());
    assert!(manager.route_status(55, 1));
    assert!(manager.route_status(55, 2));
    manager.revoke_token_grants(55);
    assert!(!manager.route_status(55, 1));
    assert!(!manager.route_status(55, 2));
    assert!(conn1.is_closed_for_test() && conn2.is_closed_for_test());
    drop((peer1, peer2));
}

#[test]
fn direct_request_expired_before_write_sends_zero_bytes() {
    let manager = Arc::new(DirectManager::new(
        "caller".into(),
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        test_pools(),
    ));
    let _enter = manager.pools.io.handle().unwrap().enter();
    let (conn, mut peer, _app) = make_live_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        "provider",
    );
    manager.install_test_caller_grant(
        test_grant_key(921),
        1,
        test_service(),
        vec![1],
        11,
        conn.clone(),
    );
    let now = LocalDeadline::from_timeout(Duration::from_secs(1)).unwrap();
    let expired = LocalDeadline {
        kind: now.kind,
        deadline_ns: now.deadline_ns.saturating_sub(5_000_000_000),
    };
    assert_eq!(expired.is_expired(), Some(true));
    let deliver = DirectDeliver::TestHook(Box::new(|_, _| panic!("must not deliver")));
    let result = conn.submit_request(
        conn.submit.lock(),
        test_grant_key(921),
        1,
        1,
        None,
        Payload::from(b"stale".to_vec()),
        Instant::now() - Duration::from_secs(1),
        expired,
        true,
        None,
        deliver,
    );
    assert_eq!(result.unwrap_err().code, ErrorCode::Timeout);
    assert_eq!(conn.submit.lock().pending_deliveries.len(), 0);
    assert_eq!(conn.submit.lock().core.pending_bytes(), 0);

    let (rx_tx, rx_rx) = mpsc::channel();
    manager.pools.io.handle().unwrap().spawn(async move {
        let mut buf = [0u8; 8];
        let res = tokio::time::timeout(
            Duration::from_millis(60),
            tokio::io::AsyncReadExt::read(&mut peer, &mut buf),
        )
        .await;
        rx_tx.send(res).unwrap();
    });
    assert!(
        rx_rx.recv_timeout(Duration::from_secs(1)).unwrap().is_err(),
        "expired request wrote bytes to socket"
    );
}

#[test]
fn second_control_loss_during_reconnect_drops_grants() {
    let listener_path = std::env::temp_dir().join(format!(
        "sx-reconcile-race-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&listener_path);
    let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
        );
        let req = peer.read().unwrap();
        peer.write(&ServerMessage::Result {
            id: req.id,
            result: Ok(Reply::Accepted),
        });
        while peer.read().is_ok() {}
    });
    let cfg = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml"))
        .unwrap()
        .with_control_timeout(Duration::from_millis(200))
        .unwrap();
    let app = Application::connect_blocking(&listener_path, "app", cfg).unwrap();
    let _ = std::fs::remove_file(&listener_path);
    drop(server);

    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    let current = app.inner.client();
    app.inner
        .direct
        .on_control_disconnect(&DirectConnection::disconnected_err());
    app.inner.begin_reconnect(current.clone());
    let session = current.session();
    let caller = Session { id: 2, ..session };
    let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    let _enter = app.inner.pools.io.handle().unwrap().enter();
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(DirectGrant {
                channel: 1,
                key: test_grant_key(931),
                generation: 1,
                role: DirectRole::Provider,
                service: ServiceKey {
                    domain: "local".into(),
                    service_id: 0x1234,
                    instance_id: 1,
                    major: 1,
                },
                minor: 0,
                methods: vec![1],
                fire_and_forget: vec![],
                subscription: None,
                provider_resource: ControlResourceRef {
                    session,
                    handle: 11,
                },
                token_resource: ControlResourceRef {
                    session: caller,
                    handle: 12,
                },
                peer: DirectPeerRef {
                    session: caller,
                    application: "caller".into(),
                },
            }),
            endpoint: Some(Arc::new(socket.into())),
        },
    );
    assert_eq!(app.inner.direct.grant_count(), 1);
    assert_eq!(app.control_state(), ControlState::Reconciling);
    app.inner
        .connection_closed(&current, err(ErrorCode::Disconnected, "second disconnect"));
    assert_eq!(app.control_state(), ControlState::Offline);
    assert_eq!(app.inner.direct.grant_count(), 0);
}

#[test]
fn closed_route_returns_unsent_work_and_removes_route_before_reentry() {
    let session = Session {
        boot: 1,
        id: 1,
        generation: 1,
    };
    let manager = Arc::new(DirectManager::new("caller".into(), session, test_pools()));
    let (conn, peer, app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session { id: 2, ..session },
        "provider",
    );
    let key = test_grant_key(103);
    manager.install_test_caller_grant(key, 1, test_service(), vec![1], 100, conn.clone());
    let attempt = || {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let iface: someipx_config::ServiceContract = serde_json::from_value(serde_json::json!({
            "domain": "local",
            "service_id": test_service().service_id,
            "instance_id": test_service().instance_id,
            "major": test_service().major,
            "methods": [{ "id": 1, "transport": "tcp" }]
        }))
        .unwrap();
        manager.try_submit_call(
            &app,
            100,
            session,
            &Arc::new(CallbackTracker::default()),
            test_service(),
            &iface,
            1,
            Payload::from(b"unsent"),
            Duration::from_secs(1),
            0,
            MethodCompletion::Awaited(tx),
        )
    };
    // Mismatched route key -> RejectInactive (StaleHandle).
    manager.routes.write().get_mut(&(100, 1)).unwrap().key = test_grant_key(999);
    assert!(matches!(attempt(), Err(DirectMiss::Err(e)) if e.code == ErrorCode::StaleHandle));
    manager.routes.write().get_mut(&(100, 1)).unwrap().key = key;
    // Detached slot -> FallbackCentralized (NoRoute with unsent payload).
    conn.submit.lock().core.detach_grant(1);
    assert!(matches!(attempt(), Err(DirectMiss::NoRoute(p, _)) if p.as_slice() == b"unsent"));
    conn.submit.lock().core.install_grant(
        1,
        Some(DirectCallerSlot {
            key: to_proto_grant_key(key),
            token_handle: HandleId(100),
            methods: [1].into_iter().collect(),
            fire_and_forget: Default::default(),
            active: true,
            draining: false,
        }),
    );
    conn.closed.store(true, Ordering::Release);
    assert!(matches!(attempt(), Err(DirectMiss::NoRoute(p, _)) if p.as_slice() == b"unsent"));
    conn.closed.store(false, Ordering::Release);
    let (tx, rx) = mpsc::channel();
    let reentry = manager.clone();
    {
        let mut submit = conn.submit.lock();
        submit
            .insert_call(
                DIRECT_OP_BIT | 122,
                PendingDirectCall {
                    key,
                    generation: 1,
                    deadline: Instant::now() + Duration::from_secs(1),
                    deliver: DirectDeliver::TestHook(Box::new(move |_, result| {
                        assert!(result.is_err());
                        assert!(!reentry.route_status(100, 1));
                        assert_eq!(reentry.grant_count(), 0);
                        tx.send(()).unwrap();
                    })),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(DIRECT_OP_BIT | 122, 1);
    }
    conn.fail_all("test", DirectConnection::disconnected_err());
    conn.fail_all("test_again", DirectConnection::disconnected_err());
    rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(rx.try_recv().is_err());
    match peer.try_read(&mut [0; 1]) {
        Ok(n) => assert_eq!(n, 0),
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock),
    }
}

#[test]
fn shared_socket_reuses_connection_and_single_grant_detach_keeps_peer_grants_alive() {
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    let listener_path = std::env::temp_dir().join(format!(
        "sx-shared-sock-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&listener_path);
    let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
        );
        let req = peer.read().unwrap();
        peer.write(&ServerMessage::Result {
            id: req.id,
            result: Ok(Reply::Accepted),
        });
        while peer.read().is_ok() {}
    });
    let cfg = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml"))
        .unwrap()
        .with_control_timeout(Duration::from_millis(200))
        .unwrap();
    let app = Application::connect_blocking(&listener_path, "app", cfg).unwrap();
    let _ = std::fs::remove_file(&listener_path);
    let current = app.inner.client();
    let session = current.session();
    let provider = Session {
        id: session.id + 1,
        ..session
    };
    let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let make_grant = |id: u64, method: u16| DirectGrant {
        channel: 1,
        key: test_grant_key(id),
        generation: id,
        role: DirectRole::Caller,
        service: ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        },
        minor: 0,
        methods: vec![method],
        fire_and_forget: vec![],
        subscription: None,
        provider_resource: ControlResourceRef {
            session: provider,
            handle: 11,
        },
        token_resource: ControlResourceRef {
            session,
            handle: 42,
        },
        peer: DirectPeerRef {
            session: provider,
            application: "provider".into(),
        },
    };
    let _enter = app.inner.pools.io.handle().unwrap().enter();
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(make_grant(1, 1)),
            endpoint: Some(Arc::new(socket.into())),
        },
    );
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(make_grant(2, 2)),
            endpoint: None,
        },
    );
    assert_eq!(app.inner.direct.grant_count(), 2);
    assert!(app.inner.direct.route_status(42, 1));
    assert!(app.inner.direct.route_status(42, 2));
    let (conn1, conn2) = {
        let routes = app.inner.direct.routes.read();
        (routes[&(42, 1)].conn.clone(), routes[&(42, 2)].conn.clone())
    };
    assert!(Arc::ptr_eq(&conn1, &conn2));

    // Attach a pending call on grant 1 and a pending call on grant 2.
    let (tx1, rx1) = mpsc::channel();
    let (tx2, rx2) = mpsc::channel();
    {
        let mut submit = conn1.submit.lock();
        submit
            .insert_call(
                DIRECT_OP_BIT | 10,
                PendingDirectCall {
                    key: test_grant_key(1),
                    generation: 1,
                    deadline: Instant::now() + Duration::from_secs(5),
                    deliver: DirectDeliver::TestHook(Box::new(move |_, r| {
                        tx1.send(r).unwrap();
                    })),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(DIRECT_OP_BIT | 10, 1);
        submit
            .insert_call(
                DIRECT_OP_BIT | 20,
                PendingDirectCall {
                    key: test_grant_key(2),
                    generation: 2,
                    deadline: Instant::now() + Duration::from_secs(5),
                    deliver: DirectDeliver::TestHook(Box::new(move |_, r| {
                        tx2.send(r).unwrap();
                    })),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(DIRECT_OP_BIT | 20, 2);
    }

    // Revoking grant 1 removes only grant 1 and keeps the shared socket and grant 2 alive.
    app.inner.direct.handle_direct_revoke(
        test_grant_key(1),
        1,
        err(ErrorCode::Cancelled, "method 1 released"),
        false,
    );
    assert!(rx1.recv_timeout(Duration::from_secs(1)).unwrap().is_err());
    assert!(rx2.try_recv().is_err());
    assert!(!conn1.is_closed_for_test());
    assert!(!app.inner.direct.route_status(42, 1));
    assert!(app.inner.direct.route_status(42, 2));
    assert_eq!(app.inner.direct.grant_count(), 1);

    // Revoking grant 2 (last grant) closes the shared socket and fails grant 2's call.
    app.inner.direct.handle_direct_revoke(
        test_grant_key(2),
        2,
        err(ErrorCode::Cancelled, "method 2 released"),
        false,
    );
    assert!(rx2.recv_timeout(Duration::from_secs(1)).unwrap().is_err());
    assert!(conn1.is_closed_for_test());
    assert!(!app.inner.direct.route_status(42, 2));
    assert_eq!(app.inner.direct.grant_count(), 0);
    drop(peer);
    drop(app);
    let _ = server.join();
}

#[test]
fn detached_grants_survive_global_id_jumps_and_record_eviction() {
    use someipx_protocol::direct::{DETACHED_GRANTS_CAPACITY, DetachedGrants};
    let mut detached = DetachedGrants::default();
    detached.record(10);
    detached.record(10 + 10_000);
    assert!(detached.contains(10));
    assert!(detached.contains(10_010));
    assert!(!detached.maybe_evicted(10));

    for i in 1..=DETACHED_GRANTS_CAPACITY as u64 {
        detached.record(20_000 + i);
    }
    assert!(!detached.contains(10));
    assert!(detached.maybe_evicted(10));
    assert!(detached.contains(20_000 + DETACHED_GRANTS_CAPACITY as u64));
    assert!(!detached.maybe_evicted(20_000 + DETACHED_GRANTS_CAPACITY as u64));
}

#[test]
fn rejected_incremental_grant_records_generation_on_shared_socket() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    let listener_path = std::env::temp_dir().join(format!(
        "someipx-reject-inc-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&listener_path);
    let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
        );
        let req = peer.read().unwrap();
        peer.write(&ServerMessage::Result {
            id: req.id,
            result: Ok(Reply::Accepted),
        });
        while peer.read().is_ok() {}
    });
    let cfg = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml"))
        .unwrap()
        .with_control_timeout(Duration::from_millis(200))
        .unwrap();
    let app = Application::connect_blocking(&listener_path, "app", cfg).unwrap();
    let _ = std::fs::remove_file(&listener_path);
    let current = app.inner.client();
    let session = current.session();
    let provider = Session {
        id: session.id + 1,
        ..session
    };
    let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let make_grant = |id: u64, method: u16, token_session: Session| DirectGrant {
        channel: 77,
        key: test_grant_key(id),
        generation: id,
        role: DirectRole::Caller,
        service: ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        },
        minor: 0,
        methods: vec![method],
        fire_and_forget: vec![],
        subscription: None,
        provider_resource: ControlResourceRef {
            session: provider,
            handle: 11,
        },
        token_resource: ControlResourceRef {
            session: token_session,
            handle: 42,
        },
        peer: DirectPeerRef {
            session: provider,
            application: "provider".into(),
        },
    };
    let _enter = app.inner.pools.io.handle().unwrap().enter();
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(make_grant(1, 1, session)),
            endpoint: Some(Arc::new(socket.into())),
        },
    );
    let conn = app.inner.direct.routes.read()[&(42, 1)].conn.clone();
    let stale_session = Session {
        boot: 9,
        id: 9,
        generation: 9,
    };
    app.inner
        .direct
        .attach(&app.inner, make_grant(99, 2, stale_session), None);
    assert_eq!(
        conn.submit.lock().core.lookup_incoming(99),
        DirectIncomingLookup::Detached
    );
    assert!(!conn.is_closed_for_test());
    drop(peer);
    drop(app);
    let _ = server.join();
}
