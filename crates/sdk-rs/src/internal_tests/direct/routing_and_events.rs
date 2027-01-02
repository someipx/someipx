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
    conn.provider.as_deref().unwrap().lock().install_slot(
        key1,
        test_service(),
        &[1].into_iter().collect(),
    );
    let (other, _other_peer, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        conn.grant.peer.session,
        "caller-2",
    );
    other.provider.as_deref().unwrap().lock().install_slot(
        key2,
        test_service_2(),
        &[1].into_iter().collect(),
    );
    for (k, s, endpoint) in [
        (key1, test_service(), &conn),
        (key2, test_service_2(), &other),
    ] {
        manager.state.lock().grants.insert(
            k,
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
    assert!(manager.state.lock().grants.contains_key(&key2));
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
    conn.provider.as_deref().unwrap().lock().install_slot(
        test_grant_key(88),
        test_service(),
        &[1].into_iter().collect(),
    );
    let long_ld = local_deadline(Duration::from_secs(5));
    let short_ld = local_deadline(Duration::from_millis(40));
    conn.handle_request(
        false,
        &app,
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
    manager.install_test_caller_grant(test_grant_key(101), svc, vec![1], 55, conn1.clone());
    manager.install_test_caller_grant(test_grant_key(102), svc, vec![2], 55, conn2.clone());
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
        None,
        Payload::from(b"stale".to_vec()),
        Instant::now() - Duration::from_secs(1),
        expired,
        true,
        None,
        deliver,
    );
    assert_eq!(result.unwrap_err().error.code, ErrorCode::Timeout);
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
                key: test_grant_key(931),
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
    let (conn, _peer, app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session { id: 2, ..session },
        "provider",
    );
    let key = test_grant_key(103);
    manager.install_test_caller_grant(key, test_service(), vec![1], 100, conn.clone());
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
    // Mismatched route key -> FallbackCentralized (slot grant_key != route.key).
    manager.routes.write().get_mut(&(100, 1)).unwrap().key = test_grant_key(999);
    assert!(matches!(attempt(), Err(DirectMiss::NoRoute(p, _)) if p.as_slice() == b"unsent"));
    manager.routes.write().get_mut(&(100, 1)).unwrap().key = key;
    // Deactivated caller slot -> FallbackCentralized (NoRoute with unsent payload).
    conn.submit.lock().core.deactivate_caller_slot();
    assert!(matches!(attempt(), Err(DirectMiss::NoRoute(p, _)) if p.as_slice() == b"unsent"));
    // Re-install fresh active slot on a fresh connection to verify closed-connection fallback.
    let (conn, peer, _app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session { id: 2, ..session },
        "provider",
    );
    manager.install_test_caller_grant(key, test_service(), vec![1], 100, conn.clone());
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
        submit.core.mark_call_sent(DIRECT_OP_BIT | 122);
    }
    conn.fail_all("test", DirectConnection::disconnected_err());
    conn.fail_all("test_again", DirectConnection::disconnected_err());
    rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(rx.try_recv().is_err());
    match peer.try_read(&mut [0; 1]) {
        Ok(n) => assert_eq!(n, 0),
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock),
    }

    // Peer-closed socketpair before reader EOF/DirectDetach: a 0-byte idle write
    // hits EPIPE/ECONNRESET, detaches the dead connection, fails previously
    // in-flight calls with Disconnected (not raw Transport), and returns NoRoute
    // so non-E2E callers transparently fall back to the centralized lane.
    let (epipe_conn, epipe_peer, _epipe_app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session { id: 2, ..session },
        "provider",
    );
    manager.install_test_caller_grant(key, test_service(), vec![1], 100, epipe_conn.clone());
    let (inflight_tx, inflight_rx) = mpsc::channel();
    {
        let mut submit = epipe_conn.submit.lock();
        submit
            .insert_call(
                DIRECT_OP_BIT | 123,
                PendingDirectCall {
                    key,
                    deadline: Instant::now() + Duration::from_secs(1),
                    deliver: DirectDeliver::TestHook(Box::new(move |_, result| {
                        inflight_tx.send(result).unwrap();
                    })),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(DIRECT_OP_BIT | 123);
    }
    drop(epipe_peer);
    assert!(matches!(attempt(), Err(DirectMiss::NoRoute(p, _)) if p.as_slice() == b"unsent"));
    assert!(epipe_conn.closed.load(Ordering::Acquire));
    assert!(!manager.route_status(100, 1));
    assert_eq!(
        inflight_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap_err()
            .code,
        ErrorCode::Disconnected
    );
}

#[test]
fn direct_attach_without_fd_is_rejected_without_affecting_existing_1to1_grants() {
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    let listener_path = std::env::temp_dir().join(format!(
        "sx-reject-nofd-{}-{}.sock",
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
    let make_grant = |id: u64, methods: Vec<u16>| DirectGrant {
        key: test_grant_key(id),
        role: DirectRole::Caller,
        service: ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        },
        minor: 0,
        methods,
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
            grant: Box::new(make_grant(1, vec![1, 2])),
            endpoint: Some(Arc::new(socket.into())),
        },
    );
    assert_eq!(app.inner.direct.grant_count(), 1);
    assert!(app.inner.direct.route_status(42, 1));
    assert!(app.inner.direct.route_status(42, 2));
    let conn = app.inner.direct.routes.read()[&(42, 1)].conn.clone();

    // Descriptor-less DirectAttach is invalid in the 1:1 model and must be rejected.
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(make_grant(2, vec![3])),
            endpoint: None,
        },
    );
    assert_eq!(app.inner.direct.grant_count(), 1);
    assert!(!app.inner.direct.route_status(42, 3));
    assert!(!conn.is_closed_for_test());

    // Revoking the 1:1 grant closes its dedicated socket immediately.
    app.inner
        .direct
        .handle_direct_revoke(test_grant_key(1), err(ErrorCode::Cancelled, "revoked"));
    assert!(conn.is_closed_for_test());
    assert!(!app.inner.direct.route_status(42, 1));
    assert!(!app.inner.direct.route_status(42, 2));
    assert_eq!(app.inner.direct.grant_count(), 0);
    drop(peer);
    drop(app);
    let _ = server.join();
}

#[test]
fn direct_only_event_fanout_skips_publish_remaining_until_non_direct_joins() {
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::Read;

    let listener_path = std::env::temp_dir().join(format!(
        "sx-direct-fanout-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&listener_path);
    let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
    let (cmd_tx, cmd_rx) = mpsc::channel::<Command>();
    let server = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
        );
        loop {
            let req = match peer.read() {
                Ok(req) => req,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => break,
            };
            let reply = match &req.command {
                Command::RegisterEvent { .. } => Ok(Reply::Handle { handle: 55 }),
                _ => Ok(Reply::Accepted),
            };
            let _ = cmd_tx.send(req.command);
            if peer
                .try_write(&ServerMessage::Result {
                    id: req.id,
                    result: reply,
                })
                .is_err()
            {
                break;
            }
        }
    });
    let cfg = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml"))
        .unwrap()
        .with_control_timeout(Duration::from_millis(500))
        .unwrap();
    let app = Application::connect_blocking(&listener_path, "fanout-provider", cfg).unwrap();
    let _ = std::fs::remove_file(&listener_path);
    let current = app.inner.client();
    let session = current.session();
    let svc = test_service();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };

    // Attach one unidirectional Provider Event grant for event 32769.
    let (prov_sock, mut sub_sock) = std::os::unix::net::UnixStream::pair().unwrap();
    sub_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(DirectGrant {
                key: test_grant_key(601),
                role: DirectRole::Provider,
                service: svc_key.clone(),
                minor: 0,
                methods: vec![32769],
                fire_and_forget: vec![32769],
                subscription: Some(777),
                provider_resource: ControlResourceRef {
                    session,
                    handle: 10,
                },
                token_resource: ControlResourceRef {
                    session: Session { id: 2, ..session },
                    handle: 20,
                },
                peer: DirectPeerRef {
                    session: Session { id: 2, ..session },
                    application: "sub-direct".into(),
                },
            }),
            endpoint: Some(Arc::new(prov_sock.into())),
        },
    );
    // Drain initial startup commands (RequireServiceTokens + DirectAttachAck).
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match cmd_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Command::DirectAttachAck { key }) if key == test_grant_key(601) => break,
            Ok(_) => {}
            Err(_) => assert!(Instant::now() < deadline, "DirectAttachAck not sent"),
        }
    }

    // 1) Default (before DirectEventFanout { has_non_direct: false }): sends PublishRemaining.
    assert!(
        app.publish_direct(svc, 32769, None, &Payload::from(b"mixed-1".as_slice()), 55)
            .unwrap()
    );
    assert!(matches!(
        cmd_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
        Command::PublishRemaining { handle: 55, .. }
    ));

    // 2) Daemon confirms zero non-direct subscribers: skips PublishRemaining completely!
    app.inner.dispatch(
        &current.inner,
        Event::DirectEventFanout {
            service: svc_key.clone(),
            event: 32769,
            has_non_direct: false,
        },
    );
    assert!(
        app.publish_direct(
            svc,
            32769,
            None,
            &Payload::from(b"direct-only".as_slice()),
            55
        )
        .unwrap()
    );
    assert!(
        cmd_rx.recv_timeout(Duration::from_millis(80)).is_err(),
        "direct-only publish must NOT send Command::PublishRemaining to daemon"
    );

    // 3) Non-direct subscriber joins -> daemon flips has_non_direct = true -> resumes PublishRemaining!
    app.inner.dispatch(
        &current.inner,
        Event::DirectEventFanout {
            service: svc_key,
            event: 32769,
            has_non_direct: true,
        },
    );
    assert!(
        app.publish_direct(svc, 32769, None, &Payload::from(b"mixed-2".as_slice()), 55)
            .unwrap()
    );
    assert!(matches!(
        cmd_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
        Command::PublishRemaining { handle: 55, .. }
    ));

    // Verify all 3 direct event frames arrived on the subscriber socketpair.
    let mut payloads = Vec::new();
    for _ in 0..3 {
        let mut hdr = [0u8; 16];
        sub_sock.read_exact(&mut hdr).unwrap();
        let h = someipx_ipc::direct::decode_direct_header(&hdr, MAX_FRAME).unwrap();
        let mut body = vec![0u8; h.body_len];
        let mut pl = vec![0u8; h.payload_len];
        sub_sock.read_exact(&mut body).unwrap();
        sub_sock.read_exact(&mut pl).unwrap();
        payloads.push(pl);
    }
    assert_eq!(
        payloads,
        vec![
            b"mixed-1".to_vec(),
            b"direct-only".to_vec(),
            b"mixed-2".to_vec()
        ]
    );

    drop(sub_sock);
    drop(app);
    let _ = server.join();
}
