#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn event_path_reports_all_unavailable_reasons_and_direct_centralized_transitions() {
    use super::super::super::{ServiceToken, Token};
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{
        Application, Config, ControlState, EventPathStatus, EventRoute, UnavailableReason,
    };
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey, SubscriptionState};

    let spawn_mock_app = |tag: &str, session_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "someipx-evpath-{tag}-{}-{}.sock",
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
                    id: session_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                let reply = match req.command {
                    Command::RequireServiceTokens | Command::Release { .. } => Ok(Reply::Accepted),
                    Command::SubscribeWithToken { .. } => Ok(Reply::Handle { handle: 500 }),
                    _ => Ok(Reply::Accepted),
                };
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
            .with_control_timeout(Duration::from_millis(300))
            .unwrap();
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    let (app, server) = spawn_mock_app("evpath-a", 1);
    let (other_app, other_server) = spawn_mock_app("evpath-b", 2);
    let current = app.inner.client();
    let session = current.session();
    let svc = test_service();
    let make_token = |owner: u64, local_id: u64, handle: u64| {
        ServiceToken(Arc::new(Token {
            callbacks: Arc::new(super::super::super::CallbackTracker::default()),
            watched: false,
            owner,
            local_id,
            session,
            handle,
            service: svc,
            interface: svc,
            alive: std::sync::atomic::AtomicBool::new(true),
            daemon_released: std::sync::atomic::AtomicBool::new(false),
        }))
    };

    let tok = make_token(app.inner.identity, 77, 42);
    app.inner.book.lock().tokens.insert(77, tok.clone());
    let foreign_tok = make_token(other_app.inner.identity, 88, 43);

    // 1. Foreign token owner.
    assert_eq!(
        app.event_path(&foreign_tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::WrongTokenOwner,
        }
    );

    // 2. Invalid/reserved event IDs.
    for invalid in [0u16, 1, 32766, 32767, 32768, 65535] {
        assert_eq!(
            app.event_path(&tok, invalid),
            EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::InvalidEvent,
            },
            "invalid event {invalid}"
        );
    }

    // 3. Valid event ID before subscribe -> NotSubscribed.
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::NotSubscribed,
        }
    );

    // 4. Subscribe -> handle created (500), initially PendingAck -> SubscriptionInactive.
    let _sub = app.subscribe(&tok, 32769, |_| {}, |_| {}).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while app.inner.book.lock().event_subscriptions.get(&(77, 32769)) != Some(&500) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::SubscriptionInactive,
        }
    );

    // 5. Transition subscription to Active -> Centralized.
    app.inner.dispatch(
        &current.inner,
        Event::Subscription {
            handle: 500,
            state: SubscriptionState::Active,
        },
    );
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Centralized,
            reason: UnavailableReason::None,
        }
    );

    // 6. Attach caller direct event grant -> DirectOnline.
    let provider_session = Session {
        id: session.id + 10,
        ..session
    };
    let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let event_grant = DirectGrant {
        key: test_grant_key(91),
        role: DirectRole::Caller,
        service: ServiceKey {
            domain: "local".into(),
            service_id: svc.service_id,
            instance_id: svc.instance_id,
            major: svc.major,
        },
        minor: 0,
        methods: vec![32769],
        fire_and_forget: vec![],
        subscription: Some(500),
        provider_resource: ControlResourceRef {
            session: provider_session,
            handle: 11,
        },
        token_resource: ControlResourceRef {
            session,
            handle: 42,
        },
        peer: DirectPeerRef {
            session: provider_session,
            application: "provider".into(),
        },
    };
    {
        let _enter = app.inner.pools.io.handle().unwrap().enter();
        app.inner.dispatch(
            &current.inner,
            Event::DirectAttach {
                grant: Box::new(event_grant),
                endpoint: Some(Arc::new(socket.into())),
            },
        );
    }
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::DirectOnline,
            reason: UnavailableReason::None,
        }
    );

    // 7. Control reconciling / offline states report distinct unavailable reasons.
    app.inner
        .control
        .store(ControlState::Reconciling as u8, Ordering::Release);
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::ControlReconciling,
        }
    );
    app.inner
        .control
        .store(ControlState::Offline as u8, Ordering::Release);
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::ControlOffline,
        }
    );
    app.inner
        .control
        .store(ControlState::Online as u8, Ordering::Release);
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::DirectOnline,
            reason: UnavailableReason::None,
        }
    );

    // 8. Revoking direct event grant falls back cleanly to Centralized while Active.
    app.inner.direct.handle_direct_revoke(
        test_grant_key(91),
        err(ErrorCode::Cancelled, "direct policy revoked"),
    );
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Centralized,
            reason: UnavailableReason::None,
        }
    );

    // 9. Unsubscribe immediately transitions back to NotSubscribed.
    app.unsubscribe(&tok, 32769).unwrap();
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::NotSubscribed,
        }
    );

    // 10. Released token -> TokenReleased; closed app -> AppClosed.
    tok.0.alive.store(false, Ordering::Release);
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::TokenReleased,
        }
    );
    app.shutdown_blocking().unwrap();
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::AppClosed,
        }
    );

    other_app.shutdown_blocking().unwrap();
    drop(peer);
    let _ = server.join();
    let _ = other_server.join();
}

#[test]
fn queued_fire_and_forget_survives_peer_eof_but_aborts_on_authority_revocation() {
    let manager = Arc::new(DirectManager::new(
        "provider".into(),
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        test_pools(),
    ));
    let (conn_eof, _peer_eof, app) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        "caller-eof",
    );
    let (conn_revoked, _peer_revoked, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 3,
            generation: 1,
        },
        "caller-revoked",
    );

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let rr_hits = Arc::new(AtomicUsize::new(0));
    let rr_hits_clone = rr_hits.clone();
    let rr_handler: RequestHandler = Arc::new(move |req, resp| {
        if rr_hits_clone.fetch_add(1, Ordering::AcqRel) == 0 {
            entered_tx.send(()).unwrap();
            let _ = release_rx.lock().recv_timeout(Duration::from_secs(2));
        }
        resp.submit(MethodResponse::response(ReturnCode::Ok, req.payload));
    });

    let (ff_tx, ff_rx) = mpsc::channel();
    let ff_handler: RequestHandler = Arc::new(move |req, _resp| {
        let _ = ff_tx.send(req.payload.as_slice().to_vec());
    });

    {
        let mut book = app.book.lock();
        book.open_local_offer(test_service());
        book.requests.insert((test_service(), 1), (1, rr_handler));
        book.requests.insert((test_service(), 4), (1, ff_handler));
    }
    conn_eof.provider.as_deref().unwrap().lock().install_slot(
        test_grant_key(301),
        test_service(),
        &[1, 4].into_iter().collect(),
    );
    conn_revoked
        .provider
        .as_deref()
        .unwrap()
        .lock()
        .install_slot(
            test_grant_key(302),
            test_service(),
            &[4].into_iter().collect(),
        );

    let ld = local_deadline(Duration::from_secs(5));
    // Hold the single business worker inside the first RR invocation.
    conn_eof.handle_request(
        false,
        &app,
        DIRECT_OP_BIT | 1,
        1,
        ld,
        None,
        Payload::new(),
        None,
        0,
    );
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Queue an FF and an RR on conn_eof, then simulate peer socket EOF before worker runs them.
    conn_eof.handle_request(
        true,
        &app,
        DIRECT_OP_BIT | 2,
        4,
        ld,
        None,
        Payload::from(b"ff-before-eof".to_vec()),
        None,
        13,
    );
    conn_eof.handle_request(
        false,
        &app,
        DIRECT_OP_BIT | 3,
        1,
        ld,
        None,
        Payload::new(),
        None,
        0,
    );
    conn_eof.fail_all("read_error", DirectConnection::disconnected_err());

    // Queue an FF on conn_revoked, then simulate hard policy revocation before worker runs it.
    conn_revoked.handle_request(
        true,
        &app,
        DIRECT_OP_BIT | 4,
        4,
        ld,
        None,
        Payload::from(b"ff-revoked".to_vec()),
        None,
        10,
    );
    conn_revoked.fail_all(
        "daemon_detach",
        err(ErrorCode::Cancelled, "policy tightened"),
    );

    release_tx.send(()).unwrap();
    assert_eq!(
        ff_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        b"ff-before-eof"
    );
    assert!(
        ff_rx.recv_timeout(Duration::from_millis(80)).is_err(),
        "hard-revoked FF must not execute"
    );
    assert_eq!(
        rr_hits.load(Ordering::Acquire),
        1,
        "queued RR after peer EOF must not execute"
    );
}

#[test]
fn caller_detach_drains_in_flight_fire_and_forget_while_policy_revoke_aborts() {
    use someipx_ipc::direct::{DirectMessage, FLAG_ONE_WAY, encode_direct_frame};
    use someipx_ipc::{ControlResourceRef, DirectGrant, DirectPeerRef, ServiceKey};
    use std::io::Write;

    let run_case = |reason: Error| -> Option<Vec<u8>> {
        let manager = Arc::new(DirectManager::new(
            "provider".into(),
            Session {
                boot: 1,
                id: 2,
                generation: 1,
            },
            test_pools(),
        ));
        let (dummy, b, app) = make_pair_on_reactor(
            &manager,
            DirectRole::Provider,
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
            "caller",
        );
        drop(b);
        dummy.fail_all("test_replaced", DirectConnection::disconnected_err());

        let (ff_tx, ff_rx) = mpsc::channel();
        let ff_handler: RequestHandler = Arc::new(move |req, _resp| {
            let _ = ff_tx.send(req.payload.as_slice().to_vec());
        });
        {
            let mut book = app.book.lock();
            book.open_local_offer(test_service());
            book.requests.insert((test_service(), 4), (1, ff_handler));
        }

        let (provider_sock, mut caller_sock) = std::os::unix::net::UnixStream::pair().unwrap();
        let key = test_grant_key(401);
        let grant = DirectGrant {
            key,
            role: DirectRole::Provider,
            service: ServiceKey {
                domain: "local".into(),
                service_id: 0x1234,
                instance_id: 1,
                major: 1,
            },
            minor: 0,
            methods: vec![4],
            fire_and_forget: vec![4],
            subscription: None,
            provider_resource: ControlResourceRef {
                session: app.client().session(),
                handle: 11,
            },
            token_resource: ControlResourceRef {
                session: Session {
                    boot: 1,
                    id: 1,
                    generation: 1,
                },
                handle: 22,
            },
            peer: DirectPeerRef {
                session: Session {
                    boot: 1,
                    id: 1,
                    generation: 1,
                },
                application: "caller".into(),
            },
        };
        let mut manager_state = manager.state.lock();
        manager_state.owner_boot = app.client().session().boot;
        manager_state.owner_session = app.client().session().id;
        manager_state.owner_generation = app.client().session().generation;
        drop(manager_state);

        manager.attach(&app, grant, Some(Arc::new(provider_sock.into())));
        assert_eq!(manager.grant_count(), 1);

        // Deliver DirectDetach on control plane BEFORE the reader sees the FF frame + EOF.
        let is_caller_release = reason.code == ErrorCode::StaleHandle;
        manager.handle_direct_revoke(key, reason);
        if is_caller_release {
            // Kept in `grants` while draining until EOF so hard revocation can still abort it.
            assert_eq!(manager.grant_count(), 1);
        } else {
            assert_eq!(manager.grant_count(), 0);
        }

        let frame_msg = DirectMessage::Request {
            operation_id: DIRECT_OP_BIT | 9,
            method: 4,
            flags: FLAG_ONE_WAY,
            deadline: local_deadline(Duration::from_secs(5)),
            wire_prefix: None,
            payload: Payload::from(b"overtaken-ff".to_vec()),
        };
        let (head, _) = encode_direct_frame(&frame_msg, MAX_FRAME).unwrap();
        let _ = caller_sock.write_all(head.as_slice());
        let _ = caller_sock.write_all(b"overtaken-ff");
        drop(caller_sock);

        let out = ff_rx.recv_timeout(Duration::from_millis(250)).ok();
        let end = Instant::now() + Duration::from_secs(1);
        while manager.grant_count() != 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(manager.grant_count(), 0);
        out
    };

    assert_eq!(
        run_case(err(ErrorCode::StaleHandle, "service released")).as_deref(),
        Some(b"overtaken-ff".as_slice())
    );
    assert_eq!(run_case(err(ErrorCode::Cancelled, "policy revoked")), None);
}

#[test]
fn publish_local_ignores_broken_pipe_on_departing_subscriber_and_detaches() {
    use someipx_ipc::{ControlResourceRef, DirectGrant, DirectPeerRef, ServiceKey};

    let manager = Arc::new(DirectManager::new(
        "provider".into(),
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        test_pools(),
    ));
    let make_grant = |grant_id: u64, peer_id: u64, sub_handle: u64| DirectGrant {
        key: test_grant_key(grant_id),
        role: DirectRole::Provider,
        service: ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        },
        minor: 0,
        methods: vec![0x8001],
        fire_and_forget: vec![0x8001],
        subscription: Some(sub_handle),
        provider_resource: ControlResourceRef {
            session: Session {
                boot: 1,
                id: 2,
                generation: 1,
            },
            handle: 11,
        },
        token_resource: ControlResourceRef {
            session: Session {
                boot: 1,
                id: peer_id,
                generation: 1,
            },
            handle: 22,
        },
        peer: DirectPeerRef {
            session: Session {
                boot: 1,
                id: peer_id,
                generation: 1,
            },
            application: format!("sub-{peer_id}"),
        },
    };

    let grant_dead = make_grant(501, 10, 701);
    let grant_live = make_grant(502, 11, 702);
    // `make_pair_with_grant_on_reactor` spawns only the writer task (no EOF watcher),
    // so dropping `dead_peer` guarantees the very next synchronous write inside
    // `publish_local` observes `EPIPE` (`ErrorCode::Transport`).
    let (conn_dead, dead_peer, _app_dead) =
        make_pair_with_grant_on_reactor(&manager, grant_dead.clone());
    let (conn_live, mut live_peer, _app_live) =
        make_pair_with_grant_on_reactor(&manager, grant_live.clone());
    conn_dead
        .submit
        .lock()
        .core
        .install_grant(to_proto_grant_key(grant_dead.key), None);
    conn_live
        .submit
        .lock()
        .core
        .install_grant(to_proto_grant_key(grant_live.key), None);
    {
        let mut st = manager.state.lock();
        st.daemon_online = true;
        st.grants.insert(
            grant_dead.key,
            GrantRecord {
                subscription: Some(701),
                role: DirectRole::Provider,
                service: test_service(),
                methods: [0x8001].into_iter().collect(),
                token_handle: 22,
                conn: conn_dead.clone(),
            },
        );
        st.grants.insert(
            grant_live.key,
            GrantRecord {
                subscription: Some(702),
                role: DirectRole::Provider,
                service: test_service(),
                methods: [0x8001].into_iter().collect(),
                token_handle: 22,
                conn: conn_live.clone(),
            },
        );
    }

    // Even if direct-only mode is active, EPIPE on a departing subscriber must
    // set `skip_remaining = false` so centralized fallback can still deliver if
    // the peer only closed direct while staying subscribed.
    manager.handle_event_fanout(test_service(), 0x8001, false);
    drop(dead_peer);
    let (delivered, skip_remaining, failure) = manager
        .publish_local(
            test_service(),
            0x8001,
            None,
            &Payload::from(b"fanout-payload".as_slice()),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(delivered, vec![702]);
    assert!(
        !skip_remaining,
        "partial direct delivery after EPIPE must not skip PublishRemaining"
    );
    assert!(
        failure.is_none(),
        "unexpected publish_local failure: {failure:?}"
    );
    assert!(conn_dead.closed.load(Ordering::Acquire));

    // Next publish with only `conn_live` healthy and `has_non_direct == false`
    // MUST set `skip_remaining = true`!
    let (delivered2, skip_remaining2, failure2) = manager
        .publish_local(
            test_service(),
            0x8001,
            None,
            &Payload::from(b"direct-only-payload".as_slice()),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(delivered2, vec![702]);
    assert!(skip_remaining2);
    assert!(failure2.is_none());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let msg = rt
        .block_on(read_direct_frame_test(&mut live_peer, MAX_FRAME))
        .unwrap();
    match msg {
        someipx_ipc::direct::DirectMessage::Request {
            method, payload, ..
        } => {
            assert_eq!(method, 0x8001);
            assert_eq!(payload.as_slice(), b"fanout-payload");
        }
        other => panic!("expected direct event frame, got {other:?}"),
    }
    let msg2 = rt
        .block_on(read_direct_frame_test(&mut live_peer, MAX_FRAME))
        .unwrap();
    match msg2 {
        someipx_ipc::direct::DirectMessage::Request {
            method, payload, ..
        } => {
            assert_eq!(method, 0x8001);
            assert_eq!(payload.as_slice(), b"direct-only-payload");
        }
        other => panic!("expected second direct event frame, got {other:?}"),
    }

    // Also verify when ONLY a departing subscriber was registered: `delivered`
    // is empty and `failure` is `None` so `publish_direct` returns `Ok(false)`
    // and falls through to full centralized `Command::Publish`.
    drop(live_peer);
    let (delivered_after, skip_after, failure_after) = manager
        .publish_local(
            test_service(),
            0x8001,
            None,
            &Payload::from(b"central-fallback".as_slice()),
            Duration::from_secs(1),
        )
        .unwrap();
    assert!(delivered_after.is_empty());
    assert!(!skip_after);
    assert!(failure_after.is_none());
}
