use super::*;

#[test]
fn observer_queries_at_application_capacity_do_not_allocate_a_session() {
    let r = Runtime::new(42);
    let apps: Vec<_> = (0..MAX_SESSIONS)
        .map(|i| app(&r, &format!("app-{i}")))
        .collect();
    let (tx, _rx) = sync_channel(1);
    assert_eq!(
        r.attach("diagnostics".into(), tx).unwrap_err().code,
        ErrorCode::ResourceExhausted
    );
    let Reply::Snapshot { value } = r.observer_snapshot(1).unwrap() else {
        panic!("snapshot")
    };
    assert_eq!(value["applications"], MAX_SESSIONS);
    for (session, _rx) in apps {
        r.disconnect(&session);
    }
    let Reply::Snapshot { value } = r.observer_snapshot(2).unwrap() else {
        panic!("snapshot")
    };
    for key in ["applications", "resources", "pending_calls"] {
        assert_eq!(value[key], 0, "{key}");
    }
}

#[test]
fn network_sessions_use_independent_quota_and_do_not_exhaust_local_apps() {
    let r = Runtime::new(77);
    let mut net_sessions = Vec::new();
    for i in 0..MAX_NETWORK_SESSIONS {
        let (tx, rx) = sync_channel(4);
        let session = r.attach_network(format!("network-async-{i}"), tx).unwrap();
        net_sessions.push((session, rx));
    }
    // Network quota is now full.
    let (extra_tx, _extra_rx) = sync_channel(4);
    assert_eq!(
        r.attach_network("network-overflow".into(), extra_tx)
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    // All MAX_SESSIONS local application slots must still be exclusively available.
    let local_apps: Vec<_> = (0..MAX_SESSIONS)
        .map(|i| app(&r, &format!("local-{i}")))
        .collect();
    let (local_overflow_tx, _local_overflow_rx) = sync_channel(4);
    assert_eq!(
        r.attach("local-overflow".into(), local_overflow_tx)
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    let Reply::Snapshot { value } = r.observer_snapshot(1).unwrap() else {
        panic!("expected snapshot");
    };
    assert_eq!(value["applications"], MAX_SESSIONS);
    assert_eq!(value["network_sessions"], MAX_NETWORK_SESSIONS);
    assert_eq!(
        value["capacity"]["sessions_total_including_internal"],
        MAX_SESSIONS
    );
    assert_eq!(
        value["capacity"]["network_sessions_limit"],
        MAX_NETWORK_SESSIONS
    );
    assert_eq!(
        value["truncated"]["network_sessions"],
        MAX_NETWORK_SESSIONS.saturating_sub(DIAGNOSTIC_OBJECTS)
    );
    for (session, _rx) in net_sessions {
        r.disconnect(&session);
    }
    for (session, _rx) in local_apps {
        r.disconnect(&session);
    }
    let Reply::Snapshot { value } = r.observer_snapshot(2).unwrap() else {
        panic!("expected snapshot");
    };
    assert_eq!(value["applications"], 0);
    assert_eq!(value["network_sessions"], 0);

    // Network ingress sessions can dispatch inbound calls to local providers without failing
    // RemoteProxy interest checks.
    let (provider, prx) = app(&r, "local-provider");
    let svc = service();
    invoke(
        &r,
        &provider,
        1,
        Command::Provide {
            service: svc.clone(),
        },
    );
    invoke(
        &r,
        &provider,
        2,
        Command::RegisterMethod {
            service: svc.clone(),
            method: 1,
        },
    );
    while prx.try_recv().is_ok() {}
    let (ntx, nrx) = sync_channel(8);
    let ingress = r.attach_network("network-async-call".into(), ntx).unwrap();
    r.handle_inbound(
        &ingress,
        Request {
            id: 1,
            session: Some(*ingress),
            command: Command::Call {
                service: svc.clone(),
                method: 1,
                payload: Payload::from(b"ping".as_slice()),
                timeout_ms: 1000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        },
        RequestOrigin::Network {
            transport: RequestTransport::Udp,
            peer: "127.0.0.1:40000".parse().unwrap(),
            client_id: 1,
            session_id: 1,
        },
        None,
    );
    let token = match prx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected Invocation, got {other:?}"),
    };
    invoke(
        &r,
        &provider,
        3,
        Command::Reply {
            token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: Payload::from(b"pong".as_slice()),
            wire_prefix: None,
            confirm: false,
            sdk_failure: None,
            timing: None,
        },
    );
    assert!(matches!(
        nrx.recv().unwrap(),
        ServerMessage::Result {
            id: 1,
            result: Ok(Reply::Response { payload, .. }),
        } if payload.as_slice() == b"pong"
    ));
}

#[test]
fn expire_deadline_heap_handles_out_of_order_deadlines_and_lazy_compaction() {
    let r = Runtime::new(88);
    let (provider, prx) = app(&r, "provider");
    let (caller, crx) = app(&r, "caller");
    let svc = service();
    invoke(
        &r,
        &provider,
        1,
        Command::Provide {
            service: svc.clone(),
        },
    );
    invoke(
        &r,
        &provider,
        2,
        Command::RegisterMethod {
            service: svc.clone(),
            method: 1,
        },
    );
    while prx.try_recv().is_ok() {}
    while crx.try_recv().is_ok() {}

    // Submit a long-lived call followed by a short-lived call.
    invoke(
        &r,
        &caller,
        1,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let long_token = match prx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("unexpected {other:?}"),
    };
    invoke(
        &r,
        &caller,
        2,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 50,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let short_token = match prx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("unexpected {other:?}"),
    };
    let short_deadline_mono = r.test_sole_shard().calls.get(short_token).unwrap().deadline;
    let long_deadline_mono = r.test_sole_shard().calls.get(long_token).unwrap().deadline;
    assert!(short_deadline_mono < long_deadline_mono);
    let short_deadline = r.global.origin + Duration::from_micros(short_deadline_mono.as_micros());
    let long_deadline = r.global.origin + Duration::from_micros(long_deadline_mono.as_micros());

    // Expiring just before short_deadline expires neither call.
    r.expire_at(short_deadline - Duration::from_millis(1));
    assert_eq!(r.test_sole_shard().calls.len(), 2);

    // Expiring at short_deadline expires only the shorter call despite later insertion order.
    r.expire_at(short_deadline);
    assert!(r.test_sole_shard().calls.get(short_token).is_none());
    assert!(r.test_sole_shard().calls.get(long_token).is_some());
    assert!(matches!(
        crx.recv().unwrap(),
        ServerMessage::Result {
            id: 2,
            result: Err(Error {
                code: ErrorCode::Timeout,
                ..
            })
        }
    ));

    // Churn 400 completed calls while the long call stays active to verify lazy compaction.
    for op in 3..403u64 {
        invoke(
            &r,
            &caller,
            op,
            Command::Call {
                service: svc.clone(),
                method: 1,
                payload: Payload::new(),
                timeout_ms: 5000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        );
        let tok = match prx.recv().unwrap() {
            ServerMessage::Event(Event::Invocation { token, .. }) => token,
            other => panic!("unexpected {other:?}"),
        };
        invoke(
            &r,
            &provider,
            op + 10,
            Command::Reply {
                token: tok,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: Payload::new(),
                wire_prefix: None,
                confirm: false,
                sdk_failure: None,
                timing: None,
            },
        );
        let _ = crx.recv().unwrap();
    }
    assert_eq!(r.test_sole_shard().calls.len(), 1);
    assert!(
        r.test_sole_shard().calls.deadline_heap_len() <= 256,
        "stale heap entries should compact: {}",
        r.test_sole_shard().calls.deadline_heap_len()
    );

    // Finally expire the long call and verify the deadline heap drains cleanly.
    r.expire_at(long_deadline);
    assert!(r.test_sole_shard().calls.is_empty());
    assert_eq!(r.test_sole_shard().calls.deadline_heap_len(), 0);
}

#[test]
fn snapshot_concurrency_bound_applies_to_app_sessions_and_tracks_service_counts() {
    let r = Runtime::new(99);
    let (provider, prx) = app(&r, "provider");
    let (consumer, crx) = app(&r, "consumer");
    let svc = service();
    invoke(
        &r,
        &provider,
        1,
        Command::Provide {
            service: svc.clone(),
        },
    );
    invoke(
        &r,
        &consumer,
        1,
        Command::Use {
            service: svc.clone(),
        },
    );
    while prx.try_recv().is_ok() {}
    while crx.try_recv().is_ok() {}

    // Oversized diagnostics are pre-truncated when set, not re-serialized per snapshot.
    let huge = "x".repeat(DIAGNOSTIC_BYTES + 1024);
    r.update_diagnostics(serde_json::json!({"blob": huge}));

    // Fill all APP_SNAPSHOT_SLOTS with unread app-session snapshots in flight.
    for op in 2..(2 + APP_SNAPSHOT_SLOTS as u64) {
        invoke(&r, &consumer, op, Command::Snapshot);
    }
    // Next app-session snapshot must be rejected as busy, while the reserved
    // observer snapshot pool remains isolated and still succeeds.
    let overflow_op = 2 + APP_SNAPSHOT_SLOTS as u64;
    invoke(&r, &consumer, overflow_op, Command::Snapshot);
    assert!(r.observer_snapshot(1).is_ok());

    // Drain the queued snapshots: the first APP_SNAPSHOT_SLOTS succeed and include accurate counts.
    for op in 2..(2 + APP_SNAPSHOT_SLOTS as u64) {
        let ServerMessage::Result { id, result } = crx.recv().unwrap() else {
            panic!("expected snapshot result");
        };
        assert_eq!(id, op);
        let Reply::Snapshot { value } = result.unwrap() else {
            panic!("expected Reply::Snapshot");
        };
        assert_eq!(value["diagnostics"]["truncated"], true);
        let services = value["objects"]["services"].as_array().unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0]["providers"], 1);
        assert_eq!(services[0]["uses"], 1);
    }
    // The overflow snapshot received ResourceExhausted.
    let ServerMessage::Result { id, result } = crx.recv().unwrap() else {
        panic!("expected overflow result");
    };
    assert_eq!(id, overflow_op);
    assert_eq!(result.unwrap_err().code, ErrorCode::ResourceExhausted);

    // Once queued snapshots are drained, permits are released and another app snapshot succeeds.
    let recovery_op = overflow_op + 1;
    invoke(&r, &consumer, recovery_op, Command::Snapshot);
    let ServerMessage::Result { id, result } = crx.recv().unwrap() else {
        panic!("expected recovery snapshot result");
    };
    assert_eq!(id, recovery_op);
    assert!(matches!(result.unwrap(), Reply::Snapshot { .. }));
}

#[test]
fn take_network_publications_drains_in_bounded_batches_and_notifies_backlog() {
    let r = Runtime::new(101);
    let (provider, prx) = app(&r, "provider");
    let svc = service();
    invoke(
        &r,
        &provider,
        1,
        Command::Provide {
            service: svc.clone(),
        },
    );
    let _ = prx.recv();
    let Reply::Handle { handle } = public_reply(
        &r,
        &provider,
        2,
        Command::RegisterEvent {
            service: svc.clone(),
            event: 0x8001,
        },
        &prx,
    ) else {
        panic!("expected Registered");
    };
    let wake = r.network_publication_wakeup("local");
    let total = NETWORK_PUBLICATION_BATCH + 5;
    for i in 0..total {
        invoke(
            &r,
            &provider,
            3 + i as u64,
            Command::Publish {
                handle,
                payload: Payload::from(vec![i as u8]),
                wire_prefix: None,
            },
        );
        let _ = prx.recv();
    }
    let (first_batch, has_more) = r.take_network_publications(
        "local",
        NETWORK_PUBLICATION_BATCH,
        NETWORK_PUBLICATION_BATCH_BYTES,
    );
    assert_eq!(first_batch.len(), NETWORK_PUBLICATION_BATCH);
    assert!(has_more);
    // Backlog remains, so a wakeup permit must have been signaled.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_millis(50), wake.notified())
            .await
            .expect("backlog wakeup must be signaled");
    });
    let (second_batch, has_more) = r.take_network_publications(
        "local",
        NETWORK_PUBLICATION_BATCH,
        NETWORK_PUBLICATION_BATCH_BYTES,
    );
    assert_eq!(second_batch.len(), 5);
    assert!(!has_more);
    assert!(
        r.take_network_publications(
            "local",
            NETWORK_PUBLICATION_BATCH,
            NETWORK_PUBLICATION_BATCH_BYTES,
        )
        .0
        .is_empty()
    );
}

#[test]
fn domain_pause_and_resume_isolate_sibling_domains_and_survive_interface_flaps() {
    let r = Runtime::new(1);
    let (ptx, _prx) = runtime_channel(16);
    let (ctx, _crx) = runtime_channel(16);
    let provider = r.attach("provider".into(), ptx).unwrap();
    let consumer = r.attach("consumer".into(), ctx).unwrap();
    let svc_a = ServiceKey {
        domain: "dom_a".into(),
        service_id: 0x2001,
        instance_id: 1,
        major: 1,
    };
    let svc_b = ServiceKey {
        domain: "dom_b".into(),
        service_id: 0x2002,
        instance_id: 1,
        major: 1,
    };
    for (op, svc) in [(1, &svc_a), (2, &svc_b)] {
        invoke(
            &r,
            &provider,
            op * 10,
            Command::RegisterMethod {
                service: svc.clone(),
                method: 1,
            },
        );
        invoke(
            &r,
            &provider,
            op * 10 + 1,
            Command::Provide {
                service: svc.clone(),
            },
        );
        invoke(
            &r,
            &consumer,
            op * 10,
            Command::Use {
                service: svc.clone(),
            },
        );
    }
    assert!(r.ready(&svc_a));
    assert!(r.ready(&svc_b));

    let mut pause_rx = r.domain_pause_changes_for_shard(r.shard_for_domain("dom_a"));
    assert!(r.pause_domain("dom_a"));
    assert!(!r.pause_domain("dom_a")); // idempotent
    assert!(pause_rx.has_changed().unwrap());
    pause_rx.borrow_and_update();

    assert!(r.is_domain_paused("dom_a"));
    assert!(!r.is_domain_paused("dom_b"));
    assert!(!r.ready(&svc_a));
    assert!(r.ready(&svc_b));

    let snap = r.snapshot();
    assert_eq!(
        snap["objects"]["paused_domains"],
        serde_json::json!(["dom_a"])
    );

    // Interface flap while paused must NOT prematurely restore dom_a.
    r.set_domain_online("dom_a", false);
    r.set_domain_online("dom_a", true);
    assert!(r.is_domain_paused("dom_a"));
    assert!(!r.ready(&svc_a));
    assert!(r.ready(&svc_b));

    // Resuming while physically offline keeps dom_a unavailable until online arrives.
    r.set_domain_online("dom_a", false);
    assert!(r.resume_domain("dom_a").0);
    assert!(!r.is_domain_paused("dom_a"));
    assert!(!r.ready(&svc_a));
    r.set_domain_online("dom_a", true);
    assert!(r.ready(&svc_a));
    assert!(r.ready(&svc_b));
}

#[test]
fn attached_app_session_cannot_run_admin_commands_and_authorize_admin_passes_peer_identity() {
    struct DenyAdmin(std::sync::Arc<parking_lot::Mutex<Option<u32>>>);
    impl Authorizer for DenyAdmin {
        fn authorize(
            &self,
            command: &Command,
            context: &AuthorizationContext<'_>,
        ) -> Result<(), Error> {
            if matches!(
                command,
                Command::PauseDomain { .. } | Command::ReloadSecurity
            ) {
                *self.0.lock() = context.peer_identity.map(|p| p.uid);
                return Err(Error::new(ErrorCode::NotOwner, "policy denied admin"));
            }
            Ok(())
        }
    }
    let seen_uid = std::sync::Arc::new(parking_lot::Mutex::new(None));
    let r = Runtime::new(1);
    r.set_authorizer(Box::new(DenyAdmin(seen_uid.clone())));
    let (tx, mut rx) = runtime_channel(8);
    let app = r.attach("app".into(), tx).unwrap();
    for (id, cmd) in [
        (1, Command::ReloadSecurity),
        (
            2,
            Command::PauseDomain {
                domain: "local".into(),
            },
        ),
        (
            3,
            Command::ResumeDomain {
                domain: "local".into(),
            },
        ),
    ] {
        invoke(&r, &app, id, cmd);
        let ServerMessage::Result {
            result: Err(err), ..
        } = rx.try_recv().unwrap()
        else {
            panic!("expected NotOwner for admin command {id}");
        };
        assert_eq!(err.code, ErrorCode::NotOwner);
    }

    let peer = someipx_ipc::local_auth::PeerIdentity {
        uid: 4242,
        gid: 4242,
        pid: Some(99),
        instance_token: None,
    };
    let err = r
        .authorize_admin(
            7,
            &Command::PauseDomain {
                domain: "dom_a".into(),
            },
            &peer,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotOwner);
    assert_eq!(*seen_uid.lock(), Some(4242));
}
