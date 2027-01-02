#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn shared_channel_100_round_soft_drain_retires_provider_slots_and_preserves_siblings() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-drain100-{tag}-{}-{}.sock",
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
                    id: sess_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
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
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    let (caller_app, caller_srv) = spawn_app("caller-100", 1);
    let (prov_app, prov_srv) = spawn_app("prov-100", 2);
    let caller_sess = caller_app.inner.client().session();
    let prov_sess = prov_app.inner.client().session();
    let svc = test_service();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };

    // Register RR (method 1) and FF (method 2) handlers + offer on provider.
    let rr_count = Arc::new(AtomicUsize::new(0));
    let rr_count_c = rr_count.clone();
    let ff_count = Arc::new(AtomicUsize::new(0));
    let ff_count_c = ff_count.clone();
    {
        let mut book = prov_app.inner.book.lock();
        book.open_local_offer(svc);
        book.requests.insert(
            (svc, 1),
            (
                10,
                Arc::new(move |req, mut resp| {
                    rr_count_c.fetch_add(1, Ordering::AcqRel);
                    let _ = resp
                        .respond_blocking(MethodResponse::response(ReturnCode::Ok, req.payload));
                }),
            ),
        );
        book.requests.insert(
            (svc, 2),
            (
                11,
                Arc::new(move |_req, _resp| {
                    ff_count_c.fetch_add(1, Ordering::AcqRel);
                }),
            ),
        );
    }

    let (caller_fd, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
    let make_grant =
        |generation: u64, role: DirectRole, methods: Vec<u16>, ff: Vec<u16>, sub: Option<u64>| {
            DirectGrant {
                key: test_grant_key(generation),
                generation,
                channel: 1,
                role,
                service: svc_key.clone(),
                minor: 0,
                methods,
                fire_and_forget: ff,
                subscription: sub,
                provider_resource: ControlResourceRef {
                    session: prov_sess,
                    handle: 10,
                },
                token_resource: ControlResourceRef {
                    session: caller_sess,
                    handle: 42,
                },
                peer: DirectPeerRef {
                    application: if role == DirectRole::Caller {
                        "prov-100".into()
                    } else {
                        "caller-100".into()
                    },
                    session: if role == DirectRole::Caller {
                        prov_sess
                    } else {
                        caller_sess
                    },
                },
            }
        };

    // Register active sibling Event subscription handler on caller so all 100
    // direct event publications are delivered end-to-end across soft-drain rounds.
    let evt_count = Arc::new(AtomicUsize::new(0));
    let evt_count_c = evt_count.clone();
    {
        use super::super::super::{ServiceToken, Token};
        let tok = ServiceToken(Arc::new(Token {
            callbacks: Arc::new(CallbackTracker::default()),
            watched: false,
            owner: caller_app.inner.identity,
            local_id: 77,
            session: caller_sess,
            handle: 42,
            service: svc,
            interface: svc,
            alive: AtomicBool::new(true),
            daemon_released: AtomicBool::new(false),
        }));
        let mut book = caller_app.inner.book.lock();
        book.tokens.insert(77, tok);
        book.event_subscriptions.insert((77, 0x8001), 500);
        book.subscriptions
            .insert(500, (77, someipx_ipc::SubscriptionState::Active));
        book.events.insert(
            (77, 0x8001),
            Arc::new(move |_ev| {
                evt_count_c.fetch_add(1, Ordering::AcqRel);
            }),
        );
    }

    // Establish persistent sibling Event grant (gen 1) on the shared socketpair.
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(1, DirectRole::Caller, vec![0x8001], vec![], Some(500)),
        Some(Arc::new(caller_fd.into())),
    );
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(1, DirectRole::Provider, vec![0x8001], vec![], Some(500)),
        Some(Arc::new(prov_fd.into())),
    );

    let prov_conn = prov_app
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();
    let caller_conn = caller_app
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();
    let iface = caller_app.inner.interfaces.values().next().unwrap();

    for round in 0..100u64 {
        let generation = 2 + round;
        let is_ff_round = round % 3 == 1;
        let is_rr_round = round % 3 == 2;
        let methods = if is_ff_round { vec![2] } else { vec![1] };
        let ff = if is_ff_round { vec![2] } else { vec![] };

        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(
                generation,
                DirectRole::Provider,
                methods.clone(),
                ff.clone(),
                None,
            ),
            None,
        );
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(generation, DirectRole::Caller, methods, ff, None),
            None,
        );

        let mut rr_rx = None;
        if is_rr_round {
            let (tx, rx) = tokio::sync::oneshot::channel();
            caller_app
                .inner
                .direct
                .try_submit_call(
                    &caller_app.inner,
                    42,
                    caller_sess,
                    &Arc::new(CallbackTracker::default()),
                    svc,
                    iface,
                    1,
                    Payload::from(b"rr-drain".to_vec()),
                    Duration::from_secs(2),
                    round,
                    MethodCompletion::Awaited(tx),
                )
                .ok()
                .unwrap();
            rr_rx = Some(rx);
        } else if is_ff_round {
            let (tx, rx) = tokio::sync::oneshot::channel();
            caller_app
                .inner
                .direct
                .try_submit_call(
                    &caller_app.inner,
                    42,
                    caller_sess,
                    &Arc::new(CallbackTracker::default()),
                    svc,
                    iface,
                    2,
                    Payload::from(b"ff-drain".to_vec()),
                    Duration::from_secs(2),
                    round,
                    MethodCompletion::Awaited(tx),
                )
                .ok()
                .unwrap();
            let _ = rx.blocking_recv().unwrap();
        }

        // Publish an Event on the sibling grant during every round.
        let (delivered, failure) = prov_app
            .inner
            .direct
            .publish_local(
                svc,
                0x8001,
                None,
                &Payload::from(b"evt".to_vec()),
                Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(delivered, vec![500]);
        assert!(failure.is_none());

        // Trigger diagnostic soft-drain on BOTH provider and caller.
        let detach = Event::DirectDetach {
            key: test_grant_key(generation),
            generation,
            reason: err(ErrorCode::Cancelled, "trace drain").to_ipc(),
            drain: true,
        };
        prov_app
            .inner
            .dispatch(&prov_app.inner.client().inner, detach.clone());
        caller_app
            .inner
            .dispatch(&caller_app.inner.client().inner, detach);

        if let Some(rx) = rr_rx {
            let outcome = rx.blocking_recv().unwrap().result.outcome;
            assert!(matches!(
                outcome,
                RequestOutcome::Response(r) if r.payload.as_slice() == b"rr-drain"
            ));
        }

        // Wait for in-band GrantDrained to retire provider slot and return to exact baseline.
        let wait_end = Instant::now() + Duration::from_secs(2);
        loop {
            let p_state = prov_app.inner.direct.state.lock();
            let p_grants = p_state.grants.len();
            let p_draining = p_state.draining.len();
            drop(p_state);
            let p_held = prov_conn.submit.lock().grants.len();
            let p_prov = prov_conn.provider.lock();
            let p_slots = p_prov.slot_resources.len();
            let p_gates = p_prov.retained_authority_gates.len();
            drop(p_prov);
            let c_state = caller_app.inner.direct.state.lock();
            let c_grants = c_state.grants.len();
            let c_draining = c_state.draining.len();
            drop(c_state);
            if (
                p_grants, p_draining, p_held, p_slots, p_gates, c_grants, c_draining,
            ) == (1, 0, 1, 1, 0, 1, 0)
            {
                break;
            }
            assert!(
                Instant::now() < wait_end,
                "round {round} leaked state: prov=({p_grants},{p_draining},{p_held},{p_slots},{p_gates}) caller=({c_grants},{c_draining})"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!prov_conn.is_closed_for_test());
        assert!(!caller_conn.is_closed_for_test());
    }

    assert!(rr_count.load(Ordering::Acquire) >= 33);
    assert!(ff_count.load(Ordering::Acquire) >= 33);
    let wait_evt = Instant::now() + Duration::from_secs(2);
    while evt_count.load(Ordering::Acquire) < 100 {
        assert!(
            Instant::now() < wait_evt,
            "expected 100 sibling events, got {}",
            evt_count.load(Ordering::Acquire)
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(caller_app);
    drop(prov_app);
    let _ = caller_srv.join();
    let _ = prov_srv.join();
}

#[test]
fn shared_channel_1000_round_token_churn_and_ff_gate_reclamation() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-churn1k-{tag}-{}-{}.sock",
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
                    id: sess_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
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
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    let (caller_app, caller_srv) = spawn_app("caller-1k", 1);
    let (prov_app, prov_srv) = spawn_app("prov-1k", 2);
    let caller_sess = caller_app.inner.client().session();
    let prov_sess = prov_app.inner.client().session();
    let svc = test_service();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };

    let (ff_entered_tx, ff_entered_rx) = mpsc::channel();
    let (ff_release_tx, ff_release_rx) = mpsc::channel();
    let ff_release_rx = Arc::new(Mutex::new(ff_release_rx));
    let ff_mode = Arc::new(AtomicUsize::new(0)); // 0=fast, 1=block-on-channel
    let ff_hits = Arc::new(AtomicUsize::new(0));
    let ff_mode_c = ff_mode.clone();
    let ff_hits_c = ff_hits.clone();
    {
        let mut book = prov_app.inner.book.lock();
        book.open_local_offer(svc);
        book.requests.insert(
            (svc, 2),
            (
                11,
                Arc::new(move |_req, _resp| {
                    ff_hits_c.fetch_add(1, Ordering::AcqRel);
                    if ff_mode_c.load(Ordering::Acquire) == 1 {
                        let _ = ff_entered_tx.send(());
                        let _ = ff_release_rx.lock().recv_timeout(Duration::from_secs(2));
                    }
                }),
            ),
        );
    }

    let (caller_fd, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
    let make_grant =
        |generation: u64, role: DirectRole, token: u64, sub: Option<u64>| DirectGrant {
            key: test_grant_key(generation),
            generation,
            channel: 1,
            role,
            service: svc_key.clone(),
            minor: 0,
            methods: if sub.is_some() { vec![0x8001] } else { vec![2] },
            fire_and_forget: if sub.is_some() { vec![] } else { vec![2] },
            subscription: sub,
            provider_resource: ControlResourceRef {
                session: prov_sess,
                handle: 10,
            },
            token_resource: ControlResourceRef {
                session: caller_sess,
                handle: token,
            },
            peer: DirectPeerRef {
                application: if role == DirectRole::Caller {
                    "prov-1k".into()
                } else {
                    "caller-1k".into()
                },
                session: if role == DirectRole::Caller {
                    prov_sess
                } else {
                    caller_sess
                },
            },
        };

    // Keep sibling Event grant (gen 1, token 42) alive across all 1,000 token churn rounds.
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(1, DirectRole::Caller, 42, Some(500)),
        Some(Arc::new(caller_fd.into())),
    );
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(1, DirectRole::Provider, 42, Some(500)),
        Some(Arc::new(prov_fd.into())),
    );
    let prov_conn = prov_app
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();

    // 1) 1,000 idle token acquire/release rounds on the shared socketpair -> zero accumulation.
    for round in 0..1000u64 {
        let generation = 2 + round;
        let tok = 100 + round;
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(generation, DirectRole::Provider, tok, None),
            None,
        );
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(generation, DirectRole::Caller, tok, None),
            None,
        );
        let admitted = caller_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .contains_key(&(test_grant_key(generation), generation));
        if admitted {
            // Caller releases its ServiceToken (sends in-band GrantDrained + daemon detach).
            caller_app.inner.direct.revoke_token_grants(tok);
            // Simulate daemon forwarding ordinary StaleHandle detach to provider as well.
            prov_app.inner.dispatch(
                &prov_app.inner.client().inner,
                Event::DirectDetach {
                    key: test_grant_key(generation),
                    generation,
                    reason: err(ErrorCode::StaleHandle, "token released").to_ipc(),
                    drain: false,
                },
            );
        } else {
            // If tight-loop burst hit the bounded pre-admission drain cap under load,
            // mirror daemon rollback (`DirectDetach(ResourceExhausted) -> Cancelled`).
            prov_app.inner.dispatch(
                &prov_app.inner.client().inner,
                Event::DirectDetach {
                    key: test_grant_key(generation),
                    generation,
                    reason: err(ErrorCode::Cancelled, "direct grant drain queue full").to_ipc(),
                    drain: false,
                },
            );
        }
    }

    let wait_baseline = |tag: &str| {
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            let p_state = prov_app.inner.direct.state.lock();
            let p_grants = p_state.grants.len();
            let p_draining = p_state.draining.len();
            drop(p_state);
            let p_held = prov_conn.submit.lock().grants.len();
            let p_prov = prov_conn.provider.lock();
            let p_slots = p_prov.slot_resources.len();
            let p_gates = p_prov.retained_authority_gates.len();
            drop(p_prov);
            if (p_grants, p_draining, p_held, p_slots, p_gates) == (1, 0, 1, 1, 0) {
                break;
            }
            assert!(
                Instant::now() < end,
                "{tag}: leaked provider state ({p_grants},{p_draining},{p_held},{p_slots},{p_gates})"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    wait_baseline("after_1000_idle_rounds");

    // 2) Running FF + queued FF on caller token release: gate is retained ONLY while
    //    active_ff > 0, and reaped immediately to 0 when work finishes; a hard
    //    revocation flips the retained gate false and aborts a still-queued FF task!
    let iface = caller_app.inner.interfaces.values().next().unwrap();
    ff_mode.store(1, Ordering::Release);
    let gen_run = 2001;
    let tok_run = 2001;
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(gen_run, DirectRole::Provider, tok_run, None),
        None,
    );
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(gen_run, DirectRole::Caller, tok_run, None),
        None,
    );
    let (tx1, rx1) = tokio::sync::oneshot::channel();
    caller_app
        .inner
        .direct
        .try_submit_call(
            &caller_app.inner,
            tok_run,
            caller_sess,
            &Arc::new(CallbackTracker::default()),
            svc,
            iface,
            2,
            Payload::from(b"ff-running".to_vec()),
            Duration::from_secs(2),
            1,
            MethodCompletion::Awaited(tx1),
        )
        .ok()
        .unwrap();
    let _ = rx1.blocking_recv().unwrap();
    ff_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("first FF task must enter handler");

    // Queue a second FF task behind the running one on the same serialized handler lane.
    let (tx2, rx2) = tokio::sync::oneshot::channel();
    caller_app
        .inner
        .direct
        .try_submit_call(
            &caller_app.inner,
            tok_run,
            caller_sess,
            &Arc::new(CallbackTracker::default()),
            svc,
            iface,
            2,
            Payload::from(b"ff-queued".to_vec()),
            Duration::from_secs(2),
            2,
            MethodCompletion::Awaited(tx2),
        )
        .ok()
        .unwrap();
    let _ = rx2.blocking_recv().unwrap();
    // Wait until the provider reader has admitted the second FF task before detaching.
    let wait_two = Instant::now() + Duration::from_secs(2);
    while prov_conn
        .provider
        .lock()
        .slot_resources
        .get(&gen_run)
        .is_some_and(|s| s.active_ff.load(Ordering::Acquire) < 2)
    {
        assert!(Instant::now() < wait_two);
        std::thread::sleep(Duration::from_millis(1));
    }

    // Ordinary caller token release detaches slot while preserving retained gate for active_ff.
    caller_app.inner.direct.revoke_token_grants(tok_run);
    let wait_retained = Instant::now() + Duration::from_secs(2);
    while prov_conn.provider.lock().retained_authority_gates.len() != 1 {
        assert!(Instant::now() < wait_retained);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(prov_conn.provider.lock().slot_resources.len(), 1);

    // Hard authority revocation while FF #2 is still queued MUST flip the retained gate
    // false so FF #2 is dropped before executing, and clear retained_authority_gates to 0!
    prov_app.inner.direct.handle_direct_revoke(
        test_grant_key(gen_run),
        gen_run,
        err(ErrorCode::Cancelled, "hard policy revoke"),
        false,
    );
    assert_eq!(prov_conn.provider.lock().retained_authority_gates.len(), 0);

    // Unblock FF #1; FF #2 must NOT execute.
    let _ = ff_release_tx.send(());
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        ff_hits.load(Ordering::Acquire),
        1,
        "hard revoke must abort queued FF #2 before invoking handler"
    );
    wait_baseline("after_ff_hard_revoke");

    // 3) Ordinary caller token release WITHOUT hard revoke lets queued FF run AND reaps
    //    retained_authority_gates back to 0 immediately after completion!
    ff_mode.store(1, Ordering::Release);
    let gen_ok = 2002;
    let tok_ok = 2002;
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(gen_ok, DirectRole::Provider, tok_ok, None),
        None,
    );
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(gen_ok, DirectRole::Caller, tok_ok, None),
        None,
    );
    let (tx3, rx3) = tokio::sync::oneshot::channel();
    caller_app
        .inner
        .direct
        .try_submit_call(
            &caller_app.inner,
            tok_ok,
            caller_sess,
            &Arc::new(CallbackTracker::default()),
            svc,
            iface,
            2,
            Payload::from(b"ff-survives".to_vec()),
            Duration::from_secs(2),
            3,
            MethodCompletion::Awaited(tx3),
        )
        .ok()
        .unwrap();
    let _ = rx3.blocking_recv().unwrap();
    ff_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("FF #3 must enter handler");
    caller_app.inner.direct.revoke_token_grants(tok_ok);
    let wait_ret2 = Instant::now() + Duration::from_secs(2);
    while prov_conn.provider.lock().retained_authority_gates.len() != 1 {
        assert!(Instant::now() < wait_ret2);
        std::thread::sleep(Duration::from_millis(1));
    }
    let _ = ff_release_tx.send(());
    wait_baseline("after_ff_normal_finish");
    assert_eq!(ff_hits.load(Ordering::Acquire), 2);

    drop(caller_app);
    drop(prov_app);
    let _ = caller_srv.join();
    let _ = prov_srv.join();
}

#[test]
fn grant_drained_before_incremental_attach_preserves_shared_channel() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, ServiceKey};

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-gd-race-{tag}-{}-{}.sock",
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
                    id: sess_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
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
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    let (caller_app, caller_srv) = spawn_app("caller-gd", 1);
    let (prov_app, prov_srv) = spawn_app("prov-gd", 2);
    let caller_sess = caller_app.inner.client().session();
    let prov_sess = prov_app.inner.client().session();
    let svc = test_service();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };
    {
        let mut book = prov_app.inner.book.lock();
        book.open_local_offer(svc);
        book.requests.insert(
            (svc, 1),
            (
                10,
                Arc::new(|req, mut resp| {
                    let _ = resp
                        .respond_blocking(MethodResponse::response(ReturnCode::Ok, req.payload));
                }),
            ),
        );
    }

    let make_grant = |generation: u64, role: DirectRole, tok: u64| DirectGrant {
        key: test_grant_key(generation),
        generation,
        channel: 77,
        role,
        service: svc_key.clone(),
        minor: 0,
        methods: vec![1],
        fire_and_forget: vec![],
        subscription: None,
        peer: DirectPeerRef {
            session: if role == DirectRole::Caller {
                prov_sess
            } else {
                caller_sess
            },
            application: if role == DirectRole::Caller {
                "prov-gd".into()
            } else {
                "caller-gd".into()
            },
        },
        token_resource: ControlResourceRef {
            session: caller_sess,
            handle: tok,
        },
        provider_resource: ControlResourceRef {
            session: prov_sess,
            handle: 99,
        },
    };

    // 1) Attach grant 1 on both sides with a fresh shared socketpair.
    let (caller_sock, prov_sock) = std::os::unix::net::UnixStream::pair().unwrap();
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(1, DirectRole::Provider, 101),
        Some(Arc::new(prov_sock.into())),
    );
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(1, DirectRole::Caller, 101),
        Some(Arc::new(caller_sock.into())),
    );

    // 2) Caller receives incremental grant 2 (fd=None) BEFORE provider does,
    //    then caller detaches grant 1 -> emits in-band GrantDrained(1) while
    //    provider still only knows about grant 1.
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(2, DirectRole::Caller, 102),
        None,
    );
    caller_app.inner.direct.revoke_token_grants(101);

    // Wait until provider has processed GrantDrained(1) and retired grant 1.
    let deadline = Instant::now() + Duration::from_secs(2);
    while prov_app.inner.direct.grant_count() != 0 {
        assert!(Instant::now() < deadline, "provider did not retire grant 1");
        std::thread::sleep(Duration::from_millis(2));
    }

    // 3) Provider's delayed control-lane DirectAttach(2, fd=None) now arrives:
    //    shared socketpair MUST still be open and accept grant 2.
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(2, DirectRole::Provider, 102),
        None,
    );
    assert_eq!(prov_app.inner.direct.grant_count(), 1);

    // 4) Method call on grant 2 succeeds over the preserved shared socketpair.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let iface = caller_app.inner.interfaces.get(&svc).unwrap();
    caller_app
        .inner
        .direct
        .try_submit_call(
            &caller_app.inner,
            102,
            caller_sess,
            &Arc::new(CallbackTracker::default()),
            svc,
            iface,
            1,
            Payload::from(b"after-overtaking-drain".to_vec()),
            Duration::from_secs(2),
            1,
            MethodCompletion::Awaited(tx),
        )
        .ok()
        .expect("call on sibling grant 2 must use preserved direct channel");
    let res = rx.blocking_recv().unwrap();
    match res.result.outcome {
        RequestOutcome::Response(resp) => {
            assert_eq!(resp.payload.as_slice(), b"after-overtaking-drain");
        }
        other => panic!("expected direct Response on sibling grant 2, got {other:?}"),
    }

    // 5) Releasing caller's final grant closes the socketpair and tears down provider side.
    caller_app.inner.direct.revoke_token_grants(102);
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while prov_app.inner.direct.grant_count() != 0
        || !prov_app
            .inner
            .direct
            .state
            .lock()
            .shared_channels
            .is_empty()
    {
        assert!(
            Instant::now() < close_deadline,
            "provider did not clean up shared channel after peer EOF"
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    drop(caller_app);
    drop(prov_app);
    let _ = caller_srv.join();
    let _ = prov_srv.join();
}
