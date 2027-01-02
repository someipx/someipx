use super::*;

#[test]
fn pr010_daemon_restart_method_ownership_race_and_late_reply_isolation() {
    let dir = unique_test_dir("pr010");
    let sock = dir.join("d.sock");
    let iface = loopback_iface();

    let shared_svc = ServiceId {
        service_id: 0x3100,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let side_svc_base: u16 = 0x3110;
    let shared_port = reserve_tcp_port();
    let side_ports: Vec<u16> = (0..4).map(|_| reserve_tcp_port()).collect();

    let make_provider_cfg = |idx: usize| {
        let side_id = side_svc_base + idx as u16;
        let side_port = side_ports[idx];
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 0x3100\ninstance_id = 1\nmajor = 1\ntcp_port = {shared_port}\n\
            [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[services]]\ndomain = 'local'\nservice_id = {side_id}\ninstance_id = 1\nmajor = 1\ntcp_port = {side_port}\n\
            [[services.methods]]\nid = 1\ntransport = 'tcp'\n"
        ))
        .unwrap()
        .with_control_timeout(Duration::from_millis(600))
        .unwrap()
    };

    let mut cons_toml = format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x3100\ninstance_id = 1\nmajor = 1\ntcp_port = {shared_port}\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n"
    );
    for (idx, &side_port) in side_ports.iter().enumerate() {
        let side_id = side_svc_base + idx as u16;
        cons_toml.push_str(&format!(
            "[[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = {side_id}\ninstance_id = 1\nmajor = 1\ntcp_port = {side_port}\n\
            [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n"
        ));
    }
    let cons_cfg = Config::from_toml(cons_toml)
        .unwrap()
        .with_control_timeout(Duration::from_millis(600))
        .unwrap();

    // Daemon 1: provider-0 owns (local, 0x3100, 1, 1, method=1) and its side service 0x3110.
    let daemon_1 = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();

    let held_pre_restart = Arc::new(Mutex::new(Vec::new()));
    let held_pre_cb = Arc::clone(&held_pre_restart);
    let (pre_arrived_tx, pre_arrived_rx) = mpsc::channel();

    let provider_0 =
        Application::connect_blocking(&sock, "pr010-prov-0", make_provider_cfg(0)).unwrap();
    let side_0 = ServiceId {
        service_id: side_svc_base,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    provider_0
        .register_request_handler(shared_svc, 1, move |req| {
            if req.payload.as_slice() == b"hold-pre-restart" {
                let sender = req.defer().unwrap();
                held_pre_cb.lock().unwrap().push(sender);
                let _ = pre_arrived_tx.send(());
                return;
            }
            let mut out = b"prov-0:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            let mut sender = req.defer().unwrap();
            let _ = sender.respond_blocking(MethodResponse::response(ReturnCode::Ok, out));
        })
        .unwrap();
    provider_0
        .register_request_handler(side_0, 1, |req| {
            let mut out = b"side-0:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    provider_0.offer_service(shared_svc).unwrap();
    provider_0.offer_service(side_0).unwrap();

    let consumer_0 =
        Application::connect_blocking(&sock, "pr010-cons-0", cons_cfg.clone()).unwrap();
    let old_tok = consumer_0
        .resolve_service_blocking(exact_match(shared_svc), WAIT)
        .unwrap();
    wait_until(
        WAIT,
        || consumer_0.method_path(&old_tok, 1).route == MethodRoute::DirectOnline,
        "pre-restart direct grant",
    );

    // Put one in-flight call on the pre-restart session and leave it unanswered across crash.
    let (pre_res_tx, pre_res_rx) = mpsc::channel();
    consumer_0
        .call_with(
            &old_tok,
            1,
            b"hold-pre-restart".as_slice().into(),
            Duration::from_secs(10),
            701,
            Some(move |res: MethodResult| {
                let _ = pre_res_tx.send(res);
            }),
        )
        .unwrap();
    pre_arrived_rx.recv_timeout(WAIT).unwrap();

    // Crash/stop daemon 1 abruptly from the applications' perspective.
    daemon_1.shutdown().unwrap();

    // In-flight pre-restart call fails deterministically once; old token cannot issue new calls.
    let pre_outcome = pre_res_rx.recv_timeout(WAIT).unwrap();
    assert!(
        matches!(
            pre_outcome.outcome,
            RequestOutcome::Failed(ref e)
                if matches!(e.code, ErrorCode::Disconnected | ErrorCode::Cancelled)
        ),
        "expected Disconnected/Cancelled for pre-restart in-flight call, got {pre_outcome:?}"
    );
    assert!(
        pre_res_rx.recv_timeout(Duration::from_millis(40)).is_err(),
        "pre-restart call must complete at most once"
    );
    wait_until(
        WAIT,
        || provider_0.control_state() != ControlState::Online,
        "provider_0 notices daemon_1 stop",
    );
    assert_eq!(
        consumer_0.method_path(&old_tok, 1).reason,
        UnavailableReason::TokenReleased
    );
    let err_old = consumer_0
        .call_with(
            &old_tok,
            1,
            b"after-crash".as_slice().into(),
            Duration::from_secs(1),
            702,
            Some(|_| panic!("stale pre-restart token must never invoke completion")),
        )
        .unwrap_err();
    assert_eq!(err_old.code, ErrorCode::StaleHandle);

    // Restart Daemon 2 while 3 fresh rival providers race against reconnecting provider_0
    // to claim exclusive ownership of (local, 0x3100, 1, 1, method=1).
    let daemon_2 = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();

    let barrier = Arc::new(Barrier::new(3));
    let held_post_restart = Arc::new(Mutex::new(Vec::new()));
    let (post_hold_tx, post_hold_rx) = mpsc::channel();
    let mut racer_joins = Vec::new();
    for idx in 1..=3usize {
        let sock_cl = sock.clone();
        let cfg = make_provider_cfg(idx);
        let bar = Arc::clone(&barrier);
        let held_post_cb = Arc::clone(&held_post_restart);
        let hold_tx = post_hold_tx.clone();
        racer_joins.push(std::thread::spawn(move || {
            let app =
                Application::connect_blocking(&sock_cl, format!("pr010-prov-{idx}"), cfg).unwrap();
            let side_svc = ServiceId {
                service_id: side_svc_base + idx as u16,
                instance_id: 1,
                major: 1,
                minor: 0,
            };
            // Register and offer this provider's own side service first so we can verify
            // a Conflict on shared_svc never corrupts other capabilities of losing providers.
            app.register_request_handler(side_svc, 1, move |req| {
                let mut out = format!("side-{idx}:").into_bytes();
                out.extend_from_slice(req.payload.as_slice());
                MethodResponse::response(ReturnCode::Ok, out)
            })
            .unwrap();
            app.offer_service(side_svc).unwrap();

            bar.wait();
            let claim = app.register_request_handler(shared_svc, 1, move |req| {
                if req.payload.as_slice() == b"hold-post-restart" {
                    let sender = req.defer().unwrap();
                    held_post_cb.lock().unwrap().push((idx, sender));
                    let _ = hold_tx.send(idx);
                    return;
                }
                let mut out = format!("prov-{idx}:").into_bytes();
                out.extend_from_slice(req.payload.as_slice());
                let mut sender = req.defer().unwrap();
                let _ = sender.respond_blocking(MethodResponse::response(ReturnCode::Ok, out));
            });
            let won = match claim {
                Ok(()) => {
                    app.offer_service(shared_svc).unwrap();
                    true
                }
                Err(e) => {
                    assert_eq!(
                        e.code,
                        ErrorCode::Conflict,
                        "losing contender must observe deterministic Conflict, got {e:?}"
                    );
                    false
                }
            };
            (idx, app, won)
        }));
    }

    let mut rivals = Vec::new();
    let mut rival_winners = Vec::new();
    for j in racer_joins {
        let (idx, app, won) = j.join().unwrap();
        if won {
            rival_winners.push(idx);
        }
        rivals.push((idx, app, won));
    }
    assert!(
        rival_winners.len() <= 1,
        "at most one rival can win exclusive method registration: {rival_winners:?}"
    );

    // Wait until either provider_0 reconciled as the sole owner OR the single winning rival
    // offered shared_svc (in which case provider_0 must stay failed-closed Offline).
    if rival_winners.is_empty() {
        wait_until(
            WAIT,
            || provider_0.control_state() == ControlState::Online,
            "provider_0 won reconnect race and came Online",
        );
    } else {
        // Give provider_0 at least one reconnect attempt against daemon_2 and confirm it fails closed.
        std::thread::sleep(Duration::from_millis(250));
        assert_ne!(
            provider_0.control_state(),
            ControlState::Online,
            "provider_0 lost ownership race and must fail closed instead of claiming Online"
        );
    }

    let consumer_post =
        Application::connect_blocking(&sock, "pr010-cons-post", cons_cfg.clone()).unwrap();
    let post_tok = consumer_post
        .resolve_service_blocking(exact_match(shared_svc), WAIT)
        .unwrap();

    let expected_owner_prefix = if let Some(&winner_idx) = rival_winners.first() {
        format!("prov-{winner_idx}:")
    } else {
        "prov-0:".to_owned()
    };

    let ping = call_rr(&consumer_post, &post_tok, 1, b"check-owner");
    match ping.outcome {
        RequestOutcome::Response(resp) => {
            let expected = format!("{expected_owner_prefix}check-owner");
            assert_eq!(resp.payload.as_slice(), expected.as_bytes());
        }
        other => panic!("post-restart call to winning owner failed: {other:?}"),
    }

    // Verify every losing rival's independent side capability (0x3111..=0x3113) is intact!
    for &(idx, _, _) in &rivals {
        let side_svc = ServiceId {
            service_id: side_svc_base + idx as u16,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let side_tok = consumer_post
            .resolve_service_blocking(exact_match(side_svc), WAIT)
            .unwrap();
        let res = call_rr(&consumer_post, &side_tok, 1, b"healthy");
        match res.outcome {
            RequestOutcome::Response(resp) => {
                let expected = format!("side-{idx}:healthy");
                assert_eq!(resp.payload.as_slice(), expected.as_bytes());
            }
            other => panic!("side service of rival {idx} corrupted: {other:?}"),
        }
    }

    // Verify late reply from pre-restart in-flight call cannot affect post-restart calls!
    // While `held_pre_restart` still owns an outstanding `ResponseSender`, `unregister_request_handler`
    // also guards the handler lifetime with `Conflict` until that sender is completed and dropped.
    if !rival_winners.is_empty() {
        assert_eq!(
            provider_0
                .unregister_request_handler(shared_svc, 1)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
    }
    let mut pre_sender = held_pre_restart.lock().unwrap().pop().unwrap();
    if !rival_winners.is_empty() {
        let (post_tx, post_rx) = mpsc::channel();
        consumer_post
            .call_with(
                &post_tok,
                1,
                b"hold-post-restart".as_slice().into(),
                Duration::from_secs(5),
                901,
                Some(move |r: MethodResult| {
                    let _ = post_tx.send(r);
                }),
            )
            .unwrap();
        let holder_idx = post_hold_rx.recv_timeout(WAIT).unwrap();
        assert_eq!(holder_idx, rival_winners[0]);

        // Attempt late pre-restart reply right now while post-restart call is waiting!
        let late_res = pre_sender.respond_blocking(MethodResponse::response(
            ReturnCode::Ok,
            b"STALE-PRE".as_slice(),
        ));
        assert!(
            late_res.is_err(),
            "late pre-restart deferred sender must fail on stale session"
        );
        drop(pre_sender);
        assert!(
            post_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "late pre-restart reply must never complete post-restart call"
        );

        let (_, mut post_sender) = held_post_restart.lock().unwrap().pop().unwrap();
        post_sender
            .respond_blocking(MethodResponse::response(
                ReturnCode::Ok,
                b"FRESH-POST".as_slice(),
            ))
            .unwrap();
        drop(post_sender);
        let post_done = post_rx.recv_timeout(WAIT).unwrap();
        match post_done.outcome {
            RequestOutcome::Response(resp) => assert_eq!(resp.payload.as_slice(), b"FRESH-POST"),
            other => panic!("post-restart held call failed: {other:?}"),
        }

        // Now that the pre-restart deferred sender is dropped, provider_0 unregisters shared_svc
        // offline and its side_0 capability immediately reconciles cleanly onto daemon_2!
        provider_0.stop_offer_service(shared_svc).unwrap();
        provider_0
            .unregister_request_handler(shared_svc, 1)
            .unwrap();
        wait_until(
            WAIT,
            || provider_0.control_state() == ControlState::Online,
            "provider_0 reconciles remaining side_0 service after releasing conflicted method",
        );
        let side0_tok = consumer_post
            .resolve_service_blocking(exact_match(side_0), WAIT)
            .unwrap();
        let res = call_rr(&consumer_post, &side0_tok, 1, b"recovered");
        match res.outcome {
            RequestOutcome::Response(resp) => {
                assert_eq!(resp.payload.as_slice(), b"side-0:recovered")
            }
            other => panic!("provider_0 side_0 failed after offline conflict cleanup: {other:?}"),
        }
    } else {
        let late_res = pre_sender.respond_blocking(MethodResponse::response(
            ReturnCode::Ok,
            b"STALE-PRE".as_slice(),
        ));
        assert!(
            late_res.is_err(),
            "late pre-restart deferred sender must fail even when same provider re-won ownership"
        );
        drop(pre_sender);
        let check = call_rr(&consumer_post, &post_tok, 1, b"fresh-after-late");
        match check.outcome {
            RequestOutcome::Response(resp) => {
                assert_eq!(resp.payload.as_slice(), b"prov-0:fresh-after-late")
            }
            other => panic!("fresh call after late pre-restart reply failed: {other:?}"),
        }
    }

    // Second multi-provider auto-reconcile race: have two online providers that BOTH hold
    // shared_svc method 1 in their local `book.requests` (achieved by giving a second provider
    // ownership on a separate temporary daemon on sock_b, or re-registering on daemon_3 race)
    // and restarting daemon_2 -> daemon_3!
    // Even simpler: if rival_winners was empty, re-register on rival_1 after provider_0 stops,
    // or run a dedicated pure auto-reconcile race between two live reconnecting providers:
    consumer_post.shutdown_blocking().unwrap();
    consumer_0.shutdown_blocking().unwrap();
    for (_, app, _) in rivals {
        app.shutdown_blocking().unwrap();
    }
    provider_0.shutdown_blocking().unwrap();
    daemon_2.shutdown().unwrap();

    // Pure multi-reconnecting-provider race across consecutive daemon restarts:
    // Step A: On daemon_a, auto_p1 registers & offers shared_svc.
    // Step B: daemon_a stops -> daemon_b starts; auto_p2 connects & claims shared_svc before
    //         auto_p1 reconciles (or auto_p1 claims first; if auto_p1 claims first we retry or
    //         gate auto_p1 via Authorizer on daemon_b so auto_p2 also owns shared_svc in book!).
    // Step C: daemon_b stops -> daemon_c starts allowing BOTH auto_p1 and auto_p2! Now BOTH
    //         auto_p1 and auto_p2 concurrently run `reconnect_loop` with shared_svc method 1!
    let deny_p1_on_b = Arc::new(AtomicBool::new(true));
    struct GateP1 {
        deny: Arc<AtomicBool>,
    }
    impl Authorizer for GateP1 {
        fn authorize(&self, cmd: &Command, ctx: &AuthorizationContext<'_>) -> Result<(), IpcError> {
            if self.deny.load(Ordering::Acquire)
                && ctx.application == "auto-race-p1"
                && matches!(cmd, Command::RegisterMethod { .. })
            {
                return Err(IpcError::new(IpcErrorCode::NotOwner, "hold p1 on daemon_b"));
            }
            Ok(())
        }
        fn authorize_direct(&self, _ctx: &DirectGrantContext<'_>) -> Result<(), IpcError> {
            Ok(())
        }
    }

    let daemon_a = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();
    let auto_p1 =
        Application::connect_blocking(&sock, "auto-race-p1", make_provider_cfg(0)).unwrap();
    auto_p1
        .register_request_handler(shared_svc, 1, |req| {
            let mut out = b"auto-p1:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    auto_p1.offer_service(shared_svc).unwrap();
    daemon_a.shutdown().unwrap();
    wait_until(
        WAIT,
        || auto_p1.control_state() != ControlState::Online,
        "auto_p1 offline after daemon_a stop",
    );

    let daemon_b = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .authorizer(Box::new(GateP1 {
            deny: Arc::clone(&deny_p1_on_b),
        }))
        .spawn()
        .unwrap();
    let auto_p2 =
        Application::connect_blocking(&sock, "auto-race-p2", make_provider_cfg(1)).unwrap();
    auto_p2
        .register_request_handler(shared_svc, 1, |req| {
            let mut out = b"auto-p2:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    auto_p2.offer_service(shared_svc).unwrap();
    daemon_b.shutdown().unwrap();
    wait_until(
        WAIT,
        || auto_p2.control_state() != ControlState::Online,
        "auto_p2 offline after daemon_b stop",
    );

    // Daemon C allows both auto_p1 and auto_p2: both reconnecting SDK instances now race
    // `reconnect_loop` to register Method 1 on shared_svc!
    deny_p1_on_b.store(false, Ordering::Release);
    let daemon_c = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();
    wait_until(
        WAIT,
        || {
            (auto_p1.control_state() == ControlState::Online)
                ^ (auto_p2.control_state() == ControlState::Online)
        },
        "exactly one reconnecting provider wins ownership on daemon_c",
    );
    // Confirm the loser remains failed-closed after another backoff interval.
    std::thread::sleep(Duration::from_millis(250));
    let p1_online = auto_p1.control_state() == ControlState::Online;
    let p2_online = auto_p2.control_state() == ControlState::Online;
    assert_ne!(
        p1_online, p2_online,
        "exactly one reconnecting provider may own Method 1 (p1={p1_online}, p2={p2_online})"
    );

    let verifier = Application::connect_blocking(&sock, "auto-race-cons", cons_cfg).unwrap();
    let v_tok = verifier
        .resolve_service_blocking(exact_match(shared_svc), WAIT)
        .unwrap();
    let v_res = call_rr(&verifier, &v_tok, 1, b"winner");
    match v_res.outcome {
        RequestOutcome::Response(resp) => {
            if p1_online {
                assert_eq!(resp.payload.as_slice(), b"auto-p1:winner");
            } else {
                assert_eq!(resp.payload.as_slice(), b"auto-p2:winner");
            }
        }
        other => panic!("call after auto-reconcile race failed: {other:?}"),
    }

    verifier.shutdown_blocking().unwrap();
    auto_p1.shutdown_blocking().unwrap();
    auto_p2.shutdown_blocking().unwrap();
    daemon_c.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
