use super::*;

#[derive(Default)]
struct TightenablePolicy {
    deny_direct: AtomicBool,
    denied_method_apps: Mutex<HashSet<String>>,
    denied_provide_apps: Mutex<HashSet<String>>,
}

struct SharedPolicyAuthorizer(Arc<TightenablePolicy>);

impl Authorizer for SharedPolicyAuthorizer {
    fn authorize(&self, cmd: &Command, ctx: &AuthorizationContext<'_>) -> Result<(), IpcError> {
        match cmd {
            Command::RegisterMethod { .. }
                if self
                    .0
                    .denied_method_apps
                    .lock()
                    .unwrap()
                    .contains(ctx.application) =>
            {
                Err(IpcError::new(
                    IpcErrorCode::NotOwner,
                    "method registration denied by tightened IAM policy",
                ))
            }
            Command::Provide { .. }
                if self
                    .0
                    .denied_provide_apps
                    .lock()
                    .unwrap()
                    .contains(ctx.application) =>
            {
                Err(IpcError::new(
                    IpcErrorCode::NotOwner,
                    "service offer denied by tightened IAM policy",
                ))
            }
            _ => Ok(()),
        }
    }

    fn authorize_direct(&self, _ctx: &DirectGrantContext<'_>) -> Result<(), IpcError> {
        if self.0.deny_direct.load(Ordering::Acquire) {
            Err(IpcError::new(
                IpcErrorCode::NotOwner,
                "local direct denied by tightened IAM policy",
            ))
        } else {
            Ok(())
        }
    }
}

#[test]
fn pr012_authorizer_policy_tightening_across_daemon_restart_fails_closed() {
    let dir = unique_test_dir("pr012-auth");
    let sock = dir.join("d.sock");
    let iface = loopback_iface();
    let tcp_port = reserve_tcp_port();

    let svc = ServiceId {
        service_id: 0x3300,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8002),
    };
    let make_local_cfg = || {
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 0x3300\ninstance_id = 1\nmajor = 1\ntcp_port = {tcp_port}\ngroups = [1]\n\
            [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[services.methods]]\nid = 2\ntransport = 'tcp'\n\
            [[services.methods]]\nid = 3\ntransport = 'tcp'\n\
            [[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n\
            [[services.events]]\nid = 0x8002\ngroups = [1]\ntransport = 'tcp'\n\
            [[services.fields]]\ngetter = 2\nsetter = 3\nnotifier = 0x8002\n"
        ))
        .unwrap()
        .with_control_timeout(Duration::from_millis(500))
        .unwrap()
    };

    let policy = Arc::new(TightenablePolicy::default());
    let spawn_with_policy = |path: &Path, pol: &Arc<TightenablePolicy>| {
        DaemonBuilder::new()
            .socket_path(path)
            .workers(2)
            .allow_unconfigured(true)
            .authorizer(Box::new(SharedPolicyAuthorizer(Arc::clone(pol))))
            .spawn()
            .unwrap()
    };

    // 1. Baseline permissive daemon: direct method & event channels establish cleanly.
    let daemon_1 = spawn_with_policy(&sock, &policy);
    let prov_a = Application::connect_blocking(&sock, "auth-prov-a", make_local_cfg()).unwrap();
    prov_a
        .register_request_handler(svc, 1, |req| {
            let mut out = b"prov-a:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    prov_a
        .register_field(
            svc,
            field,
            Some(b"f-v1".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
    prov_a.offer_service(svc).unwrap();

    let cons = Application::connect_blocking(&sock, "auth-cons", make_local_cfg()).unwrap();
    let tok_1 = cons
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let (ev1_tx, ev1_rx) = mpsc::channel();
    let sub_1 = cons
        .subscribe(
            &tok_1,
            0x8001,
            move |n| {
                let _ = ev1_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    sub_1.wait_active_blocking(WAIT).unwrap();
    prov_a
        .publish_event(svc, 0x8001, b"warm".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev1_rx.recv_timeout(WAIT).unwrap(), b"warm");
    wait_until(
        WAIT,
        || {
            cons.method_path(&tok_1, 1).route == MethodRoute::DirectOnline
                && cons.event_path(&tok_1, 0x8001).route == EventRoute::DirectOnline
        },
        "baseline direct method and event grants",
    );

    // 2. Restart daemon with tightened `authorize_direct` (denying local direct peers).
    //    Reconciliation must NOT resurrect direct sockets; traffic routes via Centralized.
    daemon_1.shutdown().unwrap();
    wait_until(
        WAIT,
        || {
            prov_a.control_state() != ControlState::Online
                && cons.control_state() != ControlState::Online
        },
        "apps observe daemon_1 stop",
    );
    policy.deny_direct.store(true, Ordering::Release);
    let daemon_2 = spawn_with_policy(&sock, &policy);
    wait_until(
        WAIT,
        || {
            prov_a.control_state() == ControlState::Online
                && cons.control_state() == ControlState::Online
        },
        "prov_a and cons reconnect to daemon_2",
    );
    assert_eq!(
        cons.method_path(&tok_1, 1).reason,
        UnavailableReason::TokenReleased
    );
    assert_eq!(
        cons.event_path(&tok_1, 0x8001).reason,
        UnavailableReason::TokenReleased
    );

    let tok_2 = cons
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let (ev2_tx, ev2_rx) = mpsc::channel();
    let sub_2 = cons
        .subscribe(
            &tok_2,
            0x8001,
            move |n| {
                let _ = ev2_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    sub_2.wait_active_blocking(WAIT).unwrap();
    prov_a
        .publish_event(svc, 0x8001, b"central-only".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev2_rx.recv_timeout(WAIT).unwrap(), b"central-only");
    let rr_2 = call_rr(&cons, &tok_2, 1, b"central-call");
    assert!(
        matches!(rr_2.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"prov-a:central-call")
    );
    // Give plenty of time to ensure no direct grant ever attaches under tightened direct policy.
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(
        cons.method_path(&tok_2, 1),
        someipx_sdk::MethodPathStatus {
            route: MethodRoute::Centralized,
            reason: UnavailableReason::None,
        }
    );
    assert_eq!(
        cons.event_path(&tok_2, 0x8001),
        EventPathStatus {
            route: EventRoute::Centralized,
            reason: UnavailableReason::None,
        }
    );

    // 3. Restart daemon with tightened `Provide` policy denying service provider `auth-prov-a`.
    //    Reconciliation must fail closed: neither the Offer nor preliminary Method/Field handles leak!
    daemon_2.shutdown().unwrap();
    wait_until(
        WAIT,
        || prov_a.control_state() != ControlState::Online,
        "prov_a offline after daemon_2 stop",
    );
    policy.deny_direct.store(false, Ordering::Release);
    policy
        .denied_provide_apps
        .lock()
        .unwrap()
        .insert("auth-prov-a".into());
    let daemon_3 = spawn_with_policy(&sock, &policy);
    wait_until(
        WAIT,
        || cons.control_state() == ControlState::Online,
        "cons reconnects to daemon_3",
    );
    std::thread::sleep(Duration::from_millis(250));
    assert_ne!(
        prov_a.control_state(),
        ControlState::Online,
        "prov_a must fail closed when Provide is denied by tightened Authorizer"
    );
    let denied_resolve =
        cons.resolve_service_blocking(exact_match(svc), Duration::from_millis(180));
    assert_eq!(
        denied_resolve.err().map(|e| e.code),
        Some(ErrorCode::Timeout),
        "denied provider offer must never resurrect on daemon_3"
    );
    // Moreover, an authorized replacement provider `auth-prov-b` can immediately register Method 1
    // (proving `prov_a`'s failed reconciliation cleaned up its preliminary RegisterMethod handle!).
    let prov_b = Application::connect_blocking(&sock, "auth-prov-b", make_local_cfg()).unwrap();
    prov_b
        .register_request_handler(svc, 1, |req| {
            let mut out = b"prov-b:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    prov_b
        .register_field(
            svc,
            field,
            Some(b"f-b1".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
    prov_b.offer_service(svc).unwrap();

    let tok_3 = cons
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    wait_until(
        WAIT,
        || cons.method_path(&tok_3, 1).route == MethodRoute::DirectOnline,
        "replacement authorized provider establishes direct route",
    );
    let rr_3 = call_rr(&cons, &tok_3, 1, b"takeover");
    assert!(
        matches!(rr_3.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"prov-b:takeover")
    );
    prov_b.shutdown_blocking().unwrap();

    // 4. Restart daemon with tightened `RegisterMethod` policy denying Method provider `auth-prov-a`.
    daemon_3.shutdown().unwrap();
    policy.denied_provide_apps.lock().unwrap().clear();
    policy
        .denied_method_apps
        .lock()
        .unwrap()
        .insert("auth-prov-a".into());
    let daemon_4 = spawn_with_policy(&sock, &policy);
    wait_until(
        WAIT,
        || cons.control_state() == ControlState::Online,
        "cons reconnects to daemon_4",
    );
    std::thread::sleep(Duration::from_millis(250));
    assert_ne!(
        prov_a.control_state(),
        ControlState::Online,
        "prov_a must fail closed when RegisterMethod is denied by tightened Authorizer"
    );
    let denied_resolve_4 =
        cons.resolve_service_blocking(exact_match(svc), Duration::from_millis(180));
    assert_eq!(
        denied_resolve_4.err().map(|e| e.code),
        Some(ErrorCode::Timeout),
        "denied Method provider must never become available"
    );

    cons.shutdown_blocking().unwrap();
    prov_a.shutdown_blocking().unwrap();
    daemon_4.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pr012_dual_side_recovery_orders_fresh_lifecycles_and_config_conflicts() {
    let dir = unique_test_dir("pr012-orders");
    let sock = dir.join("d.sock");
    let iface = loopback_iface();
    let tcp_port = reserve_tcp_port();
    let conflict_port = reserve_tcp_port();

    let svc = ServiceId {
        service_id: 0x3310,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8002),
    };
    let make_cfg = |port: u16, extra_method_transport: &str| {
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 0x3310\ninstance_id = 1\nmajor = 1\ntcp_port = {port}\ngroups = [1]\n\
            [[services.methods]]\nid = 1\ntransport = '{extra_method_transport}'\n\
            [[services.methods]]\nid = 2\ntransport = 'tcp'\n\
            [[services.methods]]\nid = 3\ntransport = 'tcp'\n\
            [[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n\
            [[services.events]]\nid = 0x8002\ngroups = [1]\ntransport = 'tcp'\n\
            [[services.fields]]\ngetter = 2\nsetter = 3\nnotifier = 0x8002\n"
        ))
        .unwrap()
        .with_control_timeout(Duration::from_millis(600))
        .unwrap()
    };
    let prov_cfg = make_cfg(tcp_port, "tcp");
    let cons_cfg = prov_cfg.clone();

    let spawn_daemon = |path: &Path| {
        DaemonBuilder::new()
            .socket_path(path)
            .workers(2)
            .allow_unconfigured(true)
            .spawn()
            .unwrap()
    };

    let setup_provider = |app: &Application, tag: &'static str, init_field: &'static [u8]| {
        app.register_request_handler(svc, 1, move |req| {
            let mut out = tag.as_bytes().to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
        app.register_field(
            svc,
            field,
            Some(init_field.into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
        app.offer_service(svc).unwrap();
    };

    // Order 1: Provider-first startup, plus runtime configuration conflict rejection.
    let daemon_1 = spawn_daemon(&sock);
    let provider = Application::connect_blocking(&sock, "order-prov", prov_cfg.clone()).unwrap();
    setup_provider(&provider, "p1:", b"field-1");

    // Conflicting attachment (declaring `services` with a conflicting `tcp_port` for the same service)
    // must be rejected deterministically without disturbing the active provider.
    let bad_prov_cfg = make_cfg(conflict_port, "tcp");
    let conflict_err = match Application::connect_blocking(&sock, "conflict-prov", bad_prov_cfg) {
        Ok(_) => panic!("conflicting service port config must be rejected"),
        Err(e) => e,
    };
    assert_eq!(conflict_err.code, ErrorCode::InvalidConfig);

    let consumer = Application::connect_blocking(&sock, "order-cons", cons_cfg.clone()).unwrap();
    let tok_1 = consumer
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let r1 = call_rr(&consumer, &tok_1, 1, b"prov-first");
    assert!(
        matches!(r1.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"p1:prov-first")
    );
    // Update field value via Setter before daemon-only restart.
    let set_r = call_rr(&consumer, &tok_1, 3, b"field-updated");
    assert!(
        matches!(set_r.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"field-updated")
    );

    // Order 2: Daemon-only restart (both provider and consumer remain live `Application` objects).
    let call_hits = Arc::new(AtomicUsize::new(0));
    daemon_1.shutdown().unwrap();
    wait_until(
        WAIT,
        || {
            provider.control_state() != ControlState::Online
                && consumer.control_state() != ControlState::Online
        },
        "both apps observe daemon_1 shutdown",
    );
    let daemon_2 = spawn_daemon(&sock);
    wait_until(
        WAIT,
        || {
            provider.control_state() == ControlState::Online
                && consumer.control_state() == ControlState::Online
        },
        "daemon-only restart: both live apps reconnect",
    );
    assert_eq!(
        consumer.method_path(&tok_1, 1).reason,
        UnavailableReason::TokenReleased
    );
    let tok_2 = consumer
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    wait_until(
        WAIT,
        || consumer.method_path(&tok_2, 1).route == MethodRoute::DirectOnline,
        "daemon-only restart: direct method route re-established",
    );
    // Field cached value `field-updated` must be preserved across daemon-only restart.
    let get_r = call_rr(&consumer, &tok_2, 2, &[]);
    assert!(
        matches!(get_r.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"field-updated")
    );
    assert_eq!(call_hits.load(Ordering::Relaxed), 0);

    // Order 3: Consumer-first recovery & app restart while offline (fresh lifecycle rule).
    // Shut down daemon_2 AND shut down provider while offline; start daemon_3, attach consumer
    // watch FIRST while no provider exists, then attach a brand-new provider with the SAME name
    // ("order-prov"): verify it does NOT inherit old offers until it explicitly registers & offers!
    consumer.shutdown_blocking().unwrap();
    daemon_2.shutdown().unwrap();
    wait_until(
        WAIT,
        || provider.control_state() != ControlState::Online,
        "provider offline after daemon_2 stop",
    );
    provider.shutdown_blocking().unwrap();

    let daemon_3 = spawn_daemon(&sock);
    let consumer_first =
        Application::connect_blocking(&sock, "order-cons-first", cons_cfg.clone()).unwrap();
    let (avail_tx, avail_rx) = mpsc::channel();
    let watch = consumer_first
        .watch_service(exact_match(svc), move |notice| {
            if let ServiceAvailability::Available(tok) = notice {
                let _ = avail_tx.send(tok);
            }
        })
        .unwrap();

    // Fresh provider attaches with the exact previous application name ("order-prov")
    // but has NOT registered or offered yet -> consumer_first MUST NOT see ghost availability!
    let fresh_provider =
        Application::connect_blocking(&sock, "order-prov", prov_cfg.clone()).unwrap();
    assert!(
        avail_rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "re-attached fresh application must start a clean lifecycle without ghost offers"
    );

    // Now fresh_provider explicitly registers and offers -> consumer-first watch immediately fires!
    setup_provider(&fresh_provider, "p-fresh:", b"field-fresh");
    let tok_cf = avail_rx
        .recv_timeout(WAIT)
        .expect("consumer-first watch receives Available once provider offers");
    let (ev_tx, ev_rx) = mpsc::channel();
    let sub_cf = consumer_first
        .subscribe(
            &tok_cf,
            0x8001,
            move |n| {
                let _ = ev_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    sub_cf.wait_active_blocking(WAIT).unwrap();
    fresh_provider
        .publish_event(svc, 0x8001, b"cf-ev".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_rx.recv_timeout(WAIT).unwrap(), b"cf-ev");
    wait_until(
        WAIT,
        || {
            consumer_first.method_path(&tok_cf, 1).route == MethodRoute::DirectOnline
                && consumer_first.event_path(&tok_cf, 0x8001).route == EventRoute::DirectOnline
        },
        "consumer-first recovery upgrades method and event to DirectOnline",
    );
    let _ = consumer_first.stop_watch_service(&watch);
    consumer_first.shutdown_blocking().unwrap();
    fresh_provider.shutdown_blocking().unwrap();
    daemon_3.shutdown().unwrap();

    // Order 4: Concurrent dual-side recovery across threads right as daemon_4 starts.
    let daemon_4 = spawn_daemon(&sock);
    let conc_bar = Arc::new(Barrier::new(2));
    let sock_p = sock.clone();
    let p_cfg = prov_cfg;
    let bp = Arc::clone(&conc_bar);
    let p_join = std::thread::spawn(move || {
        bp.wait();
        let p = Application::connect_blocking(&sock_p, "conc-prov", p_cfg).unwrap();
        p.register_request_handler(svc, 1, |req| {
            let mut out = b"conc:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
        p.register_field(
            svc,
            field,
            Some(b"conc-f".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
        p.offer_service(svc).unwrap();
        p
    });
    let sock_c = sock.clone();
    let c_cfg = cons_cfg;
    let bc = Arc::clone(&conc_bar);
    let c_join = std::thread::spawn(move || {
        bc.wait();
        let c = Application::connect_blocking(&sock_c, "conc-cons", c_cfg).unwrap();
        let tok = c.resolve_service_blocking(exact_match(svc), WAIT).unwrap();
        let r = call_rr(&c, &tok, 1, b"parallel");
        assert!(
            matches!(r.outcome, RequestOutcome::Response(ref resp) if resp.payload.as_slice() == b"conc:parallel")
        );
        wait_until(
            WAIT,
            || c.method_path(&tok, 1).route == MethodRoute::DirectOnline,
            "concurrent recovery establishes direct route",
        );
        c
    });

    let conc_p = p_join.join().unwrap();
    let conc_c = c_join.join().unwrap();
    conc_c.shutdown_blocking().unwrap();
    conc_p.shutdown_blocking().unwrap();
    daemon_4.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
