use super::*;

#[test]
fn pr011_hybrid_direct_centralized_and_remote_udp_tcp_e2e_fanout_and_revocation() {
    let dir = unique_test_dir("pr011");
    let sock_prov = dir.join("prov.sock");
    let sock_rem = dir.join("rem.sock");
    let iface = loopback_iface();

    let sd_prov = reserve_udp_port();
    let mut sd_rem = reserve_udp_port();
    while sd_rem == sd_prov {
        sd_rem = reserve_udp_port();
    }
    let udp_data_port = reserve_udp_port();
    let tcp_data_port = reserve_tcp_port();
    let mcast_group = "239.255.43.91";

    let svc = ServiceId {
        service_id: 0x3200,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let sm = "state_machine={window_size_valid=2,window_size_init=1,window_size_invalid=1,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let e2e_udp = format!(
        "e2e = {{ profile = 'p04', data_id = 101, min_data_length = 160, max_data_length = 4096, max_delta_counter = 3, {sm} }}"
    );
    let e2e_tcp = format!(
        "e2e = {{ profile = 'p04', data_id = 102, min_data_length = 160, max_data_length = 4096, max_delta_counter = 3, {sm} }}"
    );

    let make_local_cfg = |role: &str| {
        let addr = if role == "remote_services" {
            "address = '127.0.0.1'\n"
        } else {
            ""
        };
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'hybrid'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [domains.discovery]\nlocal_port = {sd_prov}\ntarget = '{mcast_group}:{sd_rem}'\n\
            [domains.discovery.offer]\ninitial_delay_min_ms = 0\ninitial_delay_max_ms = 0\ncyclic_offer_ms = 100\n\
            [[{role}]]\ndomain = 'hybrid'\n{addr}service_id = 0x3200\ninstance_id = 1\nmajor = 1\n\
            udp_port = {udp_data_port}\ntcp_port = {tcp_data_port}\ngroups = [1, 2]\n\
            [[{role}.methods]]\nid = 1\ntransport = 'udp'\n\
            [[{role}.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'udp'\n{e2e_udp}\n\
            [[{role}.events]]\nid = 0x8002\ngroups = [2]\ntransport = 'tcp'\n{e2e_tcp}\n\
            [[{role}.events]]\nid = 0x8003\ngroups = [1]\ntransport = 'udp'\n\
            [[{role}.events]]\nid = 0x8004\ngroups = [2]\ntransport = 'tcp'\n"
        ))
        .unwrap()
        .with_control_timeout(Duration::from_millis(800))
        .unwrap()
    };

    let remote_cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'hybrid'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [domains.discovery]\nlocal_port = {sd_rem}\ntarget = '{mcast_group}:{sd_prov}'\n\
        [domains.discovery.find]\ninitial_delay_min_ms = 0\ninitial_delay_max_ms = 0\nrepetitions = 3\nrepetition_base_ms = 50\n\
        [[remote_services]]\ndomain = 'hybrid'\nservice_id = 0x3200\ninstance_id = 1\nmajor = 1\ngroups = [1, 2]\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'udp'\n\
        [[remote_services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'udp'\n{e2e_udp}\n\
        [[remote_services.events]]\nid = 0x8002\ngroups = [2]\ntransport = 'tcp'\n{e2e_tcp}\n\
        [[remote_services.events]]\nid = 0x8003\ngroups = [1]\ntransport = 'udp'\n\
        [[remote_services.events]]\nid = 0x8004\ngroups = [2]\ntransport = 'tcp'\n"
    ))
    .unwrap()
    .with_control_timeout(Duration::from_millis(800))
    .unwrap();

    // Selective Authorizer: allows direct socketpair for `direct-sub-*`, denies for `central-sub`
    // so local socketpair direct, local centralized IPC, remote UDP, and remote TCP all run at once!
    struct SelectiveDirect;
    impl Authorizer for SelectiveDirect {
        fn authorize(
            &self,
            _cmd: &Command,
            _ctx: &AuthorizationContext<'_>,
        ) -> Result<(), IpcError> {
            Ok(())
        }
        fn authorize_direct(&self, ctx: &DirectGrantContext<'_>) -> Result<(), IpcError> {
            if ctx.caller_application.starts_with("direct-sub-") {
                Ok(())
            } else {
                Err(IpcError::new(
                    IpcErrorCode::NotOwner,
                    "force centralized local path",
                ))
            }
        }
    }

    let spawn_prov_daemon = |path: &Path| {
        DaemonBuilder::new()
            .socket_path(path)
            .workers(2)
            .allow_unconfigured(true)
            .authorizer(Box::new(SelectiveDirect))
            .spawn()
            .unwrap()
    };

    let daemon_prov = spawn_prov_daemon(&sock_prov);
    let daemon_rem = DaemonBuilder::new()
        .socket_path(&sock_rem)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();

    let provider =
        Application::connect_blocking(&sock_prov, "hybrid-provider", make_local_cfg("services"))
            .unwrap();
    provider
        .register_request_handler(svc, 1, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let direct_1 = Application::connect_blocking(
        &sock_prov,
        "direct-sub-1",
        make_local_cfg("remote_services"),
    )
    .unwrap();
    let direct_2 = Application::connect_blocking(
        &sock_prov,
        "direct-sub-2",
        make_local_cfg("remote_services"),
    )
    .unwrap();
    let central_local =
        Application::connect_blocking(&sock_prov, "central-sub", make_local_cfg("remote_services"))
            .unwrap();
    let remote_net =
        Application::connect_blocking(&sock_rem, "remote-net-sub", remote_cons_cfg.clone())
            .unwrap();

    let tok_d1 = direct_1
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let tok_d2 = direct_2
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let tok_cen = central_local
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let tok_rem = remote_net
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();

    let events = [0x8001u16, 0x8002, 0x8003, 0x8004];
    type Inbox = Arc<Mutex<Vec<EventNotification>>>;
    let attach_all_subs =
        |app: &Application, tok: &ServiceToken| -> (Vec<someipx_sdk::Subscription>, [Inbox; 4]) {
            let boxes: [Inbox; 4] = std::array::from_fn(|_| Arc::new(Mutex::new(Vec::new())));
            let mut guards = Vec::with_capacity(4);
            for (i, &ev_id) in events.iter().enumerate() {
                let inbox = Arc::clone(&boxes[i]);
                let sub = app
                    .subscribe(
                        tok,
                        ev_id,
                        move |note| {
                            inbox.lock().unwrap().push(note);
                        },
                        |_| {},
                    )
                    .unwrap();
                guards.push(sub);
            }
            for sub in &guards {
                sub.wait_active_blocking(WAIT).unwrap();
            }
            (guards, boxes)
        };

    let (subs_d1, box_d1) = attach_all_subs(&direct_1, &tok_d1);
    let (subs_d2, box_d2) = attach_all_subs(&direct_2, &tok_d2);
    let (_subs_cen, box_cen) = attach_all_subs(&central_local, &tok_cen);
    let (_subs_rem, box_rem) = attach_all_subs(&remote_net, &tok_rem);

    // Warmup publication registers all 4 events on daemon_prov so direct grants attach for d1 & d2,
    // and synchronizes initial E2E sequence counters across all 4 subscribers.
    for &ev_id in &events {
        provider
            .publish_event(svc, ev_id, b"warmup-0000".as_slice().into())
            .unwrap()
            .wait_blocking(WAIT)
            .unwrap();
    }

    wait_until(
        WAIT,
        || {
            events.iter().all(|&ev_id| {
                direct_1.event_path(&tok_d1, ev_id).route == EventRoute::DirectOnline
                    && direct_2.event_path(&tok_d2, ev_id).route == EventRoute::DirectOnline
            })
        },
        "direct event grants installed for direct-sub-1 and direct-sub-2",
    );
    for &ev_id in &events {
        assert_eq!(
            central_local.event_path(&tok_cen, ev_id),
            EventPathStatus {
                route: EventRoute::Centralized,
                reason: UnavailableReason::None,
            }
        );
        assert_eq!(
            remote_net.event_path(&tok_rem, ev_id),
            EventPathStatus {
                route: EventRoute::Centralized,
                reason: UnavailableReason::None,
            }
        );
    }

    // Wait for warmup delivery on every subscriber, then clear inboxes for exact 1-to-1 accounting.
    for group in [&box_d1, &box_d2, &box_cen, &box_rem] {
        for inbox in group {
            wait_until(WAIT, || !inbox.lock().unwrap().is_empty(), "warmup event");
            assert_eq!(
                inbox.lock().unwrap().len(),
                1,
                "warmup delivered more than once"
            );
            inbox.lock().unwrap().clear();
        }
    }

    // Simultaneous hybrid fan-out: 10 rounds across E2E UDP (0x8001), E2E TCP (0x8002),
    // multi-segment SOME/IP-TP UDP (0x8003, 2600 bytes), and plain TCP (0x8004).
    const ROUNDS: usize = 10;
    let mut expected_payloads: [Vec<Vec<u8>>; 4] = Default::default();
    for round in 0..ROUNDS {
        let p_e2e_udp = format!("e2e-udp-round-{round:02}").into_bytes();
        let p_e2e_tcp = format!("e2e-tcp-round-{round:02}").into_bytes();
        let mut p_tp_udp = vec![(round as u8) ^ 0x5A; 2600];
        p_tp_udp[0] = round as u8;
        let p_plain_tcp = format!("plain-tcp-round-{round:02}").into_bytes();

        for (idx, (&ev_id, body)) in events
            .iter()
            .zip([&p_e2e_udp, &p_e2e_tcp, &p_tp_udp, &p_plain_tcp])
            .enumerate()
        {
            expected_payloads[idx].push(body.clone());
            provider
                .publish_event(svc, ev_id, body.as_slice().into())
                .unwrap()
                .wait_blocking(WAIT)
                .unwrap();
        }
    }

    for (sub_name, group) in [
        ("direct-sub-1", &box_d1),
        ("direct-sub-2", &box_d2),
        ("central-sub", &box_cen),
        ("remote-net-sub", &box_rem),
    ] {
        for (idx, inbox) in group.iter().enumerate() {
            let ev_id = events[idx];
            wait_until(
                WAIT,
                || inbox.lock().unwrap().len() >= ROUNDS,
                &format!("{sub_name} event 0x{ev_id:04x} rounds"),
            );
            // Allow a brief settle window to catch any accidental duplicate direct+centralized delivery.
        }
    }
    std::thread::sleep(Duration::from_millis(60));

    for (sub_name, group) in [
        ("direct-sub-1", &box_d1),
        ("direct-sub-2", &box_d2),
        ("central-sub", &box_cen),
        ("remote-net-sub", &box_rem),
    ] {
        for (idx, inbox) in group.iter().enumerate() {
            let ev_id = events[idx];
            let notes = inbox.lock().unwrap();
            assert_eq!(
                notes.len(),
                ROUNDS,
                "{sub_name} event 0x{ev_id:04x} expected exactly {ROUNDS} deliveries (no duplicates), got {}",
                notes.len()
            );
            for (round, note) in notes.iter().enumerate() {
                assert_eq!(
                    note.payload.as_slice(),
                    expected_payloads[idx][round].as_slice(),
                    "{sub_name} event 0x{ev_id:04x} round {round} payload mismatch"
                );
                if ev_id == 0x8001 || ev_id == 0x8002 {
                    let e2e = note.e2e.unwrap_or_else(|| {
                        panic!("{sub_name} missing E2E status on 0x{ev_id:04x}")
                    });
                    assert_eq!(
                        e2e.profile,
                        ProfileCheckStatus::Ok,
                        "{sub_name} event 0x{ev_id:04x} round {round} E2E profile status: {e2e:?}"
                    );
                    assert_eq!(
                        e2e.state,
                        Some(SmState::Valid),
                        "{sub_name} event 0x{ev_id:04x} round {round} E2E SM state: {e2e:?}"
                    );
                } else {
                    assert!(note.e2e.is_none());
                }
            }
        }
    }

    // Concurrent revocation:
    // - Thread A unsubscribes all 4 events on direct_1;
    // - Thread B revokes all direct grants for direct-sub-2 via Runtime::revoke_direct_grants
    //   (forcing direct_2 back to Centralized while still subscribed!);
    // - Thread C concurrently publishes events on provider!
    drop(subs_d1);
    let prov_rt = Arc::clone(daemon_prov.runtime());
    let d1_cl = direct_1.clone();
    let tok_d1_cl = tok_d1.clone();
    let prov_cl = provider.clone();
    let rev_bar = Arc::new(Barrier::new(3));

    let b1 = Arc::clone(&rev_bar);
    let t_unsub = std::thread::spawn(move || {
        b1.wait();
        for ev_id in [0x8001u16, 0x8002, 0x8003, 0x8004] {
            d1_cl.unsubscribe(&tok_d1_cl, ev_id).unwrap();
        }
    });
    let b2 = Arc::clone(&rev_bar);
    let t_revoke = std::thread::spawn(move || {
        b2.wait();
        let revoked = prov_rt.revoke_direct_grants(
            |info| info.caller_application == "direct-sub-2",
            "concurrent policy revocation",
        );
        assert!(
            revoked >= 4,
            "expected direct-sub-2 grants revoked, got {revoked}"
        );
    });
    let b3 = Arc::clone(&rev_bar);
    let t_pub = std::thread::spawn(move || {
        b3.wait();
        for step in 0..4u8 {
            let body = vec![0xD0 + step; 24];
            for ev_id in [0x8001u16, 0x8002] {
                prov_cl
                    .publish_event(svc, ev_id, body.as_slice().into())
                    .unwrap()
                    .wait_blocking(WAIT)
                    .unwrap();
            }
        }
    });
    t_unsub.join().unwrap();
    t_revoke.join().unwrap();
    t_pub.join().unwrap();

    for &ev_id in &events {
        assert_eq!(
            direct_1.event_path(&tok_d1, ev_id),
            EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::NotSubscribed,
            }
        );
    }
    wait_until(
        WAIT,
        || {
            events
                .iter()
                .all(|&ev_id| direct_2.event_path(&tok_d2, ev_id).route == EventRoute::Centralized)
        },
        "direct-sub-2 falls back to Centralized after grant revocation",
    );

    // Clear inboxes, publish once more, and verify:
    // - unsubscribed direct_1 receives 0;
    // - revoked direct_2 (now Centralized), central_local, and remote_net each receive 1 with E2E Ok!
    std::thread::sleep(Duration::from_millis(50));
    for group in [&box_d1, &box_d2, &box_cen, &box_rem] {
        for inbox in group {
            inbox.lock().unwrap().clear();
        }
    }
    for ev_id in [0x8001u16, 0x8002] {
        provider
            .publish_event(svc, ev_id, b"after-revoke-ok".as_slice().into())
            .unwrap()
            .wait_blocking(WAIT)
            .unwrap();
    }
    for (sub_name, group) in [
        ("direct-sub-2-fallback", &box_d2),
        ("central-sub", &box_cen),
        ("remote-net-sub", &box_rem),
    ] {
        for idx in [0usize, 1] {
            wait_until(
                WAIT,
                || !group[idx].lock().unwrap().is_empty(),
                &format!("{sub_name} post-revoke event {idx}"),
            );
            let notes = group[idx].lock().unwrap();
            assert_eq!(notes.len(), 1, "{sub_name} duplicate post-revoke event");
            assert_eq!(notes[0].payload.as_slice(), b"after-revoke-ok");
            assert_eq!(notes[0].e2e.unwrap().profile, ProfileCheckStatus::Ok);
        }
    }
    std::thread::sleep(Duration::from_millis(50));
    for inbox in &box_d1 {
        assert!(
            inbox.lock().unwrap().is_empty(),
            "unsubscribed direct_1 must not receive post-unsubscribe events"
        );
    }

    drop(subs_d2);
    direct_1.shutdown_blocking().unwrap();
    direct_2.shutdown_blocking().unwrap();
    central_local.shutdown_blocking().unwrap();
    remote_net.shutdown_blocking().unwrap();

    // Control-channel disconnect & reconnect of provider across daemon_prov restart.
    daemon_prov.shutdown().unwrap();
    wait_until(
        WAIT,
        || provider.control_state() != ControlState::Online,
        "provider observes control disconnect",
    );
    let daemon_prov_2 = spawn_prov_daemon(&sock_prov);
    wait_until(
        WAIT,
        || provider.control_state() == ControlState::Online,
        "provider reconciles after daemon restart",
    );

    let fresh_direct = Application::connect_blocking(
        &sock_prov,
        "direct-sub-recovered",
        make_local_cfg("remote_services"),
    )
    .unwrap();
    let fresh_rem =
        Application::connect_blocking(&sock_rem, "remote-sub-recovered", remote_cons_cfg).unwrap();
    let f_tok_d = fresh_direct
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let f_tok_r = fresh_rem
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let (_fg_d, fbox_d) = attach_all_subs(&fresh_direct, &f_tok_d);
    let (_fg_r, fbox_r) = attach_all_subs(&fresh_rem, &f_tok_r);

    provider
        .publish_event(svc, 0x8001, b"post-restart-e2e-udp".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    provider
        .publish_event(svc, 0x8002, b"post-restart-e2e-tcp".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();

    wait_until(
        WAIT,
        || {
            fresh_direct.event_path(&f_tok_d, 0x8001).route == EventRoute::DirectOnline
                && fresh_direct.event_path(&f_tok_d, 0x8002).route == EventRoute::DirectOnline
        },
        "direct event grants re-established after daemon restart",
    );
    for idx in [0usize, 1] {
        wait_until(
            WAIT,
            || !fbox_d[idx].lock().unwrap().is_empty() && !fbox_r[idx].lock().unwrap().is_empty(),
            "recovered direct and remote subscribers receive post-restart E2E events",
        );
        assert_eq!(fbox_d[idx].lock().unwrap().len(), 1);
        assert_eq!(fbox_r[idx].lock().unwrap().len(), 1);
    }

    fresh_direct.shutdown_blocking().unwrap();
    fresh_rem.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
    daemon_prov_2.shutdown().unwrap();
    daemon_rem.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
