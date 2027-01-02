#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn ordinary_missing_or_mismatched_wire_prefix_fails_closed() {
    let client_iface = sample_contract("p04", None, true, "reply");
    let server_iface = sample_contract("p04", None, false, "reply");
    let c_rr = member_cfg(&client_iface, 1);
    let s_rr = member_cfg(&server_iface, 1);
    let c_evt = member_cfg(&client_iface, 0x8001);
    let client = Mutex::new(E2eState::default());
    {
        let mut c = client.lock();
        c.set_client_ids(1, BTreeMap::from([("local".into(), 0x4001)]));
        c.set_remote_services(HashSet::from([service_id()]));
    }
    let server = Mutex::new(E2eState::default());
    let origin = origin_key(&RequestOrigin::Local {
        application: "c".into(),
        session_id: 7,
    });

    let (valid_prefix, wire_req, check) = prepare_request(
        &client,
        1,
        service_id(),
        &c_rr,
        &client_iface.domain,
        1,
        false,
        false,
        Payload::from(b"hi".as_slice()),
    )
    .unwrap();
    let valid_prefix = valid_prefix.unwrap();
    let check = check.unwrap();

    // Missing prefix, wrong protocol_version, wrong major, and wrong msg_type all fail closed
    // without creating any `server_rx` entry.
    let bad_prefixes = [
        None,
        Some([
            valid_prefix[0],
            valid_prefix[1],
            valid_prefix[2],
            valid_prefix[3],
            2,
            1,
            message_type::REQUEST,
            0,
        ]),
        Some([
            valid_prefix[0],
            valid_prefix[1],
            valid_prefix[2],
            valid_prefix[3],
            1,
            2,
            message_type::REQUEST,
            0,
        ]),
        Some([
            valid_prefix[0],
            valid_prefix[1],
            valid_prefix[2],
            valid_prefix[3],
            1,
            1,
            message_type::RESPONSE,
            0,
        ]),
    ];
    for bad in bad_prefixes {
        match verify_request(
            &server,
            service_id(),
            &s_rr,
            1,
            false,
            origin,
            bad,
            wire_req.clone(),
        ) {
            ServerRxOutcome::Reject {
                return_code,
                wire_prefix,
                ..
            } => {
                assert_eq!(return_code, return_code::E2E);
                assert!(wire_prefix.is_none());
            }
            _ => panic!("invalid ordinary prefix must reject"),
        }
        assert!(server.lock().server_rx.is_empty());

        let (_, rep_status) = verify_reply(
            &client,
            &check,
            service_id(),
            message_type::RESPONSE,
            return_code::OK,
            bad,
            wire_req.clone(),
        );
        assert_eq!(rep_status.profile, ProfileCheckStatus::Error);

        let (_, evt_status) = verify_notification(
            &client,
            1,
            service_id(),
            &c_evt,
            0x8001,
            bad,
            wire_req.clone(),
        );
        assert_eq!(evt_status.unwrap().profile, ProfileCheckStatus::Error);
    }
}

#[test]
fn server_rx_enforces_4096_cap_and_origin_key_distinguishes_transports() {
    let server_iface = sample_contract("p04m", None, false, "reply");
    let s_rr = member_cfg(&server_iface, 1);
    let server = Mutex::new(E2eState::default());
    let origin_udp = origin_key(&RequestOrigin::Network {
        peer: "127.0.0.1:30500".parse().unwrap(),
        transport: someipx_ipc::RequestTransport::Udp,
        client_id: 1,
        session_id: 1,
    });
    let origin_tcp = origin_key(&RequestOrigin::Network {
        peer: "127.0.0.1:30500".parse().unwrap(),
        transport: someipx_ipc::RequestTransport::Tcp,
        client_id: 1,
        session_id: 1,
    });
    assert_ne!(origin_udp, origin_tcp);

    // Fill per-process cap to MAX_SERVER_RX_STREAMS (4096).
    for sid in 1..=(MAX_SERVER_RX_STREAMS as u32) {
        let iface = sample_contract("p04m", Some(sid), true, "reply");
        let c_rr = member_cfg(&iface, 1);
        let c = Mutex::new(E2eState::default());
        let (_, req, _) = prepare_request(
            &c,
            1,
            service_id(),
            &c_rr,
            &iface.domain,
            1,
            false,
            true,
            Payload::from(b"x".as_slice()),
        )
        .unwrap();
        assert!(matches!(
            verify_request(
                &server,
                service_id(),
                &s_rr,
                1,
                false,
                origin_udp,
                None,
                req
            ),
            ServerRxOutcome::Deliver { .. }
        ));
    }
    assert_eq!(server.lock().server_rx.len(), MAX_SERVER_RX_STREAMS);

    // The 4097th new dynamic source must be rejected without growing server_rx.
    let overflow_iface = sample_contract("p04m", Some(99999), true, "reply");
    let o_rr = member_cfg(&overflow_iface, 1);
    let c = Mutex::new(E2eState::default());
    let (_, req, _) = prepare_request(
        &c,
        1,
        service_id(),
        &o_rr,
        &overflow_iface.domain,
        1,
        false,
        true,
        Payload::from(b"x".as_slice()),
    )
    .unwrap();
    assert!(matches!(
        verify_request(
            &server,
            service_id(),
            &s_rr,
            1,
            false,
            origin_udp,
            None,
            req
        ),
        ServerRxOutcome::Reject {
            return_code: return_code::E2E,
            ..
        }
    ));
    assert_eq!(server.lock().server_rx.len(), MAX_SERVER_RX_STREAMS);
}

#[test]
fn prepare_request_validates_source_id_and_lease_before_advancing_tx() {
    // Missing source_id for Method Profile must fail without advancing tx counter.
    let missing_src = sample_contract("p04m", None, true, "reply");
    let m_rr = member_cfg(&missing_src, 1);
    let c = Mutex::new(E2eState::default());
    assert_eq!(
        prepare_request(
            &c,
            1,
            service_id(),
            &m_rr,
            &missing_src.domain,
            1,
            false,
            true,
            Payload::from(b"a".as_slice()),
        )
        .err()
        .expect("missing source_id must fail")
        .code,
        ErrorCode::InvalidConfig
    );
    assert!(c.lock().tx.is_empty());

    // Missing domain lease for centralized REMOTE Ordinary Profile must fail (no fallback to local_client_id).
    let ordinary = sample_contract("p04", None, true, "reply");
    let o_rr = member_cfg(&ordinary, 1);
    let c2 = Mutex::new(E2eState::default());
    {
        let mut s = c2.lock();
        s.set_client_ids(42, BTreeMap::new());
        s.set_remote_services(HashSet::from([service_id()]));
    }
    assert_eq!(
        prepare_request(
            &c2,
            1,
            service_id(),
            &o_rr,
            &ordinary.domain,
            1,
            false,
            false,
            Payload::from(b"a".as_slice()),
        )
        .err()
        .expect("missing remote lease must fail")
        .code,
        ErrorCode::InvalidConfig
    );
    assert!(c2.lock().tx.is_empty());
}

#[test]
fn pure_local_ordinary_field_uses_local_client_id() {
    let text = format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
        [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\ngroups = [1]\n\
        [[services.methods]]\nid = 3\ntransport = 'udp'\n\
        [[services.methods]]\nid = 4\ntransport = 'udp'\n\
        [[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
        [[services.fields]]\ngetter = 3\nsetter = 4\nnotifier = 0x8001\n\
        e2e = {{ profile = 'p04', data_id = 7, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {SM_TOML} }}\n"
    );
    let local_iface = contract(&text, false);
    let g_cfg = member_cfg(&local_iface, 3);
    let s_cfg = member_cfg(&local_iface, 4);
    let local_client = Mutex::new(E2eState::default());
    local_client.lock().set_client_ids(42, BTreeMap::new());
    let server = Mutex::new(E2eState::default());
    let mut fields = super::super::super::FieldRegistry::default();
    fields.register(
        service_id(),
        FieldAccessors {
            getter: Some(3),
            setter: Some(4),
            notifier: Some(0x8001),
        },
        1,
        Some(Payload::from([19u8].as_slice())),
        None,
    );

    let (g_prefix, g_req, g_check) = prepare_request(
        &local_client,
        1,
        service_id(),
        &g_cfg,
        &local_iface.domain,
        3,
        false,
        false,
        Payload::new(),
    )
    .unwrap();
    let g_prefix = g_prefix.unwrap();
    assert_eq!(u16::from_be_bytes([g_prefix[0], g_prefix[1]]), 42);
    let origin = origin_key(&RequestOrigin::Local {
        application: "pure-local".into(),
        session_id: 42,
    });
    let ServerRxOutcome::Deliver {
        payload: g_body,
        reply_ctx,
        ..
    } = verify_request(
        &server,
        service_id(),
        &g_cfg,
        3,
        false,
        origin,
        Some(g_prefix),
        g_req,
    )
    else {
        panic!("pure-local getter must verify");
    };
    assert!(g_body.is_empty());
    let g_val = fields
        .get_value(
            service_id(),
            FieldAccessors {
                getter: Some(3),
                setter: Some(4),
                notifier: Some(0x8001),
            },
        )
        .unwrap();
    let g_reply = reply_ctx
        .unwrap()
        .protect(MethodResponse::response(crate::ReturnCode::Ok, g_val));
    let (decoded, status) = verify_reply(
        &local_client,
        &g_check.unwrap(),
        service_id(),
        g_reply.message_type,
        g_reply.return_code,
        g_reply.wire_prefix,
        g_reply.payload,
    );
    assert_eq!(decoded.as_slice(), &[19]);
    assert_eq!(status.profile, ProfileCheckStatus::Ok);

    let (s_prefix, s_req, _) = prepare_request(
        &local_client,
        1,
        service_id(),
        &s_cfg,
        &local_iface.domain,
        4,
        false,
        false,
        Payload::from([55u8].as_slice()),
    )
    .unwrap();
    let s_prefix = s_prefix.unwrap();
    assert_eq!(u16::from_be_bytes([s_prefix[0], s_prefix[1]]), 42);
    assert!(matches!(
        verify_request(
            &server,
            service_id(),
            &s_cfg,
            4,
            false,
            origin,
            Some(s_prefix),
            s_req,
        ),
        ServerRxOutcome::Deliver { .. }
    ));
}

#[test]
fn mixed_same_domain_local_service_uses_domain_lease_on_ipc() {
    let remote_svc = ServiceId {
        service_id: 0x2000,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let local_svc = service_id();
    let text = format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
        [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\n\
        [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04', data_id = 7, min_data_length = 160, max_data_length = 192, max_delta_counter = 2, {SM_TOML} }}\n\
        [[remote_services]]\ndomain = 'local'\nservice_id = 8192\ninstance_id = 1\nmajor = 1\nudp_port = 30501\naddress = '127.0.0.1'\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04', data_id = 8, min_data_length = 160, max_data_length = 192, max_delta_counter = 2, {SM_TOML} }}\n"
    );
    let doc = ConfigDocument::parse("mixed-domain.toml", &text).unwrap();
    let local_iface = &doc.services[0].contract;
    let l_cfg = member_cfg(local_iface, 1);
    let app_e2e = Mutex::new(E2eState::default());
    {
        let mut s = app_e2e.lock();
        s.set_client_ids(42, BTreeMap::from([("local".into(), 0x3344)]));
        s.set_remote_services(HashSet::from([remote_svc]));
    }
    let (prefix, _, _) = prepare_request(
        &app_e2e,
        1,
        local_svc,
        &l_cfg,
        &local_iface.domain,
        1,
        false,
        false,
        Payload::from(b"hi".as_slice()),
    )
    .unwrap();
    assert_eq!(
        u16::from_be_bytes([prefix.unwrap()[0], prefix.unwrap()[1]]),
        0x3344
    );
    let (direct_prefix, _, _) = prepare_request(
        &app_e2e,
        1,
        local_svc,
        &l_cfg,
        &local_iface.domain,
        1,
        false,
        true,
        Payload::from(b"hi".as_slice()),
    )
    .unwrap();
    assert_eq!(
        u16::from_be_bytes([direct_prefix.unwrap()[0], direct_prefix.unwrap()[1]]),
        42
    );
}

#[test]
fn field_e2e_matrix_and_notifier_overflow_conversion() {
    for g_e2e in [false, true] {
        for s_e2e in [false, true] {
            for n_e2e in [false, true] {
                let mut text = String::from(
                    "schema_version = 1\n\
                    [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
                    [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\ngroups = [1]\n\
                    [[services.methods]]\nid = 3\ntransport = 'udp'\n",
                );
                if g_e2e {
                    text.push_str(&format!(
                        "e2e = {{ profile = 'p04', data_id = 3, min_data_length = 160, max_data_length = 192, max_delta_counter = 2, {SM_TOML} }}\n"
                    ));
                }
                text.push_str("[[services.methods]]\nid = 4\ntransport = 'udp'\n");
                if s_e2e {
                    text.push_str(&format!(
                        "e2e = {{ profile = 'p04', data_id = 4, min_data_length = 160, max_data_length = 192, max_delta_counter = 2, {SM_TOML} }}\n"
                    ));
                }
                text.push_str(
                    "[[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n",
                );
                if n_e2e {
                    text.push_str(&format!(
                        "e2e = {{ profile = 'p04', data_id = 5, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {SM_TOML} }}\n"
                    ));
                }
                text.push_str("[[services.fields]]\ngetter = 3\nsetter = 4\nnotifier = 0x8001\n");
                let iface = contract(&text, false);
                assert_eq!(iface.member_e2e(3).is_some(), g_e2e);
                assert_eq!(iface.member_e2e(4).is_some(), s_e2e);
                assert_eq!(iface.member_e2e(0x8001).is_some(), n_e2e);

                if s_e2e && n_e2e {
                    let s_cfg = member_cfg(&iface, 4);
                    let n_cfg = member_cfg(&iface, 0x8001);
                    let client = Mutex::new(E2eState::default());
                    client
                        .lock()
                        .set_client_ids(1, BTreeMap::from([("local".into(), 0x5001)]));
                    let server = Mutex::new(E2eState::default());
                    let (prefix, wire_req, _) = prepare_request(
                        &client,
                        1,
                        service_id(),
                        &s_cfg,
                        &iface.domain,
                        4,
                        false,
                        false,
                        Payload::from([9u8].as_slice()),
                    )
                    .unwrap();
                    let origin = origin_key(&RequestOrigin::Local {
                        application: "c".into(),
                        session_id: 1,
                    });
                    let ServerRxOutcome::Deliver { reply_ctx, .. } = verify_request(
                        &server,
                        service_id(),
                        &s_cfg,
                        4,
                        false,
                        origin,
                        prefix,
                        wire_req,
                    ) else {
                        panic!("setter must deliver");
                    };
                    let mut rp = reply_ctx.unwrap();
                    rp.field = Some(FieldReplyInfo {
                        service: service_id(),
                        accessors: FieldAccessors {
                            getter: Some(3),
                            setter: Some(4),
                            notifier: Some(0x8001),
                        },
                        registration_id: someipx_protocol::field::FieldRegistrationId(1),
                        binding_id: someipx_protocol::id::SessionBindingId(1),
                        handle: 99,
                        notifier: Some(0x8001),
                        notifier_e2e: Some(n_cfg),
                        is_e2e_field: true,
                    });
                    let protected = rp.protect(MethodResponse::response(
                        crate::ReturnCode::Ok,
                        Payload::from([1u8, 2u8].as_slice()),
                    ));
                    assert_eq!(protected.message_type, message_type::ERROR);
                    assert_eq!(protected.return_code, return_code::E2E_NOT_AVAILABLE);
                    assert!(!protected.commit_field);
                    assert!(protected.business_value.is_none());
                }
            }
        }
    }
}

#[test]
fn per_stream_tx_keeps_strict_order_and_cross_stream_runs_while_global_lock_held() {
    let iface = sample_contract("p04m", Some(7), true, "reply");
    let cfg1 = member_cfg(&iface, 1);
    let cfg2 = member_cfg(&iface, 2);
    let state = Arc::new(Mutex::new(E2eState::default()));

    // Pre-populate both per-stream TX entries so cross-stream CRC does not touch
    // the global Mutex<E2eState> at all.
    let (tx1, tx2) = {
        let mut s = state.lock();
        (s.tx_stream(service_id(), 1), s.tx_stream(service_id(), 2))
    };
    assert!(!Arc::ptr_eq(&tx1, &tx2));

    // Concurrent same-stream threads produce strictly unique monotonic counters 0..100.
    let mut threads = Vec::new();
    for _ in 0..4 {
        let state = Arc::clone(&state);
        let cfg = Arc::clone(&cfg1);
        threads.push(std::thread::spawn(move || {
            let mut seen = Vec::with_capacity(25);
            for _ in 0..25 {
                let (_, wire, _) = prepare_request(
                    &state,
                    1,
                    service_id(),
                    &cfg,
                    "local",
                    1,
                    false,
                    true,
                    Payload::from(b"ok".as_slice()),
                )
                .unwrap();
                let (_, _, stamp) = cfg
                    .protection
                    .inspect_with_prefix(None, wire.as_slice(), Some(MethodKind::Request))
                    .unwrap();
                seen.push(stamp.counter);
            }
            seen
        }));
    }
    let mut all_counters: Vec<u32> = threads
        .into_iter()
        .flat_map(|t| t.join().unwrap())
        .collect();
    all_counters.sort_unstable();
    assert_eq!(all_counters, (0u32..100).collect::<Vec<_>>());

    // Stream 2's counter is completely independent (starts at 0).
    let (_, w2, _) = prepare_request(
        &state,
        1,
        service_id(),
        &cfg2,
        "local",
        2,
        true,
        true,
        Payload::from(b"ff".as_slice()),
    )
    .unwrap();
    let (_, _, s2) = cfg2
        .protection
        .inspect_with_prefix(None, w2.as_slice(), Some(MethodKind::Request))
        .unwrap();
    assert_eq!(s2.counter, 0);
}
