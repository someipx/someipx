#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn ipc_and_direct_wire_carry_real_e2e_and_detect_tampering() {
    for profile in ["p04m", "p07m", "p04", "p07"] {
        let is_method = profile.ends_with('m');
        let client_iface = sample_contract(profile, is_method.then_some(42), true, "reply");
        let server_iface = sample_contract(profile, None, false, "reply");
        let c_cfg = member_cfg(&client_iface, 1);
        let s_cfg = member_cfg(&server_iface, 1);
        let hdr_len = s_cfg.protection.profile.header_bytes();

        let client_e2e = Mutex::new(E2eState::default());
        client_e2e
            .lock()
            .set_client_ids(7, BTreeMap::from([("local".into(), 0x1001)]));
        client_e2e
            .lock()
            .set_remote_services(HashSet::from([service_id()]));
        let server_e2e = Mutex::new(E2eState::default());

        let body = Payload::from(b"secret".as_slice());
        let (prefix, wire_payload, check) = prepare_request(
            &client_e2e,
            1,
            service_id(),
            &c_cfg,
            &client_iface.domain,
            1,
            false,
            false,
            body.clone(),
        )
        .unwrap();
        let check = check.unwrap();
        // Wire payload carries the real E2E header, never bare business bytes.
        assert_ne!(wire_payload.as_slice(), body.as_slice());
        assert_eq!(prefix.is_some(), !is_method);

        // Tamper 1 byte in the wire payload: receiver MUST reject with E2E error.
        let mut tampered = wire_payload.as_slice().to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let origin = origin_key(&RequestOrigin::Local {
            application: "client".into(),
            session_id: 9,
        });
        match verify_request(
            &server_e2e,
            service_id(),
            &s_cfg,
            1,
            false,
            origin,
            prefix,
            Payload::from(tampered),
        ) {
            ServerRxOutcome::Reject { return_code, .. } => {
                assert_eq!(return_code, return_code::E2E);
            }
            _ => panic!("{profile}: tampered request must be rejected"),
        }

        // Untampered frame succeeds and strips E2E header ZERO-COPY at offset 0.
        let req_base_ptr = wire_payload.as_slice().as_ptr();
        let ServerRxOutcome::Deliver {
            payload: delivered,
            e2e,
            reply_ctx,
        } = verify_request(
            &server_e2e,
            service_id(),
            &s_cfg,
            1,
            false,
            origin,
            prefix,
            wire_payload,
        )
        else {
            panic!("{profile}: valid request must be delivered");
        };
        assert_eq!(delivered.as_slice(), body.as_slice());
        assert_eq!(
            delivered.as_slice().as_ptr(),
            unsafe { req_base_ptr.add(hdr_len) },
            "{profile}: RX request strip must be zero-copy"
        );
        assert_eq!(e2e.unwrap().profile, ProfileCheckStatus::Ok);

        // Protect response (stateless, outside Mutex<E2eState>) and verify client
        // detects response wire tampering.
        let rp = reply_ctx.unwrap();
        let protected = rp.protect(MethodResponse::response(crate::ReturnCode::Ok, delivered));
        assert_eq!(protected.message_type, message_type::RESPONSE);
        assert_eq!(protected.return_code, return_code::OK);
        assert_ne!(protected.payload.as_slice(), body.as_slice());

        let mut bad_reply = protected.payload.as_slice().to_vec();
        bad_reply[0] ^= 0xff;
        let (_, bad_status) = verify_reply(
            &client_e2e,
            &check,
            service_id(),
            protected.message_type,
            protected.return_code,
            protected.wire_prefix,
            Payload::from(bad_reply),
        );
        assert_eq!(bad_status.profile, ProfileCheckStatus::Error);
        // AUTOSAR E2E_SM: NoData stays NoData on Error/NoNewData before initialization.
        assert_eq!(bad_status.state, Some(SmState::NoData));

        // Raw return_code tampering in wire_prefix[7] (e.g. 0xc0 -> 0x00) is detected.
        if !is_method {
            let mut bad_prefix = protected.wire_prefix.unwrap();
            bad_prefix[7] = 0xc0;
            let (_, rc_status) = verify_reply(
                &client_e2e,
                &check,
                service_id(),
                protected.message_type,
                0x00,
                Some(bad_prefix),
                protected.payload.clone(),
            );
            assert_eq!(rc_status.profile, ProfileCheckStatus::Error);
        }

        // Valid response recovers SM and returns exact business bytes ZERO-COPY.
        let rep_base_ptr = protected.payload.as_slice().as_ptr();
        let (reply_body, ok_status) = verify_reply(
            &client_e2e,
            &check,
            service_id(),
            protected.message_type,
            protected.return_code,
            protected.wire_prefix,
            protected.payload,
        );
        assert_eq!(reply_body.as_slice(), body.as_slice());
        assert_eq!(
            reply_body.as_slice().as_ptr(),
            unsafe { rep_base_ptr.add(hdr_len) },
            "{profile}: RX reply strip must be zero-copy"
        );
        assert_eq!(ok_status.profile, ProfileCheckStatus::Ok);
    }
}

#[test]
fn fire_and_forget_error_is_dropped_and_timeout_updates_sm() {
    let client_iface = sample_contract("p04m", Some(55), true, "reply");
    let server_iface = sample_contract("p04m", None, false, "reply");
    let c_ff = member_cfg(&client_iface, 2);
    let s_ff = member_cfg(&server_iface, 2);
    let c_rr = member_cfg(&client_iface, 1);

    let client = Mutex::new(E2eState::default());
    let server = Mutex::new(E2eState::default());

    let (prefix, payload, check) = prepare_request(
        &client,
        1,
        service_id(),
        &c_ff,
        &client_iface.domain,
        2,
        true,
        true,
        Payload::from(b"ff".as_slice()),
    )
    .unwrap();
    assert!(check.is_none());
    let mut tampered = payload.as_slice().to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let origin = origin_key(&RequestOrigin::Local {
        application: "c".into(),
        session_id: 1,
    });
    assert!(matches!(
        verify_request(
            &server,
            service_id(),
            &s_ff,
            2,
            true,
            origin,
            prefix,
            Payload::from(tampered),
        ),
        ServerRxOutcome::Drop
    ));

    // Timeout feeds NoNewData into client SM without waiting on daemon.
    let (_, _, rr_check) = prepare_request(
        &client,
        10,
        service_id(),
        &c_rr,
        &client_iface.domain,
        1,
        false,
        true,
        Payload::from(b"x".as_slice()),
    )
    .unwrap();
    let status = client.lock().record_reply_timeout(&rr_check.unwrap());
    assert_eq!(status.profile, ProfileCheckStatus::NoNewData);
    assert_eq!(status.state, Some(SmState::NoData));
}

#[test]
fn multiple_apps_have_independent_client_ids_and_subscribers_isolate_sm() {
    let client_iface = sample_contract("p04", None, true, "reply");
    let server_iface = sample_contract("p04", None, false, "reply");
    let c_cfg = member_cfg(&client_iface, 1);
    let c_evt = member_cfg(&client_iface, 0x8001);
    let s_evt = member_cfg(&server_iface, 0x8001);

    let app_a = Mutex::new(E2eState::default());
    let app_b = Mutex::new(E2eState::default());
    {
        let mut a = app_a.lock();
        a.set_client_ids(1, BTreeMap::from([("local".into(), 0x2001)]));
        a.set_remote_services(HashSet::from([service_id()]));
        let mut b = app_b.lock();
        b.set_client_ids(2, BTreeMap::from([("local".into(), 0x2002)]));
        b.set_remote_services(HashSet::from([service_id()]));
    }

    let (pa, payload_a, _) = prepare_request(
        &app_a,
        1,
        service_id(),
        &c_cfg,
        &client_iface.domain,
        1,
        false,
        false,
        Payload::from(b"a".as_slice()),
    )
    .unwrap();
    let (pb, payload_b, _) = prepare_request(
        &app_b,
        2,
        service_id(),
        &c_cfg,
        &client_iface.domain,
        1,
        false,
        false,
        Payload::from(b"b".as_slice()),
    )
    .unwrap();
    // Both apps start at session_id=1 and TX counter=0 with distinct client_ids.
    assert_eq!(&pa.unwrap()[0..2], &0x2001u16.to_be_bytes());
    assert_eq!(&pb.unwrap()[0..2], &0x2002u16.to_be_bytes());
    assert_eq!(&pa.unwrap()[2..4], &pb.unwrap()[2..4]);
    assert_ne!(payload_a.as_slice(), payload_b.as_slice());

    // Multi-subscriber independent E2E_SM state isolation for one protected notification.
    let pub_state = Mutex::new(E2eState::default());
    let (np, npayload) = prepare_notification(
        &pub_state,
        service_id(),
        &s_evt,
        0x8001,
        Payload::from(b"evt".as_slice()),
    )
    .unwrap();
    assert_eq!(&np.unwrap()[0..2], &[0, 0]);
    assert_eq!(u16::from_be_bytes([np.unwrap()[2], np.unwrap()[3]]), 1);

    let sub1 = Mutex::new(E2eState::default());
    let sub2 = Mutex::new(E2eState::default());
    let evt_ptr = npayload.as_slice().as_ptr();
    let (b1, s1) = verify_notification(
        &sub1,
        101,
        service_id(),
        &c_evt,
        0x8001,
        np,
        npayload.clone(),
    );
    assert_eq!(b1.as_slice(), b"evt");
    assert_eq!(
        b1.as_slice().as_ptr(),
        unsafe { evt_ptr.add(s_evt.protection.profile.header_bytes()) },
        "notification RX strip must be zero-copy"
    );
    assert_eq!(s1.unwrap().state, Some(SmState::Init));

    // Sub2 receives a tampered copy first -> remains NoData; Sub1 must remain healthy on next valid event.
    let mut bad = npayload.as_slice().to_vec();
    bad[0] ^= 0x10;
    let (_, s2_bad) = verify_notification(
        &sub2,
        102,
        service_id(),
        &c_evt,
        0x8001,
        np,
        Payload::from(bad),
    );
    assert_eq!(s2_bad.unwrap().profile, ProfileCheckStatus::Error);
    assert_eq!(s2_bad.unwrap().state, Some(SmState::NoData));

    let (np2, npayload2) = prepare_notification(
        &pub_state,
        service_id(),
        &s_evt,
        0x8001,
        Payload::from(b"ev2".as_slice()),
    )
    .unwrap();
    assert_eq!(u16::from_be_bytes([np2.unwrap()[2], np2.unwrap()[3]]), 2);
    let (_, s1_next) =
        verify_notification(&sub1, 101, service_id(), &c_evt, 0x8001, np2, npayload2);
    assert_eq!(s1_next.unwrap().profile, ProfileCheckStatus::Ok);
    assert_eq!(s1_next.unwrap().state, Some(SmState::Valid));
}

#[test]
fn ordinary_reply_length_violation_blocks_field_commit() {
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
    let server_iface = contract(&text, false);
    let setter_cfg = member_cfg(&server_iface, 4);
    let client = Mutex::new(E2eState::default());
    client
        .lock()
        .set_client_ids(1, BTreeMap::from([("local".into(), 0x3001)]));
    let server = Mutex::new(E2eState::default());

    let (prefix, wire_req, _) = prepare_request(
        &client,
        1,
        service_id(),
        &setter_cfg,
        &server_iface.domain,
        4,
        false,
        false,
        Payload::from([250u8].as_slice()),
    )
    .unwrap();
    let origin = origin_key(&RequestOrigin::Local {
        application: "c".into(),
        session_id: 1,
    });
    let ServerRxOutcome::Deliver { reply_ctx, .. } = verify_request(
        &server,
        service_id(),
        &setter_cfg,
        4,
        false,
        origin,
        prefix,
        wire_req,
    ) else {
        panic!("setter request should deliver");
    };
    let protected = reply_ctx.unwrap().protect(MethodResponse::response(
        crate::ReturnCode::Ok,
        Payload::from([250u8, 1].as_slice()),
    ));
    assert_eq!(protected.message_type, message_type::ERROR);
    assert_eq!(protected.return_code, return_code::E2E_NOT_AVAILABLE);
    assert!(!protected.commit_field);
    assert!(protected.business_value.is_none());
}

#[cfg(unix)]
#[test]
fn direct_socketpair_carries_e2e_rr_ff_and_detects_tampering() {
    use someipx_ipc::LocalDeadline;
    use someipx_ipc::direct::{
        DirectMessage, FLAG_ONE_WAY, FLAG_WIRE_PREFIX, HEADER_LEN, decode_direct_frame,
        decode_direct_header, encode_direct_frame,
    };
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    fn read_frame(sock: &mut UnixStream) -> DirectMessage {
        let mut head = [0u8; HEADER_LEN];
        sock.read_exact(&mut head).unwrap();
        let header = decode_direct_header(&head, 64 * 1024).unwrap();
        let mut body = vec![0u8; header.body_len];
        sock.read_exact(&mut body).unwrap();
        let mut payload = vec![0u8; header.payload_len];
        sock.read_exact(&mut payload).unwrap();
        decode_direct_frame(header, &body, payload.into()).unwrap()
    }

    for profile in ["p04m", "p07m", "p04", "p07"] {
        let is_method = profile.ends_with('m');
        let client_iface = sample_contract(profile, is_method.then_some(99), true, "reply");
        let server_iface = sample_contract(profile, None, false, "reply");
        let c_rr = member_cfg(&client_iface, 1);
        let s_rr = member_cfg(&server_iface, 1);
        let c_ff = member_cfg(&client_iface, 2);
        let s_ff = member_cfg(&server_iface, 2);
        let client_e2e = Mutex::new(E2eState::default());
        client_e2e.lock().set_client_ids(11, BTreeMap::new());
        let server_e2e = Mutex::new(E2eState::default());
        let (mut tx_sock, mut rx_sock) = UnixStream::pair().unwrap();

        // 1) RR over direct socketpair with header overhead check (0 bytes for Method, 8 bytes for Ordinary).
        let body = Payload::from(b"direct-rr".as_slice());
        let (prefix, wire_req, check) = prepare_request(
            &client_e2e,
            1,
            service_id(),
            &c_rr,
            &client_iface.domain,
            1,
            false,
            true,
            body.clone(),
        )
        .unwrap();
        let req_msg = DirectMessage::Request {
            generation: 1,
            operation_id: 42,
            method: 1,
            flags: if prefix.is_some() {
                FLAG_WIRE_PREFIX
            } else {
                0
            },
            deadline: LocalDeadline::from_timeout(Duration::from_secs(1)).unwrap(),
            wire_prefix: prefix,
            payload: wire_req,
        };
        let (head, payload_bytes) = encode_direct_frame(&req_msg, 64 * 1024).unwrap();
        // Header = 16B outer + 28B request base (+8B only when Ordinary Profile).
        assert_eq!(head.as_slice().len(), if is_method { 44 } else { 52 });
        tx_sock.write_all(head.as_slice()).unwrap();
        tx_sock.write_all(&payload_bytes).unwrap();

        let DirectMessage::Request {
            wire_prefix: rx_prefix,
            payload: rx_payload,
            ..
        } = read_frame(&mut rx_sock)
        else {
            panic!("expected direct request");
        };
        let origin = origin_key(&RequestOrigin::Local {
            application: "direct-caller".into(),
            session_id: 1,
        });
        let ServerRxOutcome::Deliver {
            payload: delivered,
            e2e,
            reply_ctx,
        } = verify_request(
            &server_e2e,
            service_id(),
            &s_rr,
            1,
            false,
            origin,
            rx_prefix,
            rx_payload,
        )
        else {
            panic!("{profile}: direct RR should verify");
        };
        assert_eq!(delivered.as_slice(), body.as_slice());
        assert_eq!(e2e.unwrap().profile, ProfileCheckStatus::Ok);

        // Tamper 1 byte in transit on the reply frame over socketpair.
        let reply = reply_ctx
            .unwrap()
            .protect(MethodResponse::response(crate::ReturnCode::Ok, delivered));
        let rep_msg = DirectMessage::Reply {
            generation: 1,
            operation_id: 42,
            flags: if reply.wire_prefix.is_some() {
                FLAG_WIRE_PREFIX
            } else {
                0
            },
            message_type: reply.message_type,
            return_code: reply.return_code,
            failure_cause: None,
            wire_prefix: reply.wire_prefix,
            payload: reply.payload,
        };
        let (rhead, rpayload_bytes) = encode_direct_frame(&rep_msg, 64 * 1024).unwrap();
        let mut tampered = rpayload_bytes.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        rx_sock.write_all(rhead.as_slice()).unwrap();
        rx_sock.write_all(&tampered).unwrap();

        let DirectMessage::Reply {
            message_type: rmt,
            return_code: rrc,
            wire_prefix: rprefix,
            payload: rpayload,
            ..
        } = read_frame(&mut tx_sock)
        else {
            panic!("expected direct reply");
        };
        let (_, bad) = verify_reply(
            &client_e2e,
            &check.unwrap(),
            service_id(),
            rmt,
            rrc,
            rprefix,
            rpayload,
        );
        assert_eq!(bad.profile, ProfileCheckStatus::Error);

        // 2) FF over direct socketpair preserves REQUEST_NO_RETURN in Ordinary Profile CRC.
        let (ff_prefix, ff_payload, ff_check) = prepare_request(
            &client_e2e,
            1,
            service_id(),
            &c_ff,
            &client_iface.domain,
            2,
            true,
            true,
            Payload::from(b"ff".as_slice()),
        )
        .unwrap();
        assert!(ff_check.is_none());
        let ff_msg = DirectMessage::Request {
            generation: 1,
            operation_id: 43,
            method: 2,
            flags: FLAG_ONE_WAY
                | if ff_prefix.is_some() {
                    FLAG_WIRE_PREFIX
                } else {
                    0
                },
            deadline: LocalDeadline::from_timeout(Duration::from_secs(1)).unwrap(),
            wire_prefix: ff_prefix,
            payload: ff_payload,
        };
        let (ff_head, ff_bytes) = encode_direct_frame(&ff_msg, 64 * 1024).unwrap();
        tx_sock.write_all(ff_head.as_slice()).unwrap();
        tx_sock.write_all(&ff_bytes).unwrap();
        let DirectMessage::Request {
            wire_prefix: rx_ff_prefix,
            payload: rx_ff_payload,
            ..
        } = read_frame(&mut rx_sock)
        else {
            panic!("expected direct FF");
        };
        assert!(matches!(
            verify_request(
                &server_e2e,
                service_id(),
                &s_ff,
                2,
                true,
                origin,
                rx_ff_prefix,
                rx_ff_payload,
            ),
            ServerRxOutcome::Deliver { .. }
        ));
    }
}
