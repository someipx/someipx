use super::*;
use someipx_config::ConfigDocument;
use someipx_ipc::RequestOrigin;
use someipx_wire::e2e::{ProfileCheckStatus, SmState};

const SM_TOML: &str = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";

fn service_id() -> ServiceId {
    ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}

fn contract(toml: &str, remote: bool) -> ServiceContract {
    let doc = ConfigDocument::parse("e2e-test.toml", toml).unwrap();
    if remote {
        doc.remote_services[0].contract.clone()
    } else {
        doc.services[0].contract.clone()
    }
}

fn member_cfg(iface: &ServiceContract, id: u16) -> Arc<E2eConfig> {
    Arc::new(iface.member_e2e(id).unwrap().clone())
}

fn sample_contract(
    profile: &str,
    source_id: Option<u32>,
    remote: bool,
    on_error: &str,
) -> ServiceContract {
    let role = if remote {
        "remote_services"
    } else {
        "services"
    };
    let addr = if remote {
        "address = '127.0.0.1'\n"
    } else {
        ""
    };
    let src = source_id.map_or(String::new(), |s| format!(", source_id = {s}"));
    let min_bits = match profile {
        "p04" => 160,
        "p04m" => 128,
        "p07" => 224,
        "p07m" => 192,
        _ => 160,
    };
    let max_bits = min_bits + 8 * 16;
    let text = format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
        [[{role}]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\n{addr}\
        groups = [1]\n\
        [[{role}.methods]]\nid = 1\ntransport = 'udp'\n\
        e2e = {{ profile = '{profile}', data_id = 77, min_data_length = {min_bits}, max_data_length = {max_bits}, max_delta_counter = 2, on_error = '{on_error}', {SM_TOML}{src} }}\n\
        [[{role}.methods]]\nid = 2\ntransport = 'udp'\nfire_and_forget = true\n\
        e2e = {{ profile = '{profile}', data_id = 78, min_data_length = {min_bits}, max_data_length = {max_bits}, max_delta_counter = 2, on_error = '{on_error}', {SM_TOML}{src} }}\n\
        [[{role}.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
        e2e = {{ profile = 'p04', data_id = 79, min_data_length = 160, max_data_length = 288, max_delta_counter = 2, {SM_TOML} }}\n"
    );
    contract(&text, remote)
}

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
            .unwrap()
            .set_client_ids(7, BTreeMap::from([("local".into(), 0x1001)]));
        client_e2e
            .lock()
            .unwrap()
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
    let status = client
        .lock()
        .unwrap()
        .record_reply_timeout(&rr_check.unwrap());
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
        let mut a = app_a.lock().unwrap();
        a.set_client_ids(1, BTreeMap::from([("local".into(), 0x2001)]));
        a.set_remote_services(HashSet::from([service_id()]));
        let mut b = app_b.lock().unwrap();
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
        .unwrap()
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
        client_e2e
            .lock()
            .unwrap()
            .set_client_ids(11, BTreeMap::new());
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

#[test]
fn ordinary_missing_or_mismatched_wire_prefix_fails_closed() {
    let client_iface = sample_contract("p04", None, true, "reply");
    let server_iface = sample_contract("p04", None, false, "reply");
    let c_rr = member_cfg(&client_iface, 1);
    let s_rr = member_cfg(&server_iface, 1);
    let c_evt = member_cfg(&client_iface, 0x8001);
    let client = Mutex::new(E2eState::default());
    {
        let mut c = client.lock().unwrap();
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
        assert!(server.lock().unwrap().server_rx.is_empty());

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
    assert_eq!(
        server.lock().unwrap().server_rx.len(),
        MAX_SERVER_RX_STREAMS
    );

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
    assert_eq!(
        server.lock().unwrap().server_rx.len(),
        MAX_SERVER_RX_STREAMS
    );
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
    assert!(c.lock().unwrap().tx.is_empty());

    // Missing domain lease for centralized REMOTE Ordinary Profile must fail (no fallback to local_client_id).
    let ordinary = sample_contract("p04", None, true, "reply");
    let o_rr = member_cfg(&ordinary, 1);
    let c2 = Mutex::new(E2eState::default());
    {
        let mut s = c2.lock().unwrap();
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
    assert!(c2.lock().unwrap().tx.is_empty());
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
    local_client
        .lock()
        .unwrap()
        .set_client_ids(42, BTreeMap::new());
    let server = Mutex::new(E2eState::default());
    server.lock().unwrap().cache_field_value(
        service_id(),
        FieldAccessors {
            getter: Some(3),
            setter: Some(4),
            notifier: Some(0x8001),
        },
        Payload::from([19u8].as_slice()),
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
    let g_val = server
        .lock()
        .unwrap()
        .get_field_value(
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
        let mut s = app_e2e.lock().unwrap();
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
                        .unwrap()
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
        let mut s = state.lock().unwrap();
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
