//! TP segmentation/reassembly boundaries, DTLS budget, timeouts, session supersede,
//! ByteBudget slice lifetime, TCP framing, and IndependentOracle negative self-tests.

use someipx_protocol::outbound::{
    OutboundAssociationCore, OutboundResponseDecision, OutboundWireHeader,
};
use someipx_protocol::time::{FineMonoTime, MonoTime};
use someipx_sim::oracle::{IndependentOracle, OracleCallOutcome, OracleTpKey};
use someipx_sim::scenario::{ConsumerSlot, EventKind, NodeId};
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::{ByteBudget, Bytes, Message, Reassembler, TcpDecoder, TpConfig, segment_parts};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn tp_boundaries_dtls_budget_timeouts_supersede_slice_lifetime_and_tcp_framing() {
    verify_tp_segmentation_boundaries();
    verify_tp_reassembly_timeouts_and_isolation();
    verify_tcp_decoder_framing();
}

fn verify_tp_segmentation_boundaries() {
    // Plain UDP boundaries: 1399, 1400 (single datagram), 1401 (2 TP segments: 1392 + 9),
    // and 4200B (4 segments: 1392 + 1392 + 1392 + 24), plus DTLS tightened budget (1360).
    let plain_cfg = TpConfig {
        datagram_budget: 1416,
    };
    let dtls_cfg = TpConfig {
        datagram_budget: 1360,
    };
    for (len, expect_tp, expect_nonfinal) in [
        (1399usize, false, 0usize),
        (1400, false, 0),
        (1401, true, 1392),
        (4200, true, 1392),
    ] {
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let msg = Message {
            service_id: 0x1234,
            method_id: 1,
            client_id: 0x42,
            session_id: 7,
            interface_version: 1,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: Bytes::from(payload),
        };
        let parts: Vec<_> = segment_parts(&msg, &plain_cfg).unwrap().collect();
        if !expect_tp {
            assert_eq!(parts.len(), 1);
            assert_eq!(parts[0].header().len(), 16);
        } else {
            assert!(parts.len() >= 2);
            for nonfinal in &parts[..parts.len() - 1] {
                assert_eq!(nonfinal.payload.len(), expect_nonfinal);
                assert_eq!(nonfinal.header().len(), 20);
            }
        }
    }
    // DTLS tightened plaintext budget: 1360 - 16 = 1344 direct cap, non-final = (1360 - 20)/16*16 = 1328!
    let dtls_msg = Message {
        service_id: 0x1234,
        method_id: 1,
        client_id: 0x42,
        session_id: 8,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: return_code::OK,
        payload: Bytes::from(vec![0x5a; 3000]),
    };
    let dtls_parts: Vec<_> = segment_parts(&dtls_msg, &dtls_cfg).unwrap().collect();
    assert_eq!(dtls_parts.len(), 3);
    assert_eq!(dtls_parts[0].payload.len(), 1328);
    assert_eq!(dtls_parts[1].payload.len(), 1328);
    assert_eq!(dtls_parts[2].payload.len(), 344);
}

fn verify_tp_reassembly_timeouts_and_isolation() {
    let mut oracle = IndependentOracle::new();
    let plain_cfg = TpConfig {
        datagram_budget: 1416,
    };
    let budget = ByteBudget::new(16 * 1024);
    let mut reasm_short = Reassembler::<u64>::with_budget(budget.clone(), 4, 50);
    let mut reasm_long = Reassembler::<u64>::new(16 * 1024, 4, 200);

    // Timeout boundaries for 50ms & 200ms: t-1 keeps entry, t==timeout expires it!
    let big_payload: Vec<u8> = (0..3000).map(|i| (i % 239) as u8).collect();
    let big_msg = Message {
        service_id: 0x1234,
        method_id: 1,
        client_id: 0x42,
        session_id: 9,
        interface_version: 1,
        message_type: message_type::RESPONSE,
        return_code: return_code::OK,
        payload: Bytes::from(big_payload.clone()),
    };
    let segs: Vec<Vec<u8>> = segment_parts(&big_msg, &plain_cfg)
        .unwrap()
        .map(|s| s.encode())
        .collect();
    assert_eq!(segs.len(), 3);

    // Feed only seg 0 at t=100ms into both reassemblers.
    let m0 = someipx_wire::decode_datagram(&segs[0], 4096, Default::default())
        .pop()
        .unwrap()
        .unwrap();
    assert!(reasm_short.push(1, m0.clone(), 100).unwrap().is_none());
    assert!(reasm_long.push(1, m0, 100).unwrap().is_none());
    reasm_short.expire(149);
    assert_eq!(
        reasm_short.usage().0,
        1,
        "50ms timeout at +49ms must retain assembly"
    );
    reasm_short.expire(150);
    assert_eq!(
        reasm_short.usage().0,
        0,
        "50ms timeout at +50ms (==) must expire"
    );
    assert_eq!(budget.used(), 0);
    reasm_long.expire(299);
    assert_eq!(
        reasm_long.usage().0,
        1,
        "200ms timeout at +199ms must retain assembly"
    );
    reasm_long.expire(300);
    assert_eq!(
        reasm_long.usage().0,
        0,
        "200ms timeout at +200ms (==) must expire"
    );

    // Descending arrival via `push_borrowed`, verified by IndependentOracle + slice lifetime +
    // actual routing into `OutboundAssociationCore`!
    let tp_key = OracleTpKey {
        dest: NodeId::EcuB,
        dest_port: 33001,
        source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)), 31501),
        service_id: 0x1234,
        method_id: 1,
        client_id: 0x42,
        interface_version: 1,
        base_type: message_type::RESPONSE,
    };
    oracle.register_tp_original(tp_key, 9, big_payload.clone());
    let mut assembled = None;
    for raw in segs.iter().rev() {
        let (hdr, body) = Message::decode_borrowed(raw, 4096, Default::default()).unwrap();
        let h = u32::from_be_bytes(body[..4].try_into().unwrap());
        let off = (h & !15) as usize;
        let more = (h & 1) != 0;
        let out = reasm_short.push_borrowed(1, hdr, body, 500).unwrap();
        oracle
            .observe_tp_segment(
                1,
                MonoTime::from_millis(500).unwrap(),
                tp_key,
                9,
                off,
                &body[4..],
                more,
                50,
                out.as_ref().map(|m| m.payload.as_ref()),
            )
            .unwrap();
        if out.is_some() {
            assembled = out;
        }
    }
    let delivered = assembled.expect("descending 3-segment TP must complete");
    assert_eq!(delivered.payload.as_ref(), big_payload.as_slice());
    // ByteBudget MUST remain charged while a 1-byte slice is held, then hit 0 when last slice drops!
    let tiny_slice = delivered.payload.slice(..1);
    assert_eq!(reasm_short.usage().0, 0);
    assert_eq!(budget.used(), big_payload.len());

    // Route reassembled TP response into real `OutboundAssociationCore` call correlation!
    let mut assoc = OutboundAssociationCore::new(9, 16, 4);
    let (pkey, job_id) = assoc.allocate_request_ids(0x1234, 1, 0x42, None).unwrap();
    assert_eq!(pkey.session_id, 9);
    assoc.insert_pending(
        pkey,
        job_id,
        1,
        false,
        FineMonoTime::from_nanos(900_000_000),
        None,
    );
    assert!(assoc.mark_send_completed(pkey, job_id, FineMonoTime::from_nanos(400_000_000)));
    let dec = assoc.on_response(
        &OutboundWireHeader {
            service_id: delivered.service_id,
            method_id: delivered.method_id,
            client_id: delivered.client_id,
            session_id: delivered.session_id,
            interface_version: delivered.interface_version,
            message_type: delivered.message_type,
            return_code: delivered.return_code,
        },
        FineMonoTime::from_nanos(500_000_000),
        FineMonoTime::from_nanos(500_000_000),
    );
    assert!(matches!(dec, OutboundResponseDecision::Complete { .. }));
    drop(delivered);
    assert_eq!(
        budget.used(),
        big_payload.len(),
        "slice still pins ByteBudget"
    );
    drop(tiny_slice);
    assert_eq!(
        budget.used(),
        0,
        "dropping final slice releases ByteBudget to 0"
    );

    // Same-key Session supersede + cross-peer isolation: peer 1 session 10 superseded by session 11
    // while peer 2 session 10 completes undisturbed!
    let mut m_p1_s10 = big_msg.clone();
    m_p1_s10.session_id = 10;
    let mut m_p1_s11 = big_msg;
    m_p1_s11.session_id = 11;
    let s10_parts: Vec<_> = segment_parts(&m_p1_s10, &plain_cfg)
        .unwrap()
        .map(|s| Message::decode_owned(s.encode().into(), 4096, Default::default()).unwrap())
        .collect();
    let s11_parts: Vec<_> = segment_parts(&m_p1_s11, &plain_cfg)
        .unwrap()
        .map(|s| Message::decode_owned(s.encode().into(), 4096, Default::default()).unwrap())
        .collect();
    assert!(
        reasm_short
            .push(1, s10_parts[0].clone(), 600)
            .unwrap()
            .is_none()
    );
    assert!(
        reasm_short
            .push(2, s10_parts[0].clone(), 600)
            .unwrap()
            .is_none()
    );
    // Peer 1 receives session 11 -> supersedes peer 1's incomplete session 10!
    assert!(
        reasm_short
            .push(1, s11_parts[0].clone(), 601)
            .unwrap()
            .is_none()
    );
    assert!(
        reasm_short
            .push(1, s11_parts[1].clone(), 601)
            .unwrap()
            .is_none()
    );
    let done_p1 = reasm_short
        .push(1, s11_parts[2].clone(), 601)
        .unwrap()
        .unwrap();
    assert_eq!(done_p1.session_id, 11);
    drop(done_p1);
    // Peer 2's session 10 was isolated and completes cleanly!
    assert!(
        reasm_short
            .push(2, s10_parts[1].clone(), 602)
            .unwrap()
            .is_none()
    );
    let done_p2 = reasm_short
        .push(2, s10_parts[2].clone(), 602)
        .unwrap()
        .unwrap();
    assert_eq!(done_p2.session_id, 10);
    drop(done_p2);
    assert_eq!(reasm_short.usage(), (0, 0));
}

fn verify_tcp_decoder_framing() {
    // TcpDecoder framing: split headers (1B, 7B, 15B), split body, multi-frame push, half-frame EOF!
    let f1 = Message {
        service_id: 0x1234,
        method_id: 2,
        client_id: 1,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::REQUEST,
        return_code: return_code::OK,
        payload: Bytes::from(vec![0x11; 40]),
    };
    let f2 = Message {
        session_id: 2,
        payload: Bytes::from(vec![0x22; 60]),
        ..f1.clone()
    };
    let mut combined = f1.encode().unwrap();
    combined.extend_from_slice(&f2.encode().unwrap());
    for split in [1usize, 7, 15, 16, 25, combined.len()] {
        let mut dec = TcpDecoder::new(4096, Default::default());
        let mut got = Vec::new();
        for chunk in combined.chunks(split) {
            got.extend(dec.push(chunk).unwrap());
        }
        assert_eq!(got, vec![f1.clone(), f2.clone()]);
        dec.finish().unwrap();
    }
    // Half-frame EOF fails `finish()` and never leaks into a fresh connection decoder.
    let mut half_dec = TcpDecoder::new(4096, Default::default());
    assert!(half_dec.push(&combined[..20]).unwrap().is_empty());
    assert!(half_dec.finish().is_err());
    let mut fresh_dec = TcpDecoder::new(4096, Default::default());
    assert_eq!(fresh_dec.push(&f2.encode().unwrap()).unwrap(), vec![f2]);
}

#[test]
fn independent_oracle_negative_self_tests_detect_all_defect_classes() {
    let mut o = IndependentOracle::new();
    let t = MonoTime::from_micros(5_000);

    // 1. Unauthorized notification recipient & missing exact recipient detected.
    o.record_subscribe(1, ConsumerSlot::RemoteC1, &[EventKind::EvA]);
    let err = o
        .check_notification_delivery(
            1,
            t,
            NodeId::EcuB,
            EventKind::EvA,
            1,
            false,
            &BTreeSet::from([99]),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "notification_recipient_authorization");
    let err = o
        .check_notification_delivery(
            1,
            t,
            NodeId::EcuB,
            EventKind::EvA,
            1,
            true,
            &BTreeSet::new(),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "notification_exact_recipients");

    // 2. Stale pre-restart notification detected AFTER ECU-B observes reboot.
    o.on_ecu_b_observed_reboot(2);
    let err = o
        .check_notification_delivery(
            2,
            t,
            NodeId::EcuB,
            EventKind::EvA,
            1,
            false,
            &BTreeSet::from([1]),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "stale_pre_restart_notification_blocked");

    // 3. Cross-domain leakage & Field cached-value corruption detected.
    let err = o
        .check_notification_delivery(
            3,
            t,
            NodeId::EcuC,
            EventKind::EvA,
            2,
            true,
            &BTreeSet::from([1]),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "cross_domain_isolation");
    o.record_field_initial(0x55);
    assert_eq!(
        o.check_field_value(3, t, "getter", Some(!0x55u8))
            .unwrap_err()
            .property,
        "field_cached_value_exact_match"
    );

    // 4. Duplicate & missing call termination, late success at deadline, early reply,
    // return_code mismatch, FF premature completion, and FF reply.
    let dl = MonoTime::from_micros(10_000);
    o.record_call_admitted(4, t, 10, false, dl, Some(0), Some(vec![1, 2]))
        .unwrap();
    o.record_call_written(10, FineMonoTime::from_nanos(5_000_500));
    let err = o
        .check_call_terminal(
            5,
            t,
            10,
            OracleCallOutcome::ResponseOk,
            Some(FineMonoTime::from_nanos(5_000_499)),
            Some(&[1, 2]),
        )
        .unwrap_err();
    assert_eq!(err.property, "call_send_before_receive");

    let err = o
        .check_call_terminal(
            5,
            t,
            10,
            OracleCallOutcome::ResponseError(1),
            Some(FineMonoTime::from_nanos(5_000_500)),
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "call_return_code_exact_match");

    let err = o
        .check_call_terminal(
            6,
            dl,
            10,
            OracleCallOutcome::ResponseOk,
            None,
            Some(&[1, 2]),
        )
        .unwrap_err();
    assert_eq!(err.property, "call_deadline_boundary");

    o.check_call_terminal(
        7,
        t,
        10,
        OracleCallOutcome::ResponseOk,
        Some(FineMonoTime::from_nanos(5_000_500)),
        Some(&[1, 2]),
    )
    .unwrap();
    let err = o
        .check_call_terminal(8, t, 10, OracleCallOutcome::Timeout, None, None)
        .unwrap_err();
    assert_eq!(err.property, "call_single_terminal");

    o.record_call_admitted(9, t, 11, true, dl, None, None)
        .unwrap();
    let err = o
        .check_call_terminal(10, t, 11, OracleCallOutcome::FfSent, None, None)
        .unwrap_err();
    assert_eq!(err.property, "ff_send_before_completion");
    let err = o
        .check_call_terminal(10, t, 11, OracleCallOutcome::ResponseOk, None, None)
        .unwrap_err();
    assert_eq!(err.property, "ff_no_business_response");
    assert_eq!(
        o.check_all_calls_terminated(11, t).unwrap_err().property,
        "call_no_missing_termination"
    );

    // 5. Corrupted / premature TP reassembly detected.
    let tp_key = OracleTpKey {
        dest: NodeId::EcuB,
        dest_port: 33001,
        source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)), 31501),
        service_id: 0x1234,
        method_id: 1,
        client_id: 1,
        interface_version: 1,
        base_type: message_type::RESPONSE,
    };
    let err = o
        .observe_tp_segment(12, t, tp_key, 1, 0, &[0u8; 16], true, 100, Some(&[0u8; 16]))
        .unwrap_err();
    assert_eq!(err.property, "tp_no_premature_delivery");

    // 6. Resource leak & double release detected.
    o.acquire_resource("call_b", "op=99", 1);
    o.record_call_written(11, FineMonoTime::from_nanos(5_000_600));
    o.check_call_terminal(13, t, 11, OracleCallOutcome::FfSent, None, None)
        .unwrap();
    assert_eq!(
        o.check_quiescent_baseline(14, t, &[]).unwrap_err().property,
        "resource_zero_baseline"
    );
    o.release_resource(15, t, "call_b", "op=99", 1).unwrap();
    assert_eq!(
        o.release_resource(16, t, "call_b", "op=99", 1)
            .unwrap_err()
            .property,
        "resource_no_double_release"
    );
    assert_eq!(
        o.check_quiescent_baseline(17, t, &[("tp_bytes", 16)])
            .unwrap_err()
            .property,
        "resource_container_baseline"
    );
}
