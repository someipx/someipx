use super::*;
fn msg(n: usize) -> Message {
    Message {
        service_id: 1,
        method_id: 2,
        client_id: 3,
        session_id: 4,
        interface_version: 1,
        message_type: message_type::REQUEST,
        return_code: return_code::OK,
        payload: (0..n).map(|i| i as u8).collect::<Vec<_>>().into(),
    }
}
fn cfg() -> TpConfig {
    TpConfig {
        datagram_budget: 1416,
    }
}
#[test]
fn configured_inactivity_deadline_is_inclusive_and_reclaims_isolated_sessions() {
    // Independent TP bytes: 16 bytes at offset 0 with More=1, then one at 16.
    let first = Message {
        message_type: 0x20,
        payload: [&[0, 0, 0, 1][..], &[7; 16]].concat().into(),
        ..msg(0)
    };
    let last = Message {
        payload: vec![0, 0, 0, 16, 9].into(),
        ..first.clone()
    };
    for timeout in [80, 240] {
        let mut receiver = Reassembler::new(4096, 2, timeout);
        receiver.push(1, first.clone(), 0).unwrap();
        receiver.push(2, first.clone(), timeout / 2).unwrap();
        receiver.expire(timeout - 1);
        assert_eq!(receiver.usage().0, 2);
        receiver.expire(timeout);
        assert_eq!(receiver.usage().0, 1);
        let complete = receiver.push(2, last.clone(), timeout).unwrap().unwrap();
        assert_eq!(&complete.payload[..], &[&[7; 16][..], &[9]].concat());
        drop(complete);
        assert_eq!(receiver.usage(), (0, 0));
        receiver.push(1, first.clone(), 2 * timeout).unwrap();
        // An accepted fragment refreshes inactivity, including duplicates.
        receiver.push(1, first.clone(), 3 * timeout - 1).unwrap();
        receiver.expire(4 * timeout - 2);
        assert_eq!(receiver.usage().0, 1);
        receiver.expire(4 * timeout - 1);
        assert_eq!(receiver.usage(), (0, 0));
        receiver.push(1, first.clone(), 5 * timeout).unwrap();
        assert!(
            receiver
                .push(1, last.clone(), 6 * timeout)
                .unwrap()
                .is_none()
        );
        receiver.expire(7 * timeout);
        assert_eq!(receiver.usage(), (0, 0));
    }
}
#[test]
fn malformed_nonfinal_segment_cancels_only_its_assembly() {
    // Independently encoded TP words; no sender-under-test generates these.
    let first = Message {
        message_type: 0x20,
        payload: [&[0, 0, 0, 1][..], &[7; 16]].concat().into(),
        ..msg(0)
    };
    for malformed in [vec![0, 0, 0], vec![0, 0, 0, 17, 9]] {
        let mut receiver = Reassembler::new(4096, 4, 1000);
        receiver.push(1, first.clone(), 0).unwrap();
        receiver.push(2, first.clone(), 0).unwrap();
        let invalid = Message {
            payload: malformed.into(),
            ..first.clone()
        };
        assert_eq!(receiver.push(1, invalid, 1), Err(Error::InvalidSegment));
        assert_eq!(
            receiver.usage().0,
            1,
            "malformed TP must cancel its current assembly"
        );
        let last = Message {
            payload: vec![0, 0, 0, 16, 9].into(),
            ..first.clone()
        };
        assert!(receiver.push(1, last.clone(), 2).unwrap().is_none());
        let complete = receiver.push(2, last, 2).unwrap().unwrap();
        assert_eq!(&complete.payload[..], &[&[7; 16][..], &[9]].concat());
        drop(complete);
        receiver.expire(1002);
        assert_eq!(receiver.usage(), (0, 0));
    }
}
#[test]
fn reassembled_header_uses_last_arrival_return_code_and_clears_tp() {
    // PRS_SOMEIP_00745 / PRS_SOMEIP_00746, including descending order:
    // the last segment used is the completing arrival, not highest offset.
    for reverse in [false, true] {
        let mut pieces = vec![
            Message {
                message_type: 0xa0,
                return_code: 1,
                payload: [&[0, 0, 0, 1][..], &[7; 16]].concat().into(),
                ..msg(0)
            },
            Message {
                message_type: 0xa0,
                return_code: 2,
                payload: vec![0, 0, 0, 16, 9].into(),
                ..msg(0)
            },
        ];
        if reverse {
            pieces.reverse();
        }
        let expected_code = pieces[1].return_code;
        let mut receiver = Reassembler::new(4096, 1, 1000);
        assert!(receiver.push(1, pieces.remove(0), 0).unwrap().is_none());
        let output = receiver.push(1, pieces.remove(0), 1).unwrap().unwrap();
        assert_eq!(output.return_code, expected_code);
        assert_eq!(output.message_type, 0x80);
        assert_eq!(&output.payload[..], &[&[7; 16][..], &[9]].concat());
        assert_eq!(output.encode().unwrap()[4..8], 25u32.to_be_bytes());
    }
}
#[test]
fn boundaries_and_header() {
    assert_eq!(fragments(&msg(1400), &cfg()).unwrap().len(), 1);
    let p = fragments(&msg(1401), &cfg()).unwrap();
    assert_eq!(p.len(), 2);
    assert_eq!(&p[0].payload[..4], &1u32.to_be_bytes());
    assert_eq!(&p[1].payload[..4], &1392u32.to_be_bytes());
}
#[test]
fn automatic_tp_for_all_message_types_and_large_payloads() {
    let limit = 1024 * 1024;
    for kind in [0, 1, 2, 0x80, 0x81] {
        let config = TpConfig {
            datagram_budget: 1416,
        };
        for length in [0, 1399, 1400, 1401, 65536, limit] {
            let original = Message {
                message_type: kind,
                return_code: u8::from(kind == 0x81),
                ..msg(length)
            };
            let parts = fragments(&original, &config).unwrap();
            assert_eq!(parts.len() > 1, length > 1400);
            let mut reassembly = Reassembler::new(3 * limit, 1, 1000);
            let mut complete = None;
            for (index, part) in parts.iter().enumerate() {
                assert!(part.encode().unwrap().len() <= config.datagram_budget);
                assert_eq!(
                    part.message_type & message_type::TP_FLAG != 0,
                    length > 1400
                );
                if length > 1400 && index + 1 < parts.len() {
                    assert_eq!(part.payload.len() - 4, 1392);
                }
                complete = reassembly.push(1, part.clone(), 0).unwrap();
            }
            assert_eq!(complete, Some(original));
        }
    }
}
#[test]
fn both_orders() {
    for reverse in [false, true] {
        let m = msg(5880);
        let mut p = fragments(&m, &cfg()).unwrap();
        if reverse {
            p.reverse()
        }
        let mut r = Reassembler::new(20000, 3, 100);
        let mut result = None;
        for x in p {
            result = r.push(1, x, 0).unwrap()
        }
        assert_eq!(result, Some(m));
        assert_eq!(r.usage().1, 5880);
        drop(result);
        assert_eq!(r.usage(), (0, 0));
    }
}
#[test]
fn out_of_order_gaps_wait_for_missing_data_or_expire() {
    let original = msg(5000);
    let parts = fragments(&original, &cfg()).unwrap();
    let mut r = Reassembler::new(20000, 3, 100);
    // Last segment arrives before an interior hole: never deliver zero fill.
    for index in [0, 3, 2] {
        assert!(
            r.push(1, parts[index].clone(), index as u64)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(r.push(1, parts[1].clone(), 4).unwrap(), Some(original));
    assert_eq!(r.usage(), (0, 0));
    r.push(1, parts[3].clone(), 10).unwrap();
    r.push(1, parts[0].clone(), 20).unwrap();
    r.expire(119);
    assert_eq!(r.usage().0, 1);
    r.expire(120);
    assert_eq!(r.usage(), (0, 0));
}
#[test]
fn quota_and_peer_isolation() {
    let p = fragments(&msg(2000), &cfg()).unwrap();
    let mut r = Reassembler::new(1600, 3, 100);
    r.push(1, p[0].clone(), 0).unwrap();
    assert_eq!(r.usage().1, p[0].payload.len() - 4 + 128);
    assert_eq!(r.push(2, p[0].clone(), 0), Err(Error::ResourceExhausted));
    assert_eq!(r.usage().0, 1);
}
#[test]
fn next_expiry_tracks_earliest_deadline_and_handles_edge_cases() {
    let first = Message {
        message_type: 0x20,
        payload: [&[0, 0, 0, 1][..], &[7; 16]].concat().into(),
        ..msg(0)
    };
    let last = Message {
        payload: vec![0, 0, 0, 16, 9].into(),
        ..first.clone()
    };
    let plain = msg(8);

    let mut r = Reassembler::new(8192, 4, 100);
    assert_eq!(r.next_expiry, None);

    // First active assembly sets next_expiry; non-TP messages before deadline keep it intact.
    assert!(r.push(1, first.clone(), 10).unwrap().is_none());
    assert_eq!(r.next_expiry, Some(110));
    assert_eq!(r.push(9, plain.clone(), 50).unwrap(), Some(plain.clone()));
    assert_eq!(r.next_expiry, Some(110));
    assert_eq!(r.usage().0, 1);

    // Refreshing the sole active assembly advances next_expiry without waiting for a scan.
    assert!(r.push(1, first.clone(), 60).unwrap().is_none());
    assert_eq!(r.next_expiry, Some(160));

    // A later assembly keeps the earlier deadline; an earlier (non-monotonic) timestamp lowers it.
    assert!(r.push(2, first.clone(), 80).unwrap().is_none());
    assert_eq!(r.next_expiry, Some(160));
    assert!(r.push(3, first.clone(), 50).unwrap().is_none());
    assert_eq!(r.next_expiry, Some(150));

    // Non-TP traffic before 150 does not expire any entry; at 150 peer 3 expires and
    // next_expiry advances to peer 1's deadline (160).
    assert_eq!(r.push(9, plain.clone(), 149).unwrap(), Some(plain.clone()));
    assert_eq!(r.usage().0, 3);
    assert_eq!(r.push(9, plain.clone(), 150).unwrap(), Some(plain.clone()));
    assert_eq!(r.usage().0, 2);
    assert_eq!(r.next_expiry, Some(160));

    // Completing peer 1 leaves peer 2; at 160 the scan sees peer 2 alive and advances
    // next_expiry to 180; at 180 peer 2 expires and next_expiry becomes None.
    let done = r.push(1, last.clone(), 155).unwrap().unwrap();
    drop(done);
    assert_eq!(r.usage().0, 1);
    r.expire(160);
    assert_eq!(r.usage().0, 1);
    assert_eq!(r.next_expiry, Some(180));
    r.expire(179);
    assert_eq!(r.usage().0, 1);
    r.expire(180);
    assert_eq!(r.usage(), (0, 0));
    assert_eq!(r.next_expiry, None);

    // Zero timeout always expires on next expire call (even if `now < a.time`).
    let mut zero_timeout = Reassembler::new(8192, 2, 0);
    assert!(zero_timeout.push(1, first.clone(), 10).unwrap().is_none());
    assert_eq!(zero_timeout.next_expiry, Some(0));
    zero_timeout.expire(5);
    assert_eq!(zero_timeout.usage(), (0, 0));
    assert_eq!(zero_timeout.next_expiry, None);

    // Near-u64::MAX timestamps saturate next_expiry without panicking or premature expiry.
    let mut saturated = Reassembler::new(8192, 2, 100);
    assert!(saturated.push(1, first, u64::MAX - 10).unwrap().is_none());
    assert_eq!(saturated.next_expiry, Some(u64::MAX));
    saturated.expire(u64::MAX);
    assert_eq!(saturated.usage().0, 1);
    assert_eq!(saturated.next_expiry, Some(u64::MAX));
}
