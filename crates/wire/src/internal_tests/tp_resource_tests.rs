use super::*;
fn message() -> Message {
    Message {
        service_id: 1,
        method_id: 1,
        client_id: 1,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::REQUEST,
        return_code: return_code::OK,
        payload: vec![3; 2000].into(),
    }
}
fn small_fragment(client: u16, final_segment: bool) -> Message {
    let mut payload = if final_segment {
        16u32.to_be_bytes().to_vec()
    } else {
        1u32.to_be_bytes().to_vec()
    };
    payload.extend(vec![client as u8; if final_segment { 1 } else { 16 }]);
    Message {
        client_id: client,
        message_type: message_type::TP_FLAG,
        payload: payload.into(),
        ..message()
    }
}
#[test]
fn exact_completion_capacity_includes_other_clients_and_retained_outputs() {
    // In-order assembly accumulates directly in place: each client holds
    // 16 + 128 = 144 bytes after fragment 1; completing client 1 needs +1
    // byte (peak 289), then shrinks to its 17-byte retained output (144+17).
    for capacity in [288, 289] {
        let budget = ByteBudget::new(capacity);
        let mut r = Reassembler::with_budget(budget.clone(), 2, 100);
        r.push(1, small_fragment(1, false), 0).unwrap();
        r.push(1, small_fragment(2, false), 0).unwrap();
        assert_eq!(r.usage(), (2, 288));
        assert_eq!(
            r.push(1, small_fragment(3, false), 1),
            Err(Error::ResourceExhausted)
        );
        assert_eq!(r.usage(), (2, 288));
        let completed = r.push(1, small_fragment(1, true), 2);
        if capacity == 288 {
            assert_eq!(completed, Err(Error::ResourceExhausted));
            assert_eq!(r.usage(), (1, 144));
        } else {
            let completed = completed.unwrap().unwrap();
            assert_eq!(&completed.payload[..], &[1; 17]);
            assert_eq!(r.usage(), (1, 161));
            let retained = completed.payload.slice(..1);
            drop(completed);
            assert_eq!(budget.used(), 161);
            drop(retained);
            assert_eq!(budget.used(), 144);
        }
        let completed = r.push(1, small_fragment(2, true), 3).unwrap().unwrap();
        assert_eq!(&completed.payload[..], &[2; 17]);
        drop(completed);
        assert_eq!(r.usage(), (0, 0));
        // Exhaustion must neither consume a slot nor prevent later clients.
        r.push(1, small_fragment(3, false), 4).unwrap();
        r.expire(104);
        assert_eq!(r.usage(), (0, 0));
    }
}
#[test]
fn completion_allocation_exhaustion_releases_fragments_and_allows_recovery() {
    let original = message();
    let parts = fragments(
        &original,
        &TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap();
    // Out-of-order completion reuses the assembly reservation instead of taking a
    // second `end`-sized reservation: peak is sum(fragment_len) + fragments * 128
    // (608 + 128 + 1392 + 128 = 2256 bytes), then shrinks to 2000 on delivery.
    let mut exhausted = Reassembler::new(2255, 1, 100);
    assert!(exhausted.push(1, parts[1].clone(), 0).unwrap().is_none());
    assert_eq!(exhausted.usage(), (1, 608 + ASSEMBLY_OVERHEAD));
    assert_eq!(
        exhausted.push(1, parts[0].clone(), 0),
        Err(Error::ResourceExhausted)
    );
    assert_eq!(exhausted.usage(), (0, 0));
    let small = Message {
        payload: vec![1; 64].into(),
        ..original.clone()
    };
    let result = exhausted.push(1, small.clone(), 1).unwrap();
    assert_eq!(result, Some(small));
    assert_eq!(exhausted.usage(), (0, 64));
    drop(result);
    assert_eq!(exhausted.usage(), (0, 0));

    let mut exact = Reassembler::new(2256, 1, 100);
    assert!(exact.push(1, parts[1].clone(), 0).unwrap().is_none());
    let completed = exact.push(1, parts[0].clone(), 0).unwrap();
    assert_eq!(completed, Some(original));
    assert_eq!(exact.usage(), (0, 2000));
    drop(completed);
    assert_eq!(exact.usage(), (0, 0));
}
#[test]
fn out_of_order_large_message_within_budget_succeeds_without_double_reservation() {
    let budget_bytes = 80_000;
    let payload_len = 60_000; // 0.75 * budget
    let original = Message {
        payload: (0..payload_len)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>()
            .into(),
        ..message()
    };
    let parts = fragments(
        &original,
        &TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap();
    let count = parts.len();
    assert!(count > 40);

    // Reversed, interleaved, and spill-from-in-order patterns must all succeed.
    let reversed: Vec<_> = (0..count).rev().collect();
    let interleaved: Vec<_> = (1..count).step_by(2).chain((0..count).step_by(2)).collect();
    let spill_midway: Vec<_> = (0..10).chain((11..count).rev()).chain(Some(10)).collect();

    for order in [reversed, interleaved, spill_midway] {
        let mut r = Reassembler::new(budget_bytes, 1, 100);
        let mut delivered = None;
        for (tick, idx) in order.into_iter().enumerate() {
            let out = r.push(1, parts[idx].clone(), tick as u64).unwrap();
            if tick + 1 < count {
                assert!(out.is_none());
            } else {
                delivered = out;
            }
        }
        assert_eq!(delivered, Some(original.clone()));
        assert_eq!(r.usage(), (0, payload_len));
        drop(delivered);
        assert_eq!(r.usage(), (0, 0));
    }

    // PRS_SOMEIP_00752 last-arrival-wins still holds under tight budget.
    let mut r = Reassembler::new(budget_bytes, 1, 100);
    assert!(r.push(1, parts[count - 1].clone(), 0).unwrap().is_none());
    let mut modified_first = parts[0].clone();
    let mut bytes = modified_first.payload.to_vec();
    bytes[4] ^= 0xff;
    modified_first.payload = bytes.into();
    assert!(r.push(1, parts[0].clone(), 1).unwrap().is_none());
    assert!(r.push(1, modified_first, 2).unwrap().is_none());
    let mut delivered = None;
    for (i, part) in parts.iter().enumerate().take(count - 1).skip(1) {
        delivered = r.push(1, part.clone(), 3 + i as u64).unwrap();
    }
    let delivered = delivered.unwrap();
    assert_eq!(delivered.payload[0], original.payload[0] ^ 0xff);
    assert_eq!(&delivered.payload[1..], &original.payload[1..]);
    assert_eq!(r.usage(), (0, payload_len));
    drop(delivered);
    assert_eq!(r.usage(), (0, 0));

    // A single high-offset 1-byte fragment must not amplify retained bytes.
    let high_offset = Message {
        message_type: message_type::TP_FLAG,
        payload: [
            &((budget_bytes as u32 - 16) & !15).to_be_bytes()[..],
            &[0xaa],
        ]
        .concat()
        .into(),
        ..message()
    };
    assert!(r.push(1, high_offset, 0).unwrap().is_none());
    assert_eq!(r.usage(), (1, 1 + ASSEMBLY_OVERHEAD));
    r.expire(100);
    assert_eq!(r.usage(), (0, 0));
}
#[test]
fn reassembly_session_exhaustion_timeout_and_completed_output_are_accounted() {
    let original = message();
    let parts = fragments(
        &original,
        &TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap();
    let mut reassembly = Reassembler::new(8192, 1, 100);
    reassembly.push(1, parts[0].clone(), 0).unwrap();
    assert_eq!(
        reassembly.push(2, parts[0].clone(), 1),
        Err(Error::ResourceExhausted)
    );
    reassembly.expire(100);
    assert_eq!(reassembly.usage(), (0, 0));
    reassembly.push(2, parts[0].clone(), 100).unwrap();
    let complete = reassembly.push(2, parts[1].clone(), 100).unwrap();
    assert_eq!(complete, Some(original));
    assert_eq!(reassembly.usage(), (0, 2000));
    drop(complete);
    assert_eq!(reassembly.usage(), (0, 0));
}
