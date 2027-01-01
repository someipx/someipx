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

#[test]
fn tp_batch_preserves_admission_boundary_and_releases_exactly_once() {
    let first = small_fragment(1, false);
    let header = Message {
        payload: Bytes::new(),
        ..first.clone()
    };
    let next = |offset: u32| {
        let mut body = first.payload.to_vec();
        body[..4].copy_from_slice(&(offset | 1).to_be_bytes());
        body
    };
    let second = next(16);
    let third = next(32);
    let mut last = next(48);
    last[3] &= !1;
    let mut r = Reassembler::new(ASSEMBLY_OVERHEAD + 32, 1, 100);
    r.push(1, first.clone(), 0).unwrap();
    assert_eq!(r.extend_contiguous(1, &header, &[&second, &third], 0), 0);
    assert_eq!(r.usage(), (1, ASSEMBLY_OVERHEAD + 16));
    assert_eq!(r.push_borrowed(1, header.clone(), &second, 0), Ok(None));
    assert_eq!(
        r.push_borrowed(1, header.clone(), &third, 0),
        Err(Error::ResourceExhausted)
    );
    assert_eq!(r.usage(), (0, 0));

    let mut r = Reassembler::new(ASSEMBLY_OVERHEAD + 64, 1, 100);
    r.push(1, first, 0).unwrap();
    assert_eq!(
        r.extend_contiguous(1, &header, &[&second, &third, &last], 0),
        2
    );
    assert_eq!(r.usage(), (1, ASSEMBLY_OVERHEAD + 48));
    let completed = r.push_borrowed(1, header, &last, 0).unwrap().unwrap();
    assert_eq!(completed.payload.as_ref(), &[1; 64]);
    let slice = completed.payload.slice(0..1);
    drop(completed);
    assert_eq!(r.usage(), (0, 64));
    drop(slice);
    assert_eq!(r.usage(), (0, 0));
}

#[test]
fn tp_batch_stops_at_gaps_overlaps_invalid_segments_and_expiry() {
    let first = small_fragment(1, false);
    let header = Message {
        payload: Bytes::new(),
        ..first.clone()
    };
    let mut second = first.payload.to_vec();
    second[3] = 0x1f; // PRS_SOMEIP_00726 ignores reserved bits.
    let mut gap = second.clone();
    gap[3] = 0x31;
    let mut r = Reassembler::new(4096, 2, 10);
    r.push(1, first.clone(), 4).unwrap();
    assert_eq!(r.extend_contiguous(2, &header, &[&second], 4), 0);
    assert_eq!(
        r.extend_contiguous(
            1,
            &Message {
                session_id: 2,
                ..header.clone()
            },
            &[&second],
            4
        ),
        0
    );
    assert_eq!(r.extend_contiguous(1, &header, &[&second], 5), 0);
    for invalid in [
        &gap[..],
        &first.payload,
        &second[..3],
        &second[..4],
        &second[..19],
    ] {
        assert_eq!(r.extend_contiguous(1, &header, &[invalid, &second], 4), 0);
    }
    assert_eq!(r.extend_contiguous(1, &header, &[&second, &second], 4), 1);
    r.push_borrowed(1, header.clone(), &gap, 4).unwrap();
    let mut missing = second.clone();
    missing[3] = 0x21;
    assert_eq!(r.extend_contiguous(1, &header, &[&missing], 4), 0);
    r.expire(14);
    assert_eq!(r.usage(), (0, 0));
    let mut immediate = Reassembler::new(4096, 1, 0);
    immediate.push(1, first, 0).unwrap();
    assert_eq!(immediate.extend_contiguous(1, &header, &[&second], 0), 0);
}

#[test]
fn in_order_capacity_hint_preserves_budget_accounting_and_adapts() {
    let mut r = Reassembler::new(128 * 1024, 2, 100);
    let large = Message {
        service_id: 0x6a61,
        method_id: 0x8001,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: 0,
        payload: Bytes::from(vec![0x5a; 65536]),
    };
    let tp = TpConfig {
        datagram_budget: 1416,
    };
    let mut completed = None;
    for part in segment_parts(&large, &tp).unwrap() {
        let raw = part.encode();
        let (header, payload) =
            Message::decode_borrowed(&raw, usize::MAX, Default::default()).unwrap();
        if let Some(msg) = r.push_borrowed(1, header, payload, 1).unwrap() {
            completed = Some(msg);
        }
    }
    let completed = completed.expect("64 KiB message completes");
    assert_eq!(completed.payload, large.payload);
    assert_eq!(r.last_in_order_len, 65536);
    drop(completed);
    assert_eq!(r.usage(), (0, 0));

    // A smaller multi-segment message updates the hint downward and releases all budget.
    let small = Message {
        session_id: 2,
        payload: Bytes::from(vec![0x33; 4096]),
        ..large
    };
    let mut completed_small = None;
    for part in segment_parts(&small, &tp).unwrap() {
        let raw = part.encode();
        let (header, payload) =
            Message::decode_borrowed(&raw, usize::MAX, Default::default()).unwrap();
        if let Some(msg) = r.push_borrowed(1, header, payload, 2).unwrap() {
            completed_small = Some(msg);
        }
    }
    let completed_small = completed_small.expect("4 KiB message completes");
    assert_eq!(completed_small.payload, small.payload);
    assert_eq!(r.last_in_order_len, 4096);
    drop(completed_small);
    assert_eq!(r.usage(), (0, 0));
}

#[test]
fn capacity_hint_charges_each_live_buffer_and_falls_back_for_other_peers() {
    let mut r = Reassembler::new(128 * 1024, 4, 100);
    let large = Message {
        payload: vec![5; 65536].into(),
        ..message()
    };
    let parts = fragments(
        &large,
        &TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap();
    for part in &parts {
        drop(r.push(1, part.clone(), 0).unwrap());
    }
    assert_eq!(r.last_in_order_len, 65536);
    assert_eq!(r.usage(), (0, 0));

    for peer in 2..=5 {
        assert_eq!(r.push(peer, parts[0].clone(), 1), Ok(None));
        let retained: usize = r
            .entries
            .values()
            .map(|a| a.in_order_buf.capacity() + ASSEMBLY_OVERHEAD)
            .sum();
        assert_eq!(r.usage().1, retained);
        assert!(retained <= 128 * 1024);
    }
    // Only the first peer could reserve the hint. Its next batch uses
    // already charged capacity, while the other peers can still progress.
    let charged = 65536 + ASSEMBLY_OVERHEAD + 3 * (1392 + ASSEMBLY_OVERHEAD);
    assert_eq!(r.usage(), (4, charged));
    assert_eq!(
        r.extend_contiguous(2, &parts[0], &[&parts[1].payload, &parts[2].payload], 1),
        2
    );
    assert_eq!(r.usage(), (4, charged));
    r.push(3, parts[1].clone(), 2).unwrap();
    assert_eq!(r.usage(), (4, charged + 1392));
    r.expire(102);
    assert_eq!(r.usage(), (0, 0));
}

#[test]
fn spare_capacity_is_reclaimed_on_completion_and_before_spilling() {
    let mut r = Reassembler::new(4096 + ASSEMBLY_OVERHEAD, 1, 100);
    let parts = fragments(
        &message(),
        &TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap();
    r.last_in_order_len = 4096;
    r.push(1, parts[0].clone(), 0).unwrap();
    assert_eq!(r.usage(), (1, 4096 + ASSEMBLY_OVERHEAD));
    let completed = r.push(1, parts[1].clone(), 1).unwrap().unwrap();
    let slice = completed.payload.slice(..1);
    drop(completed);
    assert_eq!(r.usage(), (0, 2000));
    drop(slice);
    assert_eq!(r.usage(), (0, 0));

    r.last_in_order_len = 4096;
    r.push(1, parts[0].clone(), 2).unwrap();
    // A repeat switches to the overlap path. It fits only after trimming.
    r.push(1, parts[0].clone(), 3).unwrap();
    assert_eq!(r.usage(), (1, 2 * (1392 + ASSEMBLY_OVERHEAD)));
    assert_eq!(r.push(1, parts[1].clone(), 4).unwrap(), Some(message()));
    assert_eq!(r.usage(), (0, 0));
}

#[test]
fn contiguous_growth_uses_exact_remaining_budget_if_doubling_would_fail() {
    let mut r = Reassembler::new(ASSEMBLY_OVERHEAD + 49, 1, 100);
    let mut part = small_fragment(1, false);
    for offset in [0u32, 16, 32] {
        part.payload = [&(offset | 1).to_be_bytes()[..], &[1; 16]].concat().into();
        assert_eq!(r.push(1, part.clone(), 0), Ok(None));
        assert_eq!(r.usage().1, ASSEMBLY_OVERHEAD + offset as usize + 16);
    }
    part.payload = vec![0, 0, 0, 48, 1].into();
    let complete = r.push(1, part, 0).unwrap().unwrap();
    assert_eq!(complete.payload.as_ref(), &[1; 49]);
    drop(complete);
    assert_eq!(r.usage(), (0, 0));
}

#[test]
fn b2_tp_128kib_budget_sample_70224_mixed_large_incomplete_small_and_huge_offset() {
    // 1) Independent check of the documented 128 KiB sample:
    //    65,536 + 3 * 1,392 + 4 * 128 = 70,224 bytes across 4 concurrent peers
    //    when peer 1's prior 64 KiB completion sets last_in_order_len = 65,536.
    let budget = ByteBudget::new(128 * 1024);
    let mut r = Reassembler::with_budget(budget.clone(), 8, 100);
    let large = Message {
        payload: vec![0x42; 65_536].into(),
        ..message()
    };
    let parts = fragments(
        &large,
        &TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap();
    let mut large_done = None;
    for part in &parts {
        if let Some(done) = r.push(1, part.clone(), 0).unwrap() {
            large_done = Some(done);
        }
    }
    drop(large_done);
    assert_eq!(budget.used(), 0);

    for peer in 2..=5 {
        assert_eq!(r.push(peer, parts[0].clone(), 1), Ok(None));
    }
    assert_eq!(r.usage(), (4, 70_224));
    r.expire(101);
    assert_eq!(r.usage(), (0, 0));

    // 2) Mixed concurrent workload on the same 128 KiB (131,072 B) budget:
    //    - Retained 1-byte slice of completed 65,536 B large message -> 65,536 B
    //    - Out-of-order incomplete TP assembly (2 fragments of 1,392 B):
    //      2 * (1,392 + 128) = 3,040 B -> cumulative 68,576 B
    //    - Small non-TP message consuming exact remaining 62,496 B -> 131,072 B
    //    - +1 B small message rejected, huge offset rejected without offset allocation
    let mut large_done = None;
    for part in &parts {
        if let Some(done) = r.push(10, part.clone(), 200).unwrap() {
            large_done = Some(done);
        }
    }
    let retained_slice = large_done.unwrap().payload.slice(0..1);
    assert_eq!(budget.used(), 65_536);

    assert_eq!(r.push(11, parts[2].clone(), 201), Ok(None));
    assert_eq!(r.push(11, parts[1].clone(), 201), Ok(None));
    assert_eq!(r.usage(), (1, 68_576));

    // Huge offset (0x7FFF_FFF0) exceeds budget capacity and must reject immediately
    // without allocating proportional to offset or disturbing active peer 11.
    let huge_offset = Message {
        message_type: message_type::TP_FLAG,
        payload: [&0x7FFF_FFF0u32.to_be_bytes()[..], &[0xee]].concat().into(),
        ..message()
    };
    assert_eq!(r.push(12, huge_offset, 202), Err(Error::ResourceExhausted));
    assert_eq!(r.usage(), (1, 68_576));

    // Small non-TP message fitting exact remaining 62,496 B succeeds; +1 B fails.
    let exact_small = Message {
        payload: vec![0x77; 62_496].into(),
        ..message()
    };
    let held_small = r.push(13, exact_small, 202).unwrap().unwrap();
    assert_eq!(budget.used(), 131_072);

    let one_byte_over = Message {
        payload: vec![0x88; 1].into(),
        ..message()
    };
    assert_eq!(
        r.push(14, one_byte_over, 202),
        Err(Error::ResourceExhausted)
    );
    assert_eq!(budget.used(), 131_072);

    // Unload in reverse order: small message -> OOO expiry -> last 1-byte slice.
    drop(held_small);
    assert_eq!(budget.used(), 68_576);
    r.expire(301);
    assert_eq!(r.usage(), (0, 65_536));
    drop(retained_slice);
    assert_eq!(budget.used(), 0);

    // Recovery: re-admit full 65,536 B TP message cleanly after unload.
    let mut recovered = None;
    for part in &parts {
        if let Some(done) = r.push(15, part.clone(), 400).unwrap() {
            recovered = Some(done);
        }
    }
    assert_eq!(recovered.unwrap().payload.len(), 65_536);
    assert_eq!(budget.used(), 0);
}
