use super::*;
fn m(n: usize) -> Message {
    Message {
        service_id: 1,
        method_id: 2,
        client_id: 3,
        session_id: 4,
        interface_version: 1,
        message_type: message_type::REQUEST,
        return_code: return_code::OK,
        payload: (0..n).map(|x| x as u8).collect::<Vec<_>>().into(),
    }
}
#[test]
fn mtu_budget_sweep() {
    for budget in [64, 256, 1400, 1472] {
        for n in [0, 1, 48, 49, 255, 1399, 1400, 1401, 4096] {
            let original = m(n);
            let c = TpConfig {
                datagram_budget: budget,
            };
            let parts = fragments(&original, &c).unwrap();
            let mut r = Reassembler::new(32768, 4, 100);
            let mut done = None;
            for p in parts {
                assert!(p.encode().unwrap().len() <= budget);
                done = r.push(0, p, 0).unwrap()
            }
            assert_eq!(done, Some(original));
        }
    }
}
#[test]
fn huge_offset_no_allocation() {
    let mut p = m(20);
    p.message_type |= message_type::TP_FLAG;
    let mut bytes = p.payload.to_vec();
    bytes[..4].copy_from_slice(&0xfffffff1u32.to_be_bytes());
    p.payload = bytes.into();
    let mut r = Reassembler::new(8192, 4, 100);
    assert_eq!(r.push(0, p, 0), Err(Error::TooLarge));
    assert_eq!(r.usage(), (0, 0));
}
#[test]
fn original_length_overflow_rejects_only_affected_message_before_allocation() {
    let mut r = Reassembler::new(usize::MAX, 2, 100);
    let first = Message {
        message_type: message_type::TP_FLAG,
        payload: [&1u32.to_be_bytes()[..], &[7; 16]].concat().into(),
        ..m(0)
    };
    r.push(1, first.clone(), 0).unwrap();
    r.push(2, first.clone(), 0).unwrap();
    assert_eq!(r.usage(), (2, 288));
    // Offset itself is representable. Eight bytes at that offset make
    // Length overflow, without allocating a multi-gigabyte input/output.
    let impossible = Message {
        payload: [&0xfffffff0u32.to_be_bytes()[..], &[9; 8]].concat().into(),
        ..first.clone()
    };
    assert_eq!(r.push(1, impossible, 1), Err(Error::TooLarge));
    assert_eq!(r.usage(), (1, 144));
    let final_segment = Message {
        payload: vec![0, 0, 0, 16, 9].into(),
        ..first
    };
    let completed = r.push(2, final_segment, 2).unwrap().unwrap();
    assert_eq!(&completed.payload[..], &[&[7; 16][..], &[9]].concat());
    drop(completed);
    assert_eq!(r.usage(), (0, 0));
}
#[test]
fn duplicate_overwrites_last_received() {
    let original = m(2000);
    let c = TpConfig {
        datagram_budget: 1472,
    };
    let parts = fragments(&original, &c).unwrap();
    let mut r = Reassembler::new(32768, 4, 100);
    r.push(0, parts[0].clone(), 0).unwrap();
    let mut changed = parts[0].clone();
    let mut bytes = changed.payload.to_vec();
    bytes[4] = 99;
    changed.payload = bytes.into();
    r.push(0, changed, 1).unwrap();
    let out = r.push(0, parts[1].clone(), 2).unwrap().unwrap();
    assert_eq!(out.payload[0], 99);
    assert_eq!(&out.payload[1..], &original.payload[1..]);
}
