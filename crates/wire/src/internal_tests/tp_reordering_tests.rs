use super::*;
fn original() -> Message {
    Message {
        service_id: 1,
        method_id: 2,
        client_id: 3,
        session_id: 4,
        interface_version: 1,
        message_type: message_type::REQUEST,
        return_code: 0,
        payload: (0..65536)
            .map(|n| (n % 251) as u8)
            .collect::<Vec<_>>()
            .into(),
    }
}
#[test]
fn captured_network_order_and_last_fragment_first_cover_every_byte() {
    for kind in [
        message_type::REQUEST,
        message_type::REQUEST_NO_RETURN,
        message_type::NOTIFICATION,
        message_type::RESPONSE,
        message_type::ERROR,
    ] {
        let message = Message {
            message_type: kind,
            return_code: u8::from(kind == message_type::ERROR),
            ..original()
        };
        let parts = fragments(
            &message,
            &TpConfig {
                datagram_budget: 1416,
            },
        )
        .unwrap();
        assert_eq!(parts.len(), 48);
        let captured: Vec<_> = (0..17).chain(41..48).chain(17..41).collect();
        let shuffled: Vec<_> = std::iter::once(47)
            .chain((0..47).step_by(2))
            .chain((1..47).step_by(2))
            .collect();
        for order in [captured, shuffled] {
            let mut receiver = Reassembler::new(200_000, 4, 1000);
            for (position, index) in order.into_iter().enumerate() {
                let result = receiver
                    .push(1, parts[index].clone(), position as u64)
                    .unwrap();
                if position == 47 {
                    assert_eq!(result, Some(message.clone()));
                } else {
                    assert!(result.is_none());
                }
            }
            assert_eq!(receiver.usage(), (0, 0));
        }
    }
}
#[test]
fn incompatible_terminal_offsets_and_session_changes_cannot_bridge_holes() {
    let parts = fragments(
        &original(),
        &TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap();
    let mut receiver = Reassembler::new(200_000, 4, 100);
    receiver.push(1, parts[47].clone(), 0).unwrap();
    let mut shorter = parts[46].clone();
    let mut payload = shorter.payload.to_vec();
    payload[3] &= !1;
    shorter.payload = payload.into();
    assert_eq!(receiver.push(1, shorter, 1), Err(Error::InvalidSegment));
    assert_eq!(receiver.usage(), (0, 0));
    receiver.push(1, parts[0].clone(), 2).unwrap();
    let replacement = Message {
        session_id: 5,
        ..parts[47].clone()
    };
    assert!(receiver.push(1, replacement, 3).unwrap().is_none());
    receiver.expire(103);
    assert_eq!(receiver.usage(), (0, 0));
}
