use super::*;
fn raw(kind: u8, session: u16, word: u32, data: &[u8], code: u8) -> Message {
    // Independent wire vector, not produced by segment_parts/encode.
    let mut bytes = vec![0, 1, 0, 2];
    bytes.extend_from_slice(&((12 + data.len()) as u32).to_be_bytes());
    bytes.extend_from_slice(&[0, 3]);
    bytes.extend_from_slice(&session.to_be_bytes());
    bytes.extend_from_slice(&[1, 1, kind | 0x20, code]);
    bytes.extend_from_slice(&word.to_be_bytes());
    bytes.extend_from_slice(data);
    Message::decode(&bytes, 4096, Default::default()).unwrap()
}
#[test]
fn obvious_errors_cancel_only_the_affected_key_for_all_message_kinds() {
    for kind in [0, 1, 2, 0x80, 0x81] {
        let code = u8::from(kind == message_type::ERROR);
        let first = raw(kind, 4, 1, &[7; 16], code);
        let mut malformed = vec![
            raw(kind, 0, 16, &[9], code),
            raw(kind, 4, 17, &[9], code),
            raw(kind, 4, 0xfffffff0, &[9], code),
        ];
        for length in 0..=4 {
            let mut short = first.clone();
            short.payload = short.payload.slice(..length);
            malformed.push(short);
        }
        for bad in malformed {
            let mut r = Reassembler::new(8192, 2, 100);
            r.push(1, first.clone(), 0).unwrap();
            r.push(2, first.clone(), 0).unwrap();
            assert!(r.push(1, bad, 1).is_err());
            assert_eq!(r.usage().0, 1);
            let other = r.push(2, raw(kind, 4, 16, &[9], code), 2).unwrap().unwrap();
            assert_eq!(&other.payload[..], &[&[7; 16][..], &[9]].concat());
            drop(other);
            assert_eq!(r.usage(), (0, 0));
        }
        for (first_word, first_data, bad_word, bad_data) in [
            (1, vec![7; 32], 16, vec![9]),
            (32, vec![7], 33, vec![9; 16]),
        ] {
            let mut r = Reassembler::new(8192, 2, 100);
            r.push(1, raw(kind, 4, first_word, &first_data, code), 0)
                .unwrap();
            assert!(matches!(
                r.push(1, raw(kind, 4, bad_word, &bad_data, code), 1),
                Err(Error::InvalidSegment)
            ));
            assert_eq!(r.usage(), (0, 0));
        }
    }
}
#[test]
fn all_message_kinds_share_tp_reassembly_invariants() {
    // PRS_SOMEIP_00747, PRS_SOMEIP_00752: orders and overwrite do not
    // depend on Request/FF/Notification/Response/Error dispatch roles.
    for kind in [0, 1, 2, 0x80, 0x81] {
        for reverse in [false, true] {
            let code = if kind >= 0x80 { 2 } else { 0 };
            let mut parts = vec![
                raw(kind, 4, 1 | 14, &[7; 16], code),
                raw(kind, 4, 16 | 1 | 14, &[8; 16], code),
                raw(kind, 4, 32 | 14, &[9], code),
            ];
            if reverse {
                parts.reverse();
            }
            if kind >= 0x80 {
                parts[2].return_code = 1;
            }
            let expected = parts[2].return_code;
            let mut r = Reassembler::new(8192, 2, 100);
            assert!(r.push(1, parts.remove(0), 0).unwrap().is_none());
            assert!(r.push(1, parts.remove(0), 1).unwrap().is_none());
            let done = r.push(1, parts.remove(0), 2).unwrap().unwrap();
            assert_eq!(done.message_type, kind);
            assert_eq!(done.return_code, expected);
            assert_eq!(&done.payload[..], &[&[7; 16][..], &[8; 16], &[9]].concat());
            drop(done);
            assert_eq!(r.usage(), (0, 0));
        }
        let code = if kind >= 0x80 { 1 } else { 0 };
        let mut r = Reassembler::new(8192, 2, 100);
        r.push(1, raw(kind, 4, 1, &[7; 32], code), 0).unwrap();
        r.push(1, raw(kind, 4, 17, &[8; 16], code), 1).unwrap();
        r.push(1, raw(kind, 4, 17, &[9; 16], code), 2).unwrap();
        let done = r.push(1, raw(kind, 4, 32, &[6], code), 3).unwrap().unwrap();
        assert_eq!(&done.payload[..], &[&[7; 16][..], &[9; 16], &[6]].concat());
        drop(done);
        assert_eq!(r.usage(), (0, 0));
        // New session discards old bytes; switching back cannot resurrect them.
        // PRS_SOMEIP_00742, PRS_SOMEIP_00750.
        let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = observed.clone();
        let mut r = Reassembler::new(8192, 2, 100).observe_failures(move |_, id, failure| {
            log.lock().unwrap().push((id.session, failure));
        });
        r.push(1, raw(kind, 10, 1, &[7; 16], code), 4).unwrap();
        assert!(
            r.push(1, raw(kind, 11, 16, &[9], code), 5)
                .unwrap()
                .is_none()
        );
        assert!(
            r.push(1, raw(kind, 10, 16, &[8], code), 6)
                .unwrap()
                .is_none()
        );
        r.expire(106);
        assert_eq!(r.usage(), (0, 0));
        assert_eq!(
            *observed.lock().unwrap(),
            vec![
                (10, ReassemblyFailure::SessionSuperseded { by_session: 11 }),
                (11, ReassemblyFailure::SessionSuperseded { by_session: 10 }),
                (10, ReassemblyFailure::InactivityTimeout),
            ]
        );
    }
}
