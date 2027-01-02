use super::*;
fn cfg(p: Profile, n: usize) -> ProfileConfig {
    use Profile::*;
    ProfileConfig {
        profile: p,
        data_id: match p {
            P22 => None,
            P11 => Some(0x123),
            P05 | P06 => Some(0x1234),
            _ => Some(0x0a0b0c0d),
        },
        data_id_list: (p == P22).then_some(std::array::from_fn(|i| (i + 1) as u8)),
        data_id_mode: (p == P11).then_some(DataIdMode::Both),
        offset: 0,
        data_length: Some(n as u64 * 8),
        min_data_length: None,
        max_data_length: None,
        max_delta_counter: 2,
    }
}
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
#[test]
fn foundation_examples_and_corruption() {
    use Profile::*;
    // R24-11 tables 6.21, 27, 33, 38, 43, 48, 57, 62, 74, 81, 88, 95.
    for (p, vector) in [
        (P04, "001000000a0b0c0d862b055600000000"),
        (P44, "001000000a0b0c0d862b055600000000"),
        (P05, "1cca000000000000"),
        (P06, "b155000800000000"),
        (P07, "1fb2e737fcedbcd900000018000000000a0b0c0d00000000"),
        (P08, "41494e5200000014000000000a0b0c0d00000000"),
        (P11, "cc00000000000000"),
        (P22, "0e00000000000000"),
        (P04m, "001400000a0b0c0dae674ca00012345600000000"),
        (P44m, "001400000a0b0c0dae674ca00012345600000000"),
        (
            P07m,
            "ae96a7d0a50175940000001c000000000a0b0c0d0012345600000000",
        ),
        (P08m, "6df05eba00000018000000000a0b0c0d0012345600000000"),
    ] {
        let expected = hex(vector);
        let cfg = cfg(p, expected.len());
        let stamp = Stamp {
            counter: 0,
            method: p.method().then_some(MethodHeader {
                kind: MethodKind::Request,
                source_id: 0x123456,
            }),
        };
        let kind = stamp.method.map(|m| m.kind);
        let mut buf = vec![0; expected.len()];
        cfg.protect(&mut buf, stamp).unwrap();
        assert_eq!(buf, expected, "{p:?}");
        assert_eq!(cfg.inspect(&buf, kind), Ok(stamp));
        for i in 0..buf.len() {
            buf[i] ^= 1;
            assert!(cfg.inspect(&buf, kind).is_err(), "{p:?} byte {i}");
            buf[i] ^= 1;
        }
        for cut in 0..buf.len() {
            assert_eq!(
                cfg.inspect(&buf[..cut], kind),
                Err(ProfileCheckStatus::Error),
                "{p:?}:{cut}"
            );
        }
        let mut extended = buf.clone();
        extended.push(0);
        assert_eq!(cfg.inspect(&extended, kind), Err(ProfileCheckStatus::Error));
        // For profiles carrying an explicit Length, repair the checksum after
        // changing Length. Rejection must not rely on a CRC mismatch.
        let length_byte = match p {
            P04 | P44 | P04m | P44m => Some(1),
            P06 => Some(3),
            P07 | P07m => Some(11),
            P08 | P08m => Some(7),
            P05 | P11 | P22 => None,
        };
        if let Some(i) = length_byte {
            let mut bad = buf.clone();
            bad[i] ^= 1;
            let (pos, width) = p.crc_field();
            let crc = cfg.crc(&bad, 0).to_be_bytes();
            bad[pos..pos + width].copy_from_slice(&crc[8 - width..]);
            assert_eq!(cfg.inspect(&bad, kind), Err(ProfileCheckStatus::Error));
        }
        profile_state_after_bad_headers(&cfg, stamp, buf.clone());
        let mut wrong = cfg.clone();
        if p == P22 {
            wrong.data_id_list.as_mut().unwrap()[0] ^= 1
        } else {
            *wrong.data_id.as_mut().unwrap() ^= 1
        }
        assert!(wrong.inspect(&buf, kind).is_err());
        let mut seq = Sequence::default();
        let check =
            |seq: &mut Sequence, counter| seq.check(&cfg, Some(Ok(Stamp { counter, ..stamp })));
        assert_eq!(check(&mut seq, 0), ProfileCheckStatus::Ok);
        assert_eq!(check(&mut seq, 0), ProfileCheckStatus::Repeated);
        assert_eq!(check(&mut seq, 2), ProfileCheckStatus::OkSomeLost);
        assert_eq!(
            check(&mut seq, p.counter_max()),
            ProfileCheckStatus::WrongSequence
        );
        assert_eq!(check(&mut seq, 0), ProfileCheckStatus::Ok);
        assert_eq!(seq.check(&cfg, None), ProfileCheckStatus::NoNewData);
    }
}
// Drive the state window through the decoder, not with invented check results.
fn profile_state_after_bad_headers(cfg: &ProfileConfig, mut stamp: Stamp, mut frame: Vec<u8>) {
    use ProfileCheckStatus as P;
    use SmState as S;
    let mut machine = StateMachine::new(SmConfig {
        window_size_valid: 2,
        window_size_init: 2,
        window_size_invalid: 2,
        min_ok_state_init: 1,
        min_ok_state_invalid: 2,
        min_ok_state_valid: 1,
        max_error_state_init: 0,
        max_error_state_valid: 0,
        max_error_state_invalid: 0,
        clear_to_invalid: true,
        transit_to_invalid_extended: false,
        combined_no_data_init_count: false,
    })
    .unwrap();
    let mut sequence = Sequence::default();
    let kind = stamp.method.map(|m| m.kind);
    let crc = cfg.profile.crc_field().0;
    for (counter, corrupt, expected, state) in [
        (0, false, P::Ok, S::Init),
        (1, false, P::Ok, S::Valid),
        (2, true, P::Error, S::Invalid),
        (1, false, P::Repeated, S::Invalid),
        (2, false, P::Ok, S::Invalid),
        (3, false, P::Ok, S::Valid),
    ] {
        stamp.counter = counter;
        cfg.protect(&mut frame, stamp).unwrap();
        if corrupt {
            frame[crc] ^= 1;
        }
        let status = sequence.check(cfg, Some(cfg.inspect(&frame, kind)));
        assert_eq!(
            (status, machine.step(status)),
            (expected, state),
            "{:?}",
            cfg.profile
        );
    }
}

#[test]
fn nibble_offset_and_method_response() {
    let mut cfg = cfg(Profile::P11, 16);
    cfg.offset = 64;
    cfg.data_id_mode = Some(DataIdMode::Nibble);
    let mut frame = [0; 16];
    cfg.protect(
        &mut frame,
        Stamp {
            counter: 0,
            method: None,
        },
    )
    .unwrap();
    assert_eq!(frame[8..10], [0x7d, 0x10]);
    frame[0] ^= 1;
    assert!(cfg.inspect(&frame, None).is_err());
    for (p, crc) in [
        (Profile::P04m, "2345570f"),
        (Profile::P44m, "2345570f"),
        (Profile::P07m, "09d9e80c47343202"),
        (Profile::P08m, "e0d24515"),
    ] {
        let cfg = self::cfg(p, p.header_bytes() + 4);
        let mut frame = vec![0; p.header_bytes() + 4];
        let request = Stamp {
            counter: 0,
            method: Some(MethodHeader {
                source_id: 0x123456,
                kind: MethodKind::Request,
            }),
        };
        cfg.protect(&mut frame, request.reply(true)).unwrap();
        let got = cfg
            .inspect(&frame, Some(MethodKind::ErrorResponse))
            .unwrap();
        assert!(got.matches_request(request));
        assert!(!got.matches_request(Stamp {
            counter: 1,
            ..request
        }));
        assert!(cfg.inspect(&frame, Some(MethodKind::Response)).is_err());
        let (pos, width) = p.crc_field();
        assert_eq!(frame[pos..pos + width], hex(crc));
    }
}
#[test]
fn state_window_recovery_and_no_data_timeout() {
    use ProfileCheckStatus as P;
    use SmState::*;
    let cfg = SmConfig {
        window_size_valid: 3,
        window_size_init: 3,
        window_size_invalid: 2,
        min_ok_state_init: 2,
        min_ok_state_invalid: 2,
        min_ok_state_valid: 1,
        max_error_state_init: 0,
        max_error_state_valid: 0,
        max_error_state_invalid: 0,
        clear_to_invalid: true,
        transit_to_invalid_extended: true,
        combined_no_data_init_count: false,
    };
    let mut sm = StateMachine::new(cfg.clone()).unwrap();
    for (p, state) in [
        (P::NoNewData, NoData),
        (P::Ok, Init),
        (P::Ok, Init),
        (P::OkSomeLost, Valid),
        (P::Error, Invalid),
        (P::Ok, Invalid),
        (P::WrongSequence, Invalid),
        (P::Ok, Invalid),
        (P::Ok, Valid),
    ] {
        assert_eq!(sm.step(p), state);
    }
    let mut sm = StateMachine::new(cfg).unwrap();
    for state in [NoData, NoData, Invalid] {
        assert_eq!(sm.step(P::NoNewData), state);
    }
}

#[test]
fn p22_all_ids_and_counter_wrap() {
    // Table 6.57. Choosing DataIDList[0] for every frame passes the first
    // golden vector but fails the other fifteen.
    let cfg = cfg(Profile::P22, 8);
    for (counter, crc) in [
        0x0e, 0x1b, 0x98, 0x31, 0x0d, 0x18, 0x9b, 0x65, 0x08, 0x1d, 0x9e, 0x37, 0x0b, 0x1e, 0x9d,
        0xcd,
    ]
    .into_iter()
    .enumerate()
    {
        let stamp = Stamp {
            counter: counter as u32,
            method: None,
        };
        let mut data = [0; 8];
        cfg.protect(&mut data, stamp).unwrap();
        assert_eq!((data[0], data[1]), (crc, counter as u8));
        assert_eq!(cfg.inspect(&data, None), Ok(stamp));
    }
    assert_eq!(Profile::P22.next_counter(15), 0);
    assert_eq!(Profile::P11.next_counter(14), 0);
}
#[test]
fn lengths_offsets_and_p44_above_p04_limit() {
    let stamp = Stamp {
        counter: 0,
        method: None,
    };
    let mut frame = vec![3; 65535];
    let mut cfg = cfg(Profile::P44, frame.len());
    cfg.offset = 8;
    cfg.protect(&mut frame, stamp).unwrap();
    assert_eq!(cfg.inspect(&frame, None), Ok(stamp));
    assert_eq!(frame[0], 3);
    frame[0] ^= 1;
    assert!(cfg.inspect(&frame, None).is_err());
    cfg.profile = Profile::P04;
    assert!(cfg.validate().is_err());
    cfg.profile = Profile::P44;
    cfg.data_length = Some(65536 * 8);
    assert!(cfg.validate().is_err());
    cfg.data_length = Some(96);
    assert!(cfg.validate().is_err());
    cfg.offset = 1;
    assert!(cfg.validate().is_err());
}

#[test]
fn ordinary_someip_checks_the_transmitted_request_id_type_and_return_code() {
    use Profile::*;
    for profile in [P04, P05, P06, P07, P08, P11, P22, P44] {
        for offset in [64, 80] {
            let mut cfg = cfg(profile, 8 + profile.header_bytes() + 4);
            cfg.offset = offset;
            let mut msg = crate::Message {
                service_id: 1,
                method_id: 2,
                client_id: 0x1345,
                session_id: 0x2468,
                interface_version: 3,
                message_type: crate::protocol::message_type::RESPONSE,
                return_code: 0,
                payload: bytes::Bytes::from_static(b"body"),
            };
            cfg.protect_message(&mut msg, Stamp::ordinary(3)).unwrap();
            let (body, stamp) = cfg.inspect_message(&msg);
            assert_eq!(body.as_ref(), b"body");
            assert_eq!(stamp.unwrap().counter, 3);
            let raw = msg.encode().unwrap();
            let at = (offset / 8 - 8) as usize;
            assert_eq!(&raw[16..16 + at], &b"body"[..at]);
            assert!(cfg.inspect(&raw[16..], None).is_err());
            for byte in 8..16 {
                let mut tampered = raw.clone();
                tampered[byte] ^= 1;
                assert!(
                    cfg.inspect(&tampered[8..], None).is_err(),
                    "{profile:?} byte {byte}"
                );
            }
            for changed in [
                crate::Message {
                    client_id: 0x1344,
                    ..msg.clone()
                },
                crate::Message {
                    session_id: 0x2469,
                    ..msg.clone()
                },
                crate::Message {
                    message_type: crate::protocol::message_type::ERROR,
                    ..msg.clone()
                },
                crate::Message {
                    return_code: 0xc0,
                    ..msg.clone()
                },
            ] {
                assert!(cfg.inspect_message(&changed).1.is_err());
            }
        }
    }
}

#[test]
fn method_message_offset_and_crc_are_relative_to_payload_for_all_four_profiles() {
    use crate::{Message, protocol::message_type};
    for p in [Profile::P04m, Profile::P07m, Profile::P08m, Profile::P44m] {
        let mut cfg = cfg(p, p.header_bytes() + 5);
        cfg.offset = 16;
        let mut message = Message {
            service_id: 9,
            method_id: 1,
            client_id: 77,
            session_id: 1,
            interface_version: 1,
            message_type: message_type::REQUEST,
            return_code: 0,
            payload: b"hello".as_slice().into(),
        };
        let stamp = Stamp {
            counter: 9,
            method: Some(MethodHeader {
                kind: MethodKind::Request,
                source_id: 44,
            }),
        };
        cfg.protect_message(&mut message, stamp).unwrap();
        assert_eq!(&message.payload[..2], b"he");
        assert_eq!(
            cfg.inspect(&message.payload, Some(MethodKind::Request)),
            Ok(stamp)
        );
        message.client_id += 1;
        message.session_id += 1;
        let (body, stamp_out) = cfg.inspect_message(&message);
        assert_eq!(body.as_ref(), b"hello");
        assert_eq!(stamp_out, Ok(stamp));
        message.message_type = message_type::RESPONSE;
        assert!(
            cfg.inspect_message(&message).1.is_err(),
            "method Message Result must match SOME/IP type"
        );
    }
}

#[test]
fn scatter_gather_all_12_profiles_match_legacy_concat_and_strip_zero_copy() {
    use Profile::*;
    let body = b"0123456789abcdef";
    let prefix = [0x12, 0x34, 0x00, 0x07, 0x01, 0x01, 0x00, 0x00];
    let all = [
        P04, P05, P06, P07, P08, P11, P22, P44, P04m, P07m, P08m, P44m,
    ];
    for profile in all {
        let is_method = profile.method();
        let p_opt = (!is_method).then_some(prefix);
        let p_len = if is_method { 0 } else { 8 };
        let hdr_len = profile.header_bytes();
        let stamp = if is_method {
            Stamp {
                counter: 5,
                method: Some(MethodHeader {
                    kind: MethodKind::Request,
                    source_id: 77,
                }),
            }
        } else {
            Stamp::ordinary(5)
        };
        let offsets: &[u32] = if profile == P11 {
            &[64]
        } else if is_method {
            &[0, 16]
        } else {
            &[64, 80]
        };
        for &offset in offsets {
            let mut c = cfg(profile, p_len + hdr_len + body.len());
            c.offset = offset;
            // Legacy concatenated path: build full region and call protect/inspect.
            let at = (offset as usize / 8) - p_len;
            let mut legacy = Vec::with_capacity(p_len + hdr_len + body.len());
            if let Some(p) = p_opt {
                legacy.extend_from_slice(&p);
            }
            legacy.extend_from_slice(&body[..at]);
            legacy.resize(legacy.len() + hdr_len, 0);
            legacy.extend_from_slice(&body[at..]);
            c.protect(&mut legacy, stamp).unwrap();
            let expected_wire = &legacy[p_len..];

            // Scatter-gather path must produce byte-for-byte identical output.
            let sg = c.protect_with_prefix(p_opt.as_ref(), body, stamp).unwrap();
            assert_eq!(sg.as_slice(), expected_wire, "{profile:?} offset={offset}");
            assert_eq!(c.header_range(sg.len()), Ok(at..at + hdr_len));
            assert_eq!(c.header_range(at + hdr_len - 1), Err(Error::Length));

            // Zero-copy stack header protection matches protect_with_prefix at offset 0
            // and rejects non-zero payload offsets cleanly.
            if at == 0 {
                let (hdr_buf, len) = c
                    .protect_header_at_zero(p_opt.as_ref(), body, stamp)
                    .unwrap();
                assert_eq!(len, hdr_len);
                assert_eq!(&hdr_buf[..len], &expected_wire[..hdr_len], "{profile:?}");
                assert_eq!(&expected_wire[hdr_len..], body, "{profile:?}");
                let wrong_prefix = is_method.then_some(prefix);
                assert_eq!(
                    c.protect_header_at_zero(wrong_prefix.as_ref(), body, stamp),
                    Err(Error::Configuration)
                );
            } else {
                assert_eq!(
                    c.protect_header_at_zero(p_opt.as_ref(), body, stamp),
                    Err(Error::Configuration)
                );
            }

            let expected_kind = is_method.then_some(MethodKind::Request);
            assert_eq!(c.inspect(&legacy, expected_kind), Ok(stamp));
            assert_eq!(
                c.inspect_with_prefix(p_opt.as_ref(), &sg, expected_kind),
                Ok((at, at + hdr_len, stamp)),
                "{profile:?} offset={offset}"
            );

            // When at == 0, inspect_message returns a zero-copy Bytes::slice of message.payload.
            if at == 0 {
                let wire_bytes = bytes::Bytes::from(sg);
                let base_ptr = wire_bytes.as_ptr();
                let msg = crate::Message {
                    service_id: 1,
                    method_id: 2,
                    client_id: 0x1234,
                    session_id: 0x0007,
                    interface_version: 1,
                    message_type: crate::protocol::message_type::REQUEST,
                    return_code: 0,
                    payload: wire_bytes,
                };
                let (stripped, got_stamp) = c.inspect_message(&msg);
                assert_eq!(got_stamp, Ok(stamp));
                assert_eq!(stripped.as_ref(), body);
                assert_eq!(
                    stripped.as_ptr(),
                    unsafe { base_ptr.add(hdr_len) },
                    "{profile:?}: expected zero-copy Bytes::slice at offset={offset}"
                );
            }
        }
    }
}

#[test]
fn deterministic_mutation_fuzz_all_12_e2e_profiles_never_panics() {
    use Profile::*;
    let profiles = [
        P04, P05, P06, P07, P08, P11, P22, P44, P04m, P07m, P08m, P44m,
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let prefix = [0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x00, 0x00];
    for i in 0..768usize {
        let profile = profiles[i % profiles.len()];
        let len = (next_u64() as usize) % (if profile == P11 { 20 } else { 128 });
        let mut body = vec![0u8; len];
        for b in &mut body {
            *b = (next_u64() & 0xff) as u8;
        }
        let counter = (next_u64() as u32) % (profile.counter_max().min(255) + 1);
        let offset = if profile.method() { 0 } else { 64 };
        let fixed = matches!(profile, P05 | P11 | P22);
        let total_bits =
            ((if profile.method() { 0 } else { 8 }) + profile.header_bytes() + body.len()) as u64
                * 8;
        let cfg = ProfileConfig {
            profile,
            data_id: (profile != P22).then_some(0x0123),
            data_id_mode: (profile == P11).then_some(DataIdMode::Both),
            data_id_list: (profile == P22)
                .then_some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
            offset,
            data_length: fixed.then_some(total_bits),
            min_data_length: (!fixed)
                .then_some(u64::from(offset) + profile.header_bytes() as u64 * 8),
            max_data_length: (!fixed).then_some(4096 * 8),
            max_delta_counter: 1,
        };
        if cfg.validate().is_err() {
            continue;
        }
        if profile.method() {
            let _ = cfg.inspect_with_prefix(None, &body, Some(MethodKind::Request));
            let stamp = Stamp {
                counter,
                method: Some(MethodHeader {
                    kind: MethodKind::Request,
                    source_id: 0x0001_0002,
                }),
            };
            let protected = cfg.protect_with_prefix(None, &body, stamp).unwrap();
            let (_, _, checked) = cfg
                .inspect_with_prefix(None, &protected, Some(MethodKind::Request))
                .unwrap();
            assert_eq!(checked, stamp);
            let mut corrupted = protected;
            let flip = (next_u64() as usize) % corrupted.len();
            corrupted[flip] ^= 1;
            assert!(
                cfg.inspect_with_prefix(None, &corrupted, Some(MethodKind::Request))
                    .is_err()
            );
        } else {
            let _ = cfg.inspect_with_prefix(Some(&prefix), &body, None);
            let stamp = Stamp::ordinary(counter);
            let protected = cfg
                .protect_with_prefix(Some(&prefix), &body, stamp)
                .unwrap();
            let (_, _, checked) = cfg
                .inspect_with_prefix(Some(&prefix), &protected, None)
                .unwrap();
            assert_eq!(checked, stamp);
            let mut corrupted = protected;
            let flip = (next_u64() as usize) % corrupted.len();
            corrupted[flip] ^= 1;
            assert!(
                cfg.inspect_with_prefix(Some(&prefix), &corrupted, None)
                    .is_err()
            );
        }
    }
}
