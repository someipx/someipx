//! Bounded, offline properties over deployment and protocol objects. The seed
//! and iteration determine each input; no daemon, port or remote peer is used.
use someipx_config::{ConfigDocument, ConfigStore};
use someipx_ipc::{Command, Request, read_frame, write_frame};
use someipx_wire::{
    Message, Reassembler, TpConfig,
    codec::{SomeipDecode, SomeipEncode},
    protocol::message_type,
    sd::{Entry, OptionValue, Packet, entry_type},
    segment_parts,
};

fn seeded_rounds() -> u64 {
    let extra = match std::env::var("SOMEIPX_DECODER_EXTRA_ROUNDS") {
        Ok(value) => value
            .parse::<u32>()
            .expect("SOMEIPX_DECODER_EXTRA_ROUNDS must be a nonnegative u32"),
        Err(std::env::VarError::NotPresent) => 0,
        Err(error) => panic!("{error}"),
    };
    8192 + u64::from(extra)
}

struct Sequence(u64);
impl Sequence {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.0 >> 32) as u32
    }
}

#[test]
fn seeded_messages_sd_and_reassembly() {
    let mut sequence = Sequence(0x534f4d45);
    for round in 1..=seeded_rounds() {
        let session = ((round - 1) % 65535 + 1) as u16;
        let n = sequence.next();
        let mut entry = Entry::service(
            entry_type::OFFER_SERVICE,
            1 + (n % 65533) as u16,
            1,
            1,
            0,
            3,
        );
        entry.first_count = 1;
        let packet = Packet {
            reboot: n & 1 != 0,
            unicast: true,
            entries: vec![entry],
            options: vec![OptionValue::ipv4(
                [127, 0, 0, 1],
                1 + (n % 65534) as u16,
                false,
                false,
            )],
        };
        let message = packet.encode(session).unwrap();
        assert_eq!(Packet::decode(&message, 4, 4).unwrap(), packet);
        let raw = message.encode().unwrap();
        let cut = sequence.next() as usize % raw.len();
        assert!(Message::decode(&raw[..cut], 1024, Default::default()).is_err());
        let mut changed = message.clone();
        let mut bytes = changed.payload.to_vec();
        let idx = sequence.next() as usize % bytes.len();
        bytes[idx] ^= 1 << (n % 8);
        changed.payload = bytes.into();
        if let Ok(parsed) = Packet::decode(&changed, 4, 4) {
            assert!(parsed.entries.len() <= 4 && parsed.options.len() <= 4);
        }

        let value = vec![n as u16; 1 + n as usize % 96];
        let encoded = value.to_someip_bytes().unwrap();
        assert_eq!(Vec::<u16>::from_someip_bytes(&encoded).unwrap(), value);
        assert!(Vec::<u16>::from_someip_bytes(&encoded[..encoded.len() - 1]).is_err());
        let msg = Message {
            service_id: 1,
            method_id: 1,
            client_id: 1,
            session_id: session,
            interface_version: 1,
            message_type: message_type::REQUEST,
            return_code: 0,
            payload: encoded.into(),
        };
        // Mutate a single field inside a valid dynamic-array frame; accepted
        // vectors must consume their exact length and preserve every element.
        let mut changed = msg.payload.to_vec();
        let idx = n as usize % changed.len();
        changed[idx] ^= 1 << (n % 8);
        if let Ok(value) = Vec::<u16>::from_someip_bytes(&changed) {
            assert_eq!(value.to_someip_bytes().unwrap(), changed);
        }
        let mut parts: Vec<_> = segment_parts(
            &msg,
            &TpConfig {
                datagram_budget: 36 + n as usize % 64,
            },
        )
        .unwrap()
        .collect();
        if parts.len() > 1 {
            let mut bytes = parts[0].encode();
            let header_byte = 16 + n as usize % 4;
            bytes[header_byte] ^= 1 << (n % 8);
            let part = Message::decode(&bytes, 1024, Default::default()).unwrap();
            let mut receiver = Reassembler::new(8192, 2, 10);
            drop(receiver.push(1u64, part, 0));
            assert!(receiver.usage().0 <= 1 && receiver.usage().1 <= 8192);
            receiver.expire(10);
            assert_eq!(receiver.usage(), (0, 0));
        }
        // A duplicate segment may replace bytes only inside its own interval.
        if parts.len() > 1 && round % 8 == 1 {
            let mut reassembly = Reassembler::new(8192, 2, 10);
            let first = Message::decode(&parts[0].encode(), 1024, Default::default()).unwrap();
            let mut overlapping = first.clone();
            let mut data = overlapping.payload.to_vec();
            let pos = (n as usize) % (data.len() - 4);
            data[4 + pos] ^= 0xff;
            overlapping.payload = data.into();
            assert!(reassembly.push(1, first, 0).unwrap().is_none());
            assert!(reassembly.push(1, overlapping, 1).unwrap().is_none());
            let mut expected = msg.payload.to_vec();
            expected[pos] ^= 0xff;
            for (i, part) in parts.iter().enumerate().skip(1) {
                let m = Message::decode(&part.encode(), 1024, Default::default()).unwrap();
                let out = reassembly.push(1, m, 2).unwrap();
                assert_eq!(
                    out.as_ref().map(|m| m.payload.as_ref()),
                    (i + 1 == parts.len()).then_some(expected.as_slice())
                );
            }
            assert_eq!(reassembly.usage(), (0, 0));
        }
        let skip_last = round % 2 == 0 && parts.len() > 1;
        if skip_last {
            parts.pop();
        }
        let mut receiver = Reassembler::new(8192, 2, 10);
        let mut output = None;
        for part in parts.into_iter().rev() {
            let fragment = Message::decode(&part.encode(), 1024, Default::default()).unwrap();
            let result = receiver.push(1u64, fragment, 0).unwrap();
            if result.is_some() {
                assert!(output.is_none());
                output = result;
            }
            assert!(receiver.usage().0 <= 2 && receiver.usage().1 <= 8192);
        }
        assert_eq!(output, (!skip_last).then_some(msg), "round {round}");
        drop(output);
        receiver.expire(10);
        assert_eq!(receiver.usage(), (0, 0));
    }
}

#[test]
fn seeded_ipc_and_configuration_boundaries() {
    let mut sequence = Sequence(0x495043);
    for seq in 1..=seeded_rounds() {
        let n = sequence.next();
        let name = format!("app-{:08x}", n);
        let text = format!(
            "schema_version=1\n[[domains]]\nname='local'\ninterface='loop'\naddress='127.0.0.{}'\n",
            1 + n % 250
        );
        let req = Request {
            id: seq,
            session: None,
            command: Command::Attach {
                name,
                config: text.clone(),
            },
        };
        let mut raw = Vec::new();
        write_frame(&mut raw, &req, 1024).unwrap();
        let decoded = read_frame::<Request>(&mut &raw[..], 1024).unwrap();
        let mut again = Vec::new();
        write_frame(&mut again, &decoded, 1024).unwrap();
        assert_eq!(raw, again);
        let cut = n as usize % raw.len();
        assert!(read_frame::<Request>(&mut &raw[..cut], 1024).is_err());

        let mut changed = raw.clone();
        changed[cut] ^= 1 << (n % 8);
        if let Ok(decoded) = read_frame::<Request>(&mut &changed[..], 1024) {
            let mut canonical = Vec::new();
            write_frame(&mut canonical, &decoded, 1024).unwrap();
            assert!(read_frame::<Request>(&mut &canonical[..], 1024).is_ok());
        }

        let mut store = ConfigStore::default();
        store
            .attach("local", vec![ConfigDocument::parse("seed", &text).unwrap()])
            .unwrap();
        let before = store.effective().revision;
        // Duplicate keys, table type changes and unterminated arrays must
        // fail at parse time, before any installed domain can be replaced.
        let addition = match n % 3 {
            0 => "name='replacement'",
            1 => "discovery=42",
            _ => "tp_reassembly_timeout_ms=[",
        };
        assert!(ConfigDocument::parse("seed", &format!("{text}{addition}")).is_err());
        let invalid = text.replace("interface", &format!("unknown_{n}"));
        assert!(ConfigDocument::parse("seed", &invalid).is_err());
        let bad = ConfigDocument::parse("seed", "schema_version=4").unwrap();
        assert!(store.attach("bad", vec![bad]).is_err());
        assert_eq!(store.effective().revision, before);
    }
}

// Independent frames keep decoder checks useful even when the encoder changes.
#[test]
fn fixed_frames_and_declared_lengths() {
    let request = [0x12, 0x34, 0, 1, 0, 0, 0, 9, 0, 2, 0, 1, 1, 1, 0, 0, 42];
    for len in [0, 7, 8, 9, 10, u32::MAX] {
        let mut bytes = request;
        bytes[4..8].copy_from_slice(&len.to_be_bytes());
        let result = Message::decode(&bytes, 32, Default::default());
        if len == 9 {
            assert_eq!(result.unwrap().encode().unwrap(), bytes);
        } else {
            assert!(result.is_err(), "{len}");
        }
    }
    assert!(Message::decode(&[request, request].concat(), 32, Default::default()).is_err());

    // Close has no trailing data. IPC consumes one frame, not the whole stream.
    let close = *b"SXIP\x00\x02\x00\x00\x00\x00\x00\x0a\x00\x00\x00\x0a\x00\x00\x00\x00\x00\x00\x00\x01\x00\x02";
    let both = [close, close].concat();
    let mut stream = both.as_slice();
    for _ in 0..2 {
        assert!(matches!(
            read_frame::<Request>(&mut stream, 10).unwrap().command,
            Command::Close
        ));
    }
    assert!(stream.is_empty());
    for i in 0..close.len() {
        assert!(read_frame::<Request>(&mut &close[..i], 10).is_err());
    }
    for offset in [8, 12] {
        for len in [0u32, 9, 11, u32::MAX] {
            let mut bytes = close;
            bytes[offset..offset + 4].copy_from_slice(&len.to_be_bytes());
            assert!(read_frame::<Request>(&mut &bytes[..], 10).is_err());
        }
    }

    // A malformed command body must not consume the next complete frame.
    for (offset, byte) in [(24, 2), (25, 0), (25, 255)] {
        let mut invalid = close;
        invalid[offset] = byte;
        let frames = [invalid, close].concat();
        let mut stream = frames.as_slice();
        assert!(read_frame::<Request>(&mut stream, 10).is_err());
        assert!(matches!(
            read_frame::<Request>(&mut stream, 10).unwrap().command,
            Command::Close
        ));
        assert!(stream.is_empty());
    }
    let text = "[[domains]]\nname='A'\ninterface='lo'\naddress='127.0.0.1'\n";
    for value in ["0", "-1", "86400001", "18446744073709551615", "[]", "'3'"] {
        let invalid = format!("schema_version=1\n{text}tp_reassembly_timeout_ms={value}");
        let mut store = ConfigStore::default();
        let revision = store.effective().revision;
        if let Ok(doc) = ConfigDocument::parse("boundary", &invalid) {
            assert!(store.attach("boundary", vec![doc]).is_err(), "{value}");
        }
        assert_eq!(store.effective().revision, revision);
    }
}

#[test]
fn full_tp_table_preserves_live_peers_at_expiry_boundary() {
    let first = Message {
        service_id: 1,
        method_id: 1,
        client_id: 3,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::TP_FLAG,
        return_code: 0,
        payload: [&[0, 0, 0, 1][..], &[7; 16]].concat().into(),
    };
    let mut receiver = Reassembler::new(8192, 3, 10);
    for peer in 0..3 {
        assert!(receiver.push(peer, first.clone(), peer).unwrap().is_none());
    }
    let baseline = receiver.usage();
    assert_eq!(
        receiver.push(3, first.clone(), 9),
        Err(someipx_wire::Error::ResourceExhausted)
    );
    assert_eq!(receiver.usage(), baseline);
    assert!(receiver.push(3, first.clone(), 10).unwrap().is_none());
    assert_eq!(receiver.usage(), baseline);
    let tail = Message {
        payload: vec![0, 0, 0, 16, 8].into(),
        ..first
    };
    for peer in [1, 2, 3] {
        let message = receiver.push(peer, tail.clone(), 10).unwrap().unwrap();
        assert_eq!(message.payload.as_ref(), [&[7; 16][..], &[8]].concat());
    }
    assert_eq!(receiver.usage(), (0, 0));
}

#[test]
fn mutated_tlv_length_cannot_consume_the_following_utf16_field() {
    use someipx_wire::codec::{CodecReader, LengthWidth, StringEncoding, StringSpec};
    let spec = StringSpec::Dynamic {
        encoding: StringEncoding::Utf16Le,
        length_width: LengthWidth::One,
        null_terminated: true,
        bom: true,
    };
    let body = [0x50, 7, 3, 10, 20, 30, 6, 0xff, 0xfe, 65, 0, 0, 0];
    let decode = |bytes: &[u8]| {
        let mut r = CodecReader::new(bytes);
        let tag = r.read_tlv_tag()?;
        r.skip_tlv_value(tag.wire_type, LengthWidth::Four)?;
        let value = r.read_string(spec)?;
        r.finish()?;
        Ok::<_, someipx_wire::codec::CodecError>(value)
    };
    assert_eq!(decode(&body).unwrap(), "A");
    for n in 0..body.len() {
        assert!(decode(&body[..n]).is_err());
    }
    for pos in [2, 6] {
        for n in 0..=u8::MAX {
            let mut changed = body;
            changed[pos] = n;
            assert_eq!(decode(&changed).is_ok(), n == body[pos], "{pos}:{n}");
        }
    }
    assert!(decode(&[body, body].concat()).is_err());
    // Neither an unpaired surrogate nor a reversed BOM can be returned as text.
    for (index, pair) in [(7, [0xfe, 0xff]), (9, [0, 0xd8]), (9, [0, 0xdc])] {
        let mut changed = body;
        changed[index..index + 2].copy_from_slice(&pair);
        assert!(decode(&changed).is_err());
    }
}

#[test]
fn nested_arrays_enforce_both_length_prefixes() {
    type Rows = Vec<Vec<u16>>;
    let values: Rows = vec![vec![1, 0xffff], vec![], vec![0x1234]];
    let bytes = values.to_someip_bytes().unwrap();
    assert_eq!(Rows::from_someip_bytes(&bytes).unwrap(), values);
    for pos in [0, 4, 12, 16] {
        for length in [1u32, 3, u32::MAX] {
            let mut changed = bytes.clone();
            changed[pos..pos + 4].copy_from_slice(&length.to_be_bytes());
            assert!(
                Rows::from_someip_bytes(&changed).is_err(),
                "{pos}: {length}"
            );
        }
    }
}

#[test]
fn sd_option_truncation_preserves_only_the_subscription_rejection() {
    use someipx_wire::sd::DecodeError;
    let mut sub = Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 17, 2, 1, 3, 1, 9).unwrap();
    sub.first_count = 1;
    let nack = Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 17, 2, 1, 3, 1, 0).unwrap();
    let packet = Packet {
        reboot: true,
        unicast: true,
        entries: vec![sub],
        options: vec![OptionValue::ipv4([127, 0, 0, 1], 27000, false, false)],
    };
    let msg = packet.encode(1).unwrap();
    for cut in 28..msg.payload.len() {
        let mut truncated = msg.clone();
        truncated.payload = msg.payload.slice(..cut);
        assert!(
            matches!(Packet::decode(&truncated,1,1), Err(DecodeError::RejectSubscriptions(entries)) if entries == [nack.clone()])
        );
    }
    assert_eq!(Packet::decode(&msg, 1, 1).unwrap(), packet);
    assert!(matches!(
        Packet::decode(&msg, 1, 0),
        Err(DecodeError::Discard(someipx_wire::Error::ResourceExhausted))
    ));
}
