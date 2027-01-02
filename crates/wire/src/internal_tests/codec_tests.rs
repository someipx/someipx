use super::*;

#[test]
fn scalar_big_and_little_endian_roundtrip() {
    let mut w = CodecWriter::new();
    w.write_bool(true);
    w.write_i16(-1234, ByteOrder::Big);
    w.write_u32(0x1234_5678, ByteOrder::Little);
    w.write_f32(42.5, ByteOrder::Big);
    w.write_f64(-3.25, ByteOrder::Little);

    let bytes = w.into_vec();
    assert_eq!(bytes[0], 1);
    assert_eq!(&bytes[1..3], &(-1234i16).to_be_bytes());
    assert_eq!(&bytes[3..7], &0x1234_5678u32.to_le_bytes());

    let mut r = CodecReader::new(&bytes);
    assert!(r.read_bool().unwrap());
    assert_eq!(r.read_i16(ByteOrder::Big).unwrap(), -1234);
    assert_eq!(r.read_u32(ByteOrder::Little).unwrap(), 0x1234_5678);
    assert_eq!(r.read_f32(ByteOrder::Big).unwrap(), 42.5);
    assert_eq!(r.read_f64(ByteOrder::Little).unwrap(), -3.25);
    r.finish().unwrap();
}

#[test]
fn rejects_invalid_bool_and_trailing_bytes() {
    let mut r = CodecReader::new(&[2]);
    assert_eq!(r.read_bool(), Err(CodecError::InvalidBool(2)));

    let r2 = CodecReader::new(&[1, 0]);
    assert_eq!(r2.finish(), Err(CodecError::TrailingBytes));
}

#[test]
fn dynamic_and_fixed_strings_utf8_and_utf16() {
    let specs = [
        StringSpec::default(),
        StringSpec::Dynamic {
            length_width: LengthWidth::Two,

            encoding: StringEncoding::Utf16Le,
            null_terminated: true,
            bom: true,
        },
        StringSpec::Dynamic {
            length_width: LengthWidth::One,

            encoding: StringEncoding::Utf16Be,
            null_terminated: false,
            bom: false,
        },
        StringSpec::Fixed {
            byte_len: 17,
            encoding: StringEncoding::Utf8,
            null_terminated: false,
            bom: false,
        },
        StringSpec::Fixed {
            byte_len: 16,
            encoding: StringEncoding::Utf16Be,
            null_terminated: true,
            bom: false,
        },
    ];
    let samples = ["hello", "ECU-测试", "AB", "1234567890ABCDEFG", "hi"];
    for (spec, text) in specs.into_iter().zip(samples) {
        let mut w = CodecWriter::new();
        w.write_string(text, spec).unwrap();
        let bytes = w.into_vec();
        let mut r = CodecReader::new(&bytes);
        assert_eq!(r.read_string(spec).unwrap(), text);
        r.finish().unwrap();
    }
}

#[test]
fn utf16_odd_tail_stays_inside_the_field() {
    for (encoding, unit) in [
        (StringEncoding::Utf16Be, [0, 65]),
        (StringEncoding::Utf16Le, [65, 0]),
    ] {
        let spec = StringSpec::Dynamic {
            length_width: LengthWidth::One,
            encoding,
            null_terminated: true,
            bom: false,
        };
        let bytes = [5, unit[0], unit[1], 0, 0, 255, 42];
        let mut reader = CodecReader::new(&bytes);
        assert_eq!(reader.read_string(spec).unwrap(), "A");
        assert_eq!(reader.read_u8().unwrap(), 42);
        assert_eq!(
            CodecReader::new(&[3, unit[0], unit[1], 0]).read_string(spec),
            Err(CodecError::MissingNullTerminator)
        );
    }
}

#[test]
fn tlv_tags_and_skip_unknown() {
    let tag_u16 = TlvTag::new(TlvWireType::Bits16, 0x001).unwrap();
    let tag_unknown = TlvTag::new(TlvWireType::Length8, 0x0AA).unwrap();
    let mut w = CodecWriter::new();
    w.write_tlv_tag(tag_unknown);
    w.write_u8(3);
    w.write_bytes(&[9, 8, 7]);
    w.write_tlv_tag(tag_u16);
    w.write_u16(0xBEEF, ByteOrder::Big);

    let bytes = w.into_vec();
    let mut r = CodecReader::new(&bytes);
    let first = r.read_tlv_tag().unwrap();
    assert_eq!(first.data_id, 0x0AA);
    r.skip_tlv_value(first.wire_type, LengthWidth::Four)
        .unwrap();
    let second = r.read_tlv_tag().unwrap();
    assert_eq!(second.data_id, 0x001);
    assert_eq!(r.read_u16(ByteOrder::Big).unwrap(), 0xBEEF);
    r.finish().unwrap();
}

#[test]
fn alignment_and_length_prefix_backfill() {
    let mut w = CodecWriter::new();
    w.with_length_prefix(LengthWidth::Two, |inner| {
        inner.write_u8(0xAA);
        inner.align_to(4)?;
        inner.write_u32(0x1122_3344, ByteOrder::Big);
        Ok(())
    })
    .unwrap();
    let bytes = w.into_vec();
    assert_eq!(bytes, vec![0, 6, 0xAA, 0, 0x11, 0x22, 0x33, 0x44]);

    let mut r = CodecReader::new(&bytes);
    let value = r
        .read_scoped(LengthWidth::Two, |sub| {
            assert_eq!(sub.read_u8()?, 0xAA);
            sub.align_to(4)?;
            sub.read_u32(ByteOrder::Big)
        })
        .unwrap();
    assert_eq!(value, 0x1122_3344);
    r.finish().unwrap();
}
