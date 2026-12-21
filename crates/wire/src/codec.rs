//! Standard SOME/IP payload serialization and deserialization primitives.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol (§4.1.4–§4.1.5).

use std::fmt;

/// Byte order for SOME/IP scalar and length-field encoding (PRS_SOMEIP_00043).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ByteOrder {
    #[default]
    Big,
    Little,
}

/// Width of a length prefix field in bytes (PRS_SOMEIP_00084, PRS_SOMEIP_00099).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthWidth {
    Zero,
    One,
    Two,
    Four,
}

impl LengthWidth {
    pub fn from_bytes(bytes: u8) -> Result<Self, CodecError> {
        match bytes {
            0 => Ok(Self::Zero),
            1 => Ok(Self::One),
            2 => Ok(Self::Two),
            4 => Ok(Self::Four),
            _ => Err(CodecError::InvalidConfiguration),
        }
    }

    pub fn byte_len(self) -> usize {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Two => 2,
            Self::Four => 4,
        }
    }
}

/// Wire encoding for SOME/IP strings (PRS_SOMEIP_00081..00090).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StringEncoding {
    #[default]
    Utf8,
    Utf16Be,
    Utf16Le,
}

/// Wire layout specification for a SOME/IP string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringSpec {
    Fixed {
        byte_len: usize,
        encoding: StringEncoding,
        null_terminated: bool,
        bom: bool,
    },
    Dynamic {
        length_width: LengthWidth,

        encoding: StringEncoding,
        null_terminated: bool,
        bom: bool,
    },
}

impl Default for StringSpec {
    fn default() -> Self {
        Self::Dynamic {
            length_width: LengthWidth::Four,

            encoding: StringEncoding::Utf8,
            null_terminated: true,
            bom: true,
        }
    }
}

/// TLV wire type (3 bits in tag bits 14..12, PRS_SOMEIP_00701..00703).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlvWireType {
    Bits8 = 0,
    Bits16 = 1,
    Bits32 = 2,
    Bits64 = 3,
    StaticLength = 4,
    Length8 = 5,
    Length16 = 6,
    Length32 = 7,
}

impl TlvWireType {
    pub fn length_width(self, configured: LengthWidth) -> Result<LengthWidth, CodecError> {
        match self {
            Self::StaticLength if configured != LengthWidth::Zero => Ok(configured),
            Self::Length8 => Ok(LengthWidth::One),
            Self::Length16 => Ok(LengthWidth::Two),
            Self::Length32 => Ok(LengthWidth::Four),
            _ => Err(CodecError::InvalidTlvTag),
        }
    }

    pub fn from_bits(bits: u8) -> Result<Self, CodecError> {
        match bits {
            0 => Ok(Self::Bits8),
            1 => Ok(Self::Bits16),
            2 => Ok(Self::Bits32),
            3 => Ok(Self::Bits64),
            4 => Ok(Self::StaticLength),
            5 => Ok(Self::Length8),
            6 => Ok(Self::Length16),
            7 => Ok(Self::Length32),
            _ => Err(CodecError::InvalidTlvTag),
        }
    }
}

/// Decoded 16-bit TLV tag (PRS_SOMEIP_00700).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlvTag {
    pub wire_type: TlvWireType,
    pub data_id: u16,
}

impl TlvTag {
    pub fn new(wire_type: TlvWireType, data_id: u16) -> Result<Self, CodecError> {
        if data_id > 0x0FFF {
            return Err(CodecError::InvalidTlvTag);
        }
        Ok(Self { wire_type, data_id })
    }

    pub fn to_u16(self) -> u16 {
        ((self.wire_type as u16) << 12) | (self.data_id & 0x0FFF)
    }

    pub fn from_u16(raw: u16) -> Result<Self, CodecError> {
        let wire_type = TlvWireType::from_bits(((raw >> 12) & 0x07) as u8)?;
        let data_id = raw & 0x0FFF;
        Ok(Self { wire_type, data_id })
    }
}

/// Errors produced during SOME/IP payload serialization or deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    Truncated,
    TrailingBytes,
    InvalidBool(u8),
    InvalidEnumValue,
    InvalidUtf8,
    InvalidUtf16,
    InvalidBom,
    MissingNullTerminator,
    LengthOverflow,
    BoundsExceeded,
    InvalidUnionSelector,
    InvalidTlvTag,
    DuplicateTlvTag(u16),
    MissingRequiredTlvField(u16),
    InvalidConfiguration,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CodecError {}

/// Sequential binary writer for AUTOSAR SOME/IP payloads.
#[derive(Debug, Default, Clone)]
pub struct CodecWriter {
    buf: Vec<u8>,
}

impl CodecWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// PRS_SOMEIP_00369: boolean is encoded as uint8 where 0 = false, 1 = true.
    pub fn write_bool(&mut self, value: bool) {
        self.buf.push(u8::from(value));
    }

    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub fn write_i8(&mut self, value: i8) {
        self.buf.push(value as u8);
    }

    pub fn write_u16(&mut self, value: u16, order: ByteOrder) {
        let bytes = match order {
            ByteOrder::Big => value.to_be_bytes(),
            ByteOrder::Little => value.to_le_bytes(),
        };
        self.buf.extend_from_slice(&bytes);
    }

    pub fn write_i16(&mut self, value: i16, order: ByteOrder) {
        self.write_u16(value as u16, order);
    }

    pub fn write_u32(&mut self, value: u32, order: ByteOrder) {
        let bytes = match order {
            ByteOrder::Big => value.to_be_bytes(),
            ByteOrder::Little => value.to_le_bytes(),
        };
        self.buf.extend_from_slice(&bytes);
    }

    pub fn write_i32(&mut self, value: i32, order: ByteOrder) {
        self.write_u32(value as u32, order);
    }

    pub fn write_u64(&mut self, value: u64, order: ByteOrder) {
        let bytes = match order {
            ByteOrder::Big => value.to_be_bytes(),
            ByteOrder::Little => value.to_le_bytes(),
        };
        self.buf.extend_from_slice(&bytes);
    }

    pub fn write_i64(&mut self, value: i64, order: ByteOrder) {
        self.write_u64(value as u64, order);
    }

    pub fn write_f32(&mut self, value: f32, order: ByteOrder) {
        self.write_u32(value.to_bits(), order);
    }

    pub fn write_f64(&mut self, value: f64, order: ByteOrder) {
        self.write_u64(value.to_bits(), order);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Zero-pad until offset from the SOME/IP message start is a multiple of `alignment` (1 to 32 bytes, powers of two).
    pub fn align_to(&mut self, alignment: usize) -> Result<(), CodecError> {
        if !matches!(alignment, 1 | 2 | 4 | 8 | 16 | 32) {
            return Err(CodecError::InvalidConfiguration);
        }
        let rem = (16 + self.buf.len()) % alignment;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (alignment - rem), 0);
        }
        Ok(())
    }

    pub fn write_length_field(&mut self, len: usize, width: LengthWidth) -> Result<(), CodecError> {
        match width {
            LengthWidth::Zero => Ok(()),
            LengthWidth::One => {
                let v = u8::try_from(len).map_err(|_| CodecError::LengthOverflow)?;
                self.write_u8(v);
                Ok(())
            }
            LengthWidth::Two => {
                let v = u16::try_from(len).map_err(|_| CodecError::LengthOverflow)?;
                self.write_u16(v, ByteOrder::Big);
                Ok(())
            }
            LengthWidth::Four => {
                let v = u32::try_from(len).map_err(|_| CodecError::LengthOverflow)?;
                self.write_u32(v, ByteOrder::Big);
                Ok(())
            }
        }
    }

    pub fn with_length_prefix<F>(&mut self, width: LengthWidth, f: F) -> Result<(), CodecError>
    where
        F: FnOnce(&mut Self) -> Result<(), CodecError>,
    {
        self.write_framed(width, 0, f)
    }

    /// PRS_SOMEIP_00759 / 00126: lengths use network order. An untagged
    /// union places its selector after the length but excludes it from the count.
    pub fn write_framed<F>(
        &mut self,
        width: LengthWidth,
        excluded: usize,
        f: F,
    ) -> Result<(), CodecError>
    where
        F: FnOnce(&mut Self) -> Result<(), CodecError>,
    {
        if width == LengthWidth::Zero {
            return f(self);
        }
        let start = self.buf.len();
        let body = start + width.byte_len();
        self.buf.resize(body, 0);
        f(self)?;
        let len = (self.buf.len() - body)
            .checked_sub(excluded)
            .ok_or(CodecError::InvalidConfiguration)?;
        let length = u32::try_from(len)
            .map_err(|_| CodecError::LengthOverflow)?
            .to_be_bytes();
        let skip = 4 - width.byte_len();
        if length[..skip].iter().any(|&b| b != 0) {
            return Err(CodecError::LengthOverflow);
        }
        self.buf[start..body].copy_from_slice(&length[skip..]);
        Ok(())
    }

    pub fn write_tlv_tag(&mut self, tag: TlvTag) {
        self.write_u16(tag.to_u16(), ByteOrder::Big);
    }

    /// Encode a string according to AUTOSAR SOME/IP string rules (PRS_SOMEIP_00081..00090).
    pub fn write_string(&mut self, value: &str, spec: StringSpec) -> Result<(), CodecError> {
        match spec {
            StringSpec::Fixed {
                byte_len,
                encoding,
                null_terminated,
                bom,
            } => {
                let unit = if encoding == StringEncoding::Utf8 {
                    1
                } else {
                    2
                };
                let overhead = usize::from(null_terminated) * unit
                    + usize::from(bom) * if unit == 1 { 3 } else { 2 };
                let mut room = byte_len
                    .checked_sub(overhead)
                    .ok_or(CodecError::InvalidConfiguration)?;
                if byte_len % unit != 0 {
                    return Err(CodecError::InvalidConfiguration);
                }
                let end = value
                    .char_indices()
                    .find_map(|(i, ch)| {
                        let bytes = if unit == 1 {
                            ch.len_utf8()
                        } else {
                            ch.len_utf16() * 2
                        };
                        if bytes > room {
                            Some(i)
                        } else {
                            room -= bytes;
                            None
                        }
                    })
                    .unwrap_or(value.len());
                let encoded = encode_string_bytes(&value[..end], encoding, null_terminated, bom)?;
                self.buf.extend_from_slice(&encoded);
                self.buf
                    .resize(self.buf.len() + (byte_len - encoded.len()), 0);
                Ok(())
            }
            StringSpec::Dynamic {
                length_width,
                encoding,
                null_terminated,
                bom,
            } => {
                let encoded = encode_string_bytes(value, encoding, null_terminated, bom)?;
                self.write_length_field(encoded.len(), length_width)?;
                self.buf.extend_from_slice(&encoded);
                Ok(())
            }
        }
    }
}

fn encode_string_bytes(
    value: &str,
    encoding: StringEncoding,
    null_terminated: bool,
    bom: bool,
) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    match encoding {
        StringEncoding::Utf8 => {
            if value.as_bytes().contains(&0) && null_terminated {
                return Err(CodecError::InvalidUtf8);
            }
            if bom {
                out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            }
            out.extend_from_slice(value.as_bytes());
            if null_terminated {
                out.push(0);
            }
        }
        StringEncoding::Utf16Be | StringEncoding::Utf16Le => {
            if bom {
                match encoding {
                    StringEncoding::Utf16Be => out.extend_from_slice(&[0xFE, 0xFF]),
                    StringEncoding::Utf16Le => out.extend_from_slice(&[0xFF, 0xFE]),
                    StringEncoding::Utf8 => unreachable!(),
                }
            }
            for unit in value.encode_utf16() {
                if unit == 0 && null_terminated {
                    return Err(CodecError::InvalidUtf16);
                }
                let bytes = match encoding {
                    StringEncoding::Utf16Be => unit.to_be_bytes(),
                    StringEncoding::Utf16Le => unit.to_le_bytes(),
                    StringEncoding::Utf8 => unreachable!(),
                };
                out.extend_from_slice(&bytes);
            }
            if null_terminated {
                out.extend_from_slice(&[0, 0]);
            }
        }
    }
    Ok(out)
}

/// Sequential binary reader with strict bounds checking for AUTOSAR SOME/IP payloads.
#[derive(Debug, Clone)]
pub struct CodecReader<'a> {
    buf: &'a [u8],
    pos: usize,
    message_offset: usize,
}

impl<'a> CodecReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            message_offset: 16,
        }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Ensure all bytes in the current reader scope were consumed.
    pub fn finish(&self) -> Result<(), CodecError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(len).ok_or(CodecError::Truncated)?;
        if end > self.buf.len() {
            return Err(CodecError::Truncated);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let slice = self.read_bytes(N)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(slice);
        Ok(arr)
    }

    /// PRS_SOMEIP_00369: boolean accepts 0 (false) or 1 (true).
    pub fn read_bool(&mut self) -> Result<bool, CodecError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CodecError::InvalidBool(other)),
        }
    }

    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.read_array::<1>()?[0])
    }

    pub fn read_i8(&mut self) -> Result<i8, CodecError> {
        Ok(self.read_u8()? as i8)
    }

    pub fn read_u16(&mut self, order: ByteOrder) -> Result<u16, CodecError> {
        let bytes = self.read_array::<2>()?;
        Ok(match order {
            ByteOrder::Big => u16::from_be_bytes(bytes),
            ByteOrder::Little => u16::from_le_bytes(bytes),
        })
    }

    pub fn read_i16(&mut self, order: ByteOrder) -> Result<i16, CodecError> {
        Ok(self.read_u16(order)? as i16)
    }

    pub fn read_u32(&mut self, order: ByteOrder) -> Result<u32, CodecError> {
        let bytes = self.read_array::<4>()?;
        Ok(match order {
            ByteOrder::Big => u32::from_be_bytes(bytes),
            ByteOrder::Little => u32::from_le_bytes(bytes),
        })
    }

    pub fn read_i32(&mut self, order: ByteOrder) -> Result<i32, CodecError> {
        Ok(self.read_u32(order)? as i32)
    }

    pub fn read_u64(&mut self, order: ByteOrder) -> Result<u64, CodecError> {
        let bytes = self.read_array::<8>()?;
        Ok(match order {
            ByteOrder::Big => u64::from_be_bytes(bytes),
            ByteOrder::Little => u64::from_le_bytes(bytes),
        })
    }

    pub fn read_i64(&mut self, order: ByteOrder) -> Result<i64, CodecError> {
        Ok(self.read_u64(order)? as i64)
    }

    pub fn read_f32(&mut self, order: ByteOrder) -> Result<f32, CodecError> {
        Ok(f32::from_bits(self.read_u32(order)?))
    }

    pub fn read_f64(&mut self, order: ByteOrder) -> Result<f64, CodecError> {
        Ok(f64::from_bits(self.read_u64(order)?))
    }

    /// Advance past zero-padding bytes up to `alignment` (1 to 32 bytes, powers of two).
    pub fn align_to(&mut self, alignment: usize) -> Result<(), CodecError> {
        if !matches!(alignment, 1 | 2 | 4 | 8 | 16 | 32) {
            return Err(CodecError::InvalidConfiguration);
        }
        let rem = (self.message_offset + self.pos) % alignment;
        if rem != 0 {
            let _ = self.read_bytes(alignment - rem)?;
        }
        Ok(())
    }

    pub fn read_length_field(&mut self, width: LengthWidth) -> Result<usize, CodecError> {
        match width {
            LengthWidth::Zero => Ok(self.remaining()),
            LengthWidth::One => Ok(self.read_u8()? as usize),
            LengthWidth::Two => Ok(self.read_u16(ByteOrder::Big)? as usize),
            LengthWidth::Four => usize::try_from(self.read_u32(ByteOrder::Big)?)
                .map_err(|_| CodecError::LengthOverflow),
        }
    }

    fn take_scope(&mut self, len: usize) -> Result<Self, CodecError> {
        let message_offset = self.message_offset + self.pos;
        Ok(Self {
            buf: self.read_bytes(len)?,
            pos: 0,
            message_offset,
        })
    }

    pub fn read_scoped<T>(
        &mut self,
        width: LengthWidth,
        f: impl FnOnce(&mut Self) -> Result<T, CodecError>,
    ) -> Result<T, CodecError> {
        if width == LengthWidth::Zero {
            return f(self);
        }
        let len = self.read_length_field(width)?;
        let mut sub = self.take_scope(len)?;
        let value = f(&mut sub)?;
        sub.finish()?;
        Ok(value)
    }

    /// PRS_SOMEIP_00371 / 00915: a bounded structure or union may contain
    /// extension bytes after its known members. Never skip outside its frame.
    pub fn read_framed<T>(
        &mut self,
        width: LengthWidth,
        excluded: usize,
        f: impl FnOnce(&mut Self) -> Result<T, CodecError>,
    ) -> Result<T, CodecError> {
        if width == LengthWidth::Zero {
            return f(self);
        }
        let len = self
            .read_length_field(width)?
            .checked_add(excluded)
            .ok_or(CodecError::LengthOverflow)?;
        f(&mut self.take_scope(len)?)
    }

    pub fn read_tlv_tag(&mut self) -> Result<TlvTag, CodecError> {
        TlvTag::from_u16(self.read_u16(ByteOrder::Big)?)
    }

    /// PRS_SOMEIP_00205 / 00217: wire type 4 inherits the configured width.
    pub fn skip_tlv_value(
        &mut self,
        wire_type: TlvWireType,
        configured: LengthWidth,
    ) -> Result<(), CodecError> {
        let len = if (wire_type as u8) < 4 {
            1 << wire_type as u8
        } else {
            self.read_length_field(wire_type.length_width(configured)?)?
        };
        self.read_bytes(len)?;
        Ok(())
    }

    /// Read `byte_len` dynamic string bytes (rejecting trailing bytes after `\0` if null-terminated).
    pub fn read_string_body(
        &mut self,
        byte_len: usize,
        encoding: StringEncoding,
        null_terminated: bool,
        bom: bool,
    ) -> Result<String, CodecError> {
        let raw = self.read_bytes(byte_len)?;
        decode_string_bytes(raw, encoding, null_terminated, bom, false)
    }

    pub fn read_string(&mut self, spec: StringSpec) -> Result<String, CodecError> {
        match spec {
            StringSpec::Fixed {
                byte_len,
                encoding,
                null_terminated,
                bom,
            } => {
                let short = self.remaining() < byte_len;
                let raw = self.read_bytes(byte_len.min(self.remaining()))?;
                if short && !null_terminated {
                    return Err(CodecError::Truncated);
                }
                decode_string_bytes(raw, encoding, null_terminated, bom, true)
            }
            StringSpec::Dynamic {
                length_width,
                encoding,
                null_terminated,
                bom,
            } => {
                if length_width == LengthWidth::Zero {
                    return Err(CodecError::InvalidConfiguration);
                }
                let byte_len = self.read_length_field(length_width)?;
                let raw = self.read_bytes(byte_len)?;
                decode_string_bytes(raw, encoding, null_terminated, bom, false)
            }
        }
    }
}

fn decode_string_bytes(
    raw: &[u8],
    encoding: StringEncoding,
    null_terminated: bool,
    bom: bool,
    fixed: bool,
) -> Result<String, CodecError> {
    let mut slice = raw;
    if bom {
        let expected: &[u8] = match encoding {
            StringEncoding::Utf8 => &[0xEF, 0xBB, 0xBF],
            StringEncoding::Utf16Be => &[0xFE, 0xFF],
            StringEncoding::Utf16Le => &[0xFF, 0xFE],
        };
        if !slice.starts_with(expected) {
            return Err(CodecError::InvalidBom);
        }
        slice = &slice[expected.len()..];
    }

    match encoding {
        StringEncoding::Utf8 => {
            let content = if null_terminated {
                let nul = slice
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(CodecError::MissingNullTerminator)?;
                if !fixed && nul + 1 != slice.len() {
                    return Err(CodecError::TrailingBytes);
                }
                &slice[..nul]
            } else if fixed {
                let end = slice.iter().rposition(|&b| b != 0).map_or(0, |idx| idx + 1);
                &slice[..end]
            } else {
                slice
            };
            std::str::from_utf8(content)
                .map(str::to_owned)
                .map_err(|_| CodecError::InvalidUtf8)
        }
        StringEncoding::Utf16Be | StringEncoding::Utf16Le => {
            // PRS_SOMEIP_00086: ignore the last unpaired byte within this field.
            let (pairs, _) = slice.as_chunks::<2>();
            let mut units: Vec<u16> = pairs
                .iter()
                .map(|&[hi, lo]| match encoding {
                    StringEncoding::Utf16Be => u16::from_be_bytes([hi, lo]),
                    StringEncoding::Utf16Le => u16::from_le_bytes([hi, lo]),
                    StringEncoding::Utf8 => unreachable!(),
                })
                .collect();
            if null_terminated {
                let nul = units
                    .iter()
                    .position(|&u| u == 0)
                    .ok_or(CodecError::MissingNullTerminator)?;
                if !fixed && nul + 1 != units.len() {
                    return Err(CodecError::TrailingBytes);
                }
                units.truncate(nul);
            } else if fixed {
                while units.last() == Some(&0) {
                    units.pop();
                }
            }
            String::from_utf16(&units).map_err(|_| CodecError::InvalidUtf16)
        }
    }
}

/// Trait implemented by SOME/IP serializable Rust types.
pub trait SomeipEncode {
    fn encode_into(&self, writer: &mut CodecWriter) -> Result<(), CodecError>;

    fn to_someip_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut writer = CodecWriter::new();
        self.encode_into(&mut writer)?;
        Ok(writer.into_vec())
    }
}

/// Trait implemented by SOME/IP deserializable Rust types.
pub trait SomeipDecode: Sized {
    fn decode_from(reader: &mut CodecReader<'_>) -> Result<Self, CodecError>;

    fn from_someip_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut reader = CodecReader::new(bytes);
        let value = Self::decode_from(&mut reader)?;
        reader.finish()?;
        Ok(value)
    }
}

impl SomeipEncode for bool {
    fn encode_into(&self, writer: &mut CodecWriter) -> Result<(), CodecError> {
        writer.write_bool(*self);
        Ok(())
    }
}

impl SomeipDecode for bool {
    fn decode_from(reader: &mut CodecReader<'_>) -> Result<Self, CodecError> {
        reader.read_bool()
    }
}

macro_rules! impl_int_codec {
    ($ty:ty, $write:ident, $read:ident, $with_order:tt) => {
        impl SomeipEncode for $ty {
            fn encode_into(&self, writer: &mut CodecWriter) -> Result<(), CodecError> {
                impl_int_codec!(@write writer, *self, $write, $with_order);
                Ok(())
            }
        }
        impl SomeipDecode for $ty {
            fn decode_from(reader: &mut CodecReader<'_>) -> Result<Self, CodecError> {
                impl_int_codec!(@read reader, $read, $with_order)
            }
        }
    };
    (@write $writer:ident, $val:expr, $write:ident, false) => {
        $writer.$write($val);
    };
    (@write $writer:ident, $val:expr, $write:ident, true) => {
        $writer.$write($val, ByteOrder::Big);
    };
    (@read $reader:ident, $read:ident, false) => {
        $reader.$read()
    };
    (@read $reader:ident, $read:ident, true) => {
        $reader.$read(ByteOrder::Big)
    };
}

impl_int_codec!(u8, write_u8, read_u8, false);
impl_int_codec!(i8, write_i8, read_i8, false);
impl_int_codec!(u16, write_u16, read_u16, true);
impl_int_codec!(i16, write_i16, read_i16, true);
impl_int_codec!(u32, write_u32, read_u32, true);
impl_int_codec!(i32, write_i32, read_i32, true);
impl_int_codec!(u64, write_u64, read_u64, true);
impl_int_codec!(i64, write_i64, read_i64, true);
impl_int_codec!(f32, write_f32, read_f32, true);
impl_int_codec!(f64, write_f64, read_f64, true);

impl SomeipEncode for String {
    fn encode_into(&self, writer: &mut CodecWriter) -> Result<(), CodecError> {
        writer.write_string(self, StringSpec::default())
    }
}

impl SomeipDecode for String {
    fn decode_from(reader: &mut CodecReader<'_>) -> Result<Self, CodecError> {
        reader.read_string(StringSpec::default())
    }
}

impl<T: SomeipEncode, const N: usize> SomeipEncode for [T; N] {
    fn encode_into(&self, writer: &mut CodecWriter) -> Result<(), CodecError> {
        for item in self {
            item.encode_into(writer)?;
        }
        Ok(())
    }
}

impl<T: SomeipDecode, const N: usize> SomeipDecode for [T; N] {
    fn decode_from(reader: &mut CodecReader<'_>) -> Result<Self, CodecError> {
        let mut items = Vec::with_capacity(N);
        for _ in 0..N {
            items.push(T::decode_from(reader)?);
        }
        items.try_into().map_err(|_| CodecError::Truncated)
    }
}

impl<T: SomeipEncode> SomeipEncode for Vec<T> {
    fn encode_into(&self, writer: &mut CodecWriter) -> Result<(), CodecError> {
        writer.with_length_prefix(LengthWidth::Four, |w| {
            for item in self {
                item.encode_into(w)?;
            }
            Ok(())
        })
    }
}

impl<T: SomeipDecode> SomeipDecode for Vec<T> {
    fn decode_from(reader: &mut CodecReader<'_>) -> Result<Self, CodecError> {
        reader.read_scoped(LengthWidth::Four, |sub| {
            let mut items = Vec::new();
            while !sub.is_empty() {
                let before = sub.remaining();
                items.push(T::decode_from(sub)?);
                if sub.remaining() == before {
                    return Err(CodecError::InvalidConfiguration);
                }
            }
            Ok(items)
        })
    }
}

#[cfg(test)]
mod tests {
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
}
