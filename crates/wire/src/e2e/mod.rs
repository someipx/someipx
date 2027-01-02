//! AUTOSAR Foundation R24-11 E2E. The buffer contains the entire protected
//! region, including space for the header. Bytes before the header are covered.
mod crc;
mod state;
use crate::Error;
use serde::{Deserialize, Serialize};
pub use state::{SmConfig, SmState, StateMachine};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    P04,
    P04m,
    P05,
    P06,
    P07,
    P07m,
    P08,
    P08m,
    P11,
    P22,
    P44,
    P44m,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataIdMode {
    Both,
    Nibble,
}

impl Profile {
    pub fn method(self) -> bool {
        matches!(self, Self::P04m | Self::P07m | Self::P08m | Self::P44m)
    }
    pub fn header_bytes(self) -> usize {
        match self {
            Self::P04 | Self::P44 => 12,
            Self::P04m | Self::P44m | Self::P08 => 16,
            Self::P08m | Self::P07 => 20,
            Self::P07m => 24,
            Self::P05 => 3,
            Self::P06 => 5,
            Self::P11 | Self::P22 => 2,
        }
    }
    pub fn counter_max(self) -> u32 {
        match self {
            Self::P04 | Self::P04m | Self::P44 | Self::P44m => 65535,
            Self::P05 | Self::P06 => 255,
            Self::P11 => 14,
            Self::P22 => 15,
            _ => u32::MAX,
        }
    }
    pub fn next_counter(self, n: u32) -> u32 {
        if n >= self.counter_max() { 0 } else { n + 1 }
    }
    fn crc_field(self) -> (usize, usize) {
        match self {
            Self::P04 | Self::P04m | Self::P44 | Self::P44m => (8, 4),
            Self::P07 | Self::P07m => (0, 8),
            Self::P08 | Self::P08m => (0, 4),
            Self::P05 | Self::P06 => (0, 2),
            Self::P11 | Self::P22 => (0, 1),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    pub profile: Profile,
    pub data_id: Option<u32>,
    pub data_id_mode: Option<DataIdMode>,
    pub data_id_list: Option<[u8; 16]>,
    /// Offset and lengths in bits from the beginning of the protected region.
    #[serde(default)]
    pub offset: u32,
    pub data_length: Option<u64>,
    pub min_data_length: Option<u64>,
    pub max_data_length: Option<u64>,
    pub max_delta_counter: u32,
}
impl<'de> Deserialize<'de> for ProfileConfig {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            profile: Profile,
            data_id: Option<u32>,
            data_id_mode: Option<DataIdMode>,
            data_id_list: Option<[u8; 16]>,
            offset: Option<u32>,
            data_length: Option<u64>,
            min_data_length: Option<u64>,
            max_data_length: Option<u64>,
            max_delta_counter: u32,
        }
        let Fields {
            profile,
            data_id,
            data_id_mode,
            data_id_list,
            offset,
            data_length,
            min_data_length,
            max_data_length,
            max_delta_counter,
        } = Fields::deserialize(d)?;
        Ok(Self {
            profile,
            data_id,
            data_id_mode,
            data_id_list,
            offset: offset.unwrap_or(if profile.method() { 0 } else { 64 }),
            data_length,
            min_data_length,
            max_data_length,
            max_delta_counter,
        })
    }
}
impl ProfileConfig {
    fn bounds(&self) -> Option<(u64, u64)> {
        match (self.data_length, self.min_data_length, self.max_data_length) {
            (Some(n), None, None) => Some((n, n)),
            (None, Some(a), Some(b))
                if !matches!(self.profile, Profile::P05 | Profile::P11 | Profile::P22) =>
            {
                Some((a, b))
            }
            _ => None,
        }
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        use Profile::*;
        let p = self.profile;
        if self.data_id_list.is_some() != (p == P22)
            || self.data_id.is_none() != (p == P22)
            || self.data_id_mode.is_some() != (p == P11)
        {
            return Err("invalid data_id, data_id_mode or data_id_list for E2E profile");
        }
        let limit = match (p, self.data_id_mode) {
            (P11, Some(DataIdMode::Nibble)) => 0xfff,
            (P05 | P06 | P11, _) => 0xffff,
            _ => u32::MAX,
        };
        if self.data_id.is_some_and(|id| id > limit) {
            return Err("E2E data_id exceeds profile width");
        }
        let (a, b) = self.bounds().ok_or("invalid E2E length parameters")?;
        let max_bytes = match p {
            P04 | P04m | P05 | P06 => 4096,
            P11 => 32,
            P44 | P44m => 65535,
            P08 | P08m => 536870912,
            _ => u32::MAX,
        };
        if !self.offset.is_multiple_of(8)
            || !a.is_multiple_of(8)
            || !b.is_multiple_of(8)
            || a > b
            || a < u64::from(self.offset) + p.header_bytes() as u64 * 8
            || b > u64::from(max_bytes) * 8
        {
            return Err("invalid E2E offset or protected length (bits)");
        }
        if self.max_delta_counter > p.counter_max() {
            return Err("E2E max_delta_counter exceeds profile counter width");
        }
        Ok(())
    }
    /// Cheap hot-path header offset and length check avoiding redundant full
    /// `validate()` re-checks while staying panic-free on arbitrary configs.
    #[inline]
    fn header_bounds(&self, len: usize) -> Result<std::ops::Range<usize>, Error> {
        let (a, b) = self.bounds().ok_or(Error::Configuration)?;
        if !self.offset.is_multiple_of(8)
            || !a.is_multiple_of(8)
            || !b.is_multiple_of(8)
            || (self.profile == Profile::P22 && self.data_id_list.is_none())
        {
            return Err(Error::Configuration);
        }
        let off = (self.offset / 8) as usize;
        let end = off
            .checked_add(self.profile.header_bytes())
            .ok_or(Error::Configuration)?;
        if !(a / 8..=b / 8).contains(&(len as u64)) || end > len {
            return Err(Error::Length);
        }
        Ok(off..end)
    }
    fn crc_scatter(
        &self,
        prefix: &[u8],
        before_crc: &[u8],
        after_crc: &[u8],
        tail: &[u8],
        counter: u32,
    ) -> u64 {
        use Profile::*;
        let id = self.data_id.unwrap_or(0) as u16;
        match self.profile {
            P04 | P04m | P44 | P44m | P08 | P08m => {
                crc::crc32(&[prefix, before_crc, after_crc, tail])
            }
            P07 | P07m => crc::crc64(&[prefix, before_crc, after_crc, tail]),
            // PRS_E2E_00406, PRS_E2E_00427: implicit IDs follow the data in profile byte order.
            P05 => crc::crc16(&[prefix, before_crc, after_crc, tail, &id.to_le_bytes()]),
            P06 => crc::crc16(&[prefix, before_crc, after_crc, tail, &id.to_be_bytes()]),
            P11 => {
                let id_prefix = if self.data_id_mode == Some(DataIdMode::Nibble) {
                    [id as u8, 0]
                } else {
                    id.to_le_bytes()
                };
                crc::crc8(&[&id_prefix, prefix, before_crc, after_crc, tail], false)
            }
            P22 => crc::crc8(
                &[
                    prefix,
                    before_crc,
                    after_crc,
                    tail,
                    &[self.data_id_list.unwrap()[counter as usize]],
                ],
                true,
            ),
        }
    }
    fn crc_parts(&self, prefix: &[u8], body: &[u8], counter: u32) -> u64 {
        let (pos, width) = self.profile.crc_field();
        let at = (self.offset / 8) as usize - prefix.len();
        let i = at + pos;
        self.crc_scatter(prefix, &body[..i], &body[i + width..], &[], counter)
    }
    fn crc(&self, frame: &[u8], counter: u32) -> u64 {
        self.crc_parts(&[], frame, counter)
    }
    fn fill_header(&self, h: &mut [u8], total_len: usize, stamp: Stamp) -> Result<(), Error> {
        use Profile::*;
        let p = self.profile;
        if stamp.counter > p.counter_max()
            || p.method() != stamp.method.is_some()
            || stamp.method.is_some_and(|m| m.source_id > 0x0fff_ffff)
        {
            return Err(Error::Configuration);
        }
        let c = stamp.counter;
        let id = self.data_id.unwrap_or(0);
        match p {
            P04 | P04m | P44 | P44m => {
                h[..2].copy_from_slice(&(total_len as u16).to_be_bytes());
                h[2..4].copy_from_slice(&(c as u16).to_be_bytes());
                h[4..8].copy_from_slice(&id.to_be_bytes());
            }
            P07 | P07m | P08 | P08m => {
                let i = p.crc_field().1;
                h[i..i + 4].copy_from_slice(&(total_len as u32).to_be_bytes());
                h[i + 4..i + 8].copy_from_slice(&c.to_be_bytes());
                h[i + 8..i + 12].copy_from_slice(&id.to_be_bytes());
            }
            P05 => h[2] = c as u8,
            P06 => {
                h[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                h[4] = c as u8;
            }
            P11 | P22 => {
                let high = if self.data_id_mode == Some(DataIdMode::Nibble) {
                    (id >> 4) as u8
                } else {
                    h[1]
                };
                h[1] = (high & 0xf0) | c as u8;
            }
        }
        if let Some(m) = stamp.method {
            let pos = h.len() - 4;
            h[pos..].copy_from_slice(&(m.source_id | ((m.kind as u32) << 28)).to_be_bytes());
        }
        Ok(())
    }
    fn write_crc(&self, h: &mut [u8], crc: u64) {
        let p = self.profile;
        let (pos, width) = p.crc_field();
        if p == Profile::P05 {
            h[..2].copy_from_slice(&(crc as u16).to_le_bytes());
        } else {
            h[pos..pos + width].copy_from_slice(&crc.to_be_bytes()[8 - width..]);
        }
    }
    /// PRS_E2E_00875, 00887, 00901 and 00906: each profile has a fixed field order.
    pub fn protect(&self, frame: &mut [u8], stamp: Stamp) -> Result<(), Error> {
        let length = frame.len();
        let range = self.header_bounds(length)?;
        self.fill_header(&mut frame[range.clone()], length, stamp)?;
        let crc = self.crc(frame, stamp.counter);
        self.write_crc(&mut frame[range], crc);
        Ok(())
    }
    // PRS_E2E_UC_00239 / PRS_E2E_USE_00741: only ordinary profiles include
    // Request ID through Return Code in their protection region.
    fn prefix_len(&self) -> usize {
        if self.profile.method() { 0 } else { 8 }
    }
    fn business_offset(&self) -> Result<usize, Error> {
        if !self.offset.is_multiple_of(8) {
            return Err(Error::Configuration);
        }
        (self.offset as usize / 8)
            .checked_sub(self.prefix_len())
            .ok_or(Error::Configuration)
    }
    /// Byte range of the E2E header inside a SOME/IP payload (excluding the
    /// 8-byte Ordinary Profile prefix) when `payload_len` is long enough to
    /// contain it.
    pub fn header_range(&self, payload_len: usize) -> Result<std::ops::Range<usize>, Error> {
        let at = self.business_offset()?;
        let end = at
            .checked_add(self.profile.header_bytes())
            .ok_or(Error::Length)?;
        if end > payload_len {
            return Err(Error::Length);
        }
        Ok(at..end)
    }
    /// Business payload bounds for an already validated member declaration.
    pub fn business_lengths(&self) -> Option<std::ops::RangeInclusive<u64>> {
        let (lo, hi) = self.bounds()?;
        let overhead = (self.prefix_len() + self.profile.header_bytes()) as u64;
        Some((lo / 8).checked_sub(overhead)?..=(hi / 8).checked_sub(overhead)?)
    }
    pub fn validate_business_length(&self, len: usize) -> Result<(), Error> {
        let size = len
            .checked_add(self.prefix_len() + self.profile.header_bytes())
            .ok_or(Error::Length)?;
        self.header_bounds(size)?;
        if self.business_offset()? > len {
            return Err(Error::Length);
        }
        Ok(())
    }
    /// Compute the protected E2E header on the stack without copying `body`
    /// when the E2E header sits at payload offset 0 (Method Profile `offset == 0`
    /// bits or Ordinary Profile `offset == 64` bits). Returns `(header_buf, header_len)`.
    pub fn protect_header_at_zero(
        &self,
        prefix: Option<&[u8; 8]>,
        body: &[u8],
        stamp: Stamp,
    ) -> Result<([u8; 24], usize), Error> {
        if prefix.is_some() == self.profile.method() || self.business_offset()? != 0 {
            return Err(Error::Configuration);
        }
        let prefix_bytes = prefix.map_or(&[][..], |p| p.as_slice());
        let hdr_len = self.profile.header_bytes();
        let out_len = body.len().checked_add(hdr_len).ok_or(Error::Length)?;
        let total_len = prefix_bytes
            .len()
            .checked_add(out_len)
            .ok_or(Error::Length)?;
        self.header_bounds(total_len)?;
        let mut hdr = [0u8; 24];
        self.fill_header(&mut hdr[..hdr_len], total_len, stamp)?;
        let (pos, width) = self.profile.crc_field();
        let crc = self.crc_scatter(
            prefix_bytes,
            &hdr[..pos],
            &hdr[pos + width..hdr_len],
            body,
            stamp.counter,
        );
        self.write_crc(&mut hdr[..hdr_len], crc);
        Ok((hdr, hdr_len))
    }
    /// Protect a payload using scatter-gather CRC without concatenating the
    /// 8-byte Ordinary Profile prefix and payload into a temporary buffer.
    pub fn protect_with_prefix(
        &self,
        prefix: Option<&[u8; 8]>,
        body: &[u8],
        stamp: Stamp,
    ) -> Result<Vec<u8>, Error> {
        let is_method = self.profile.method();
        if prefix.is_some() == is_method {
            return Err(Error::Configuration);
        }
        let at = self.business_offset()?;
        if at > body.len() {
            return Err(Error::Length);
        }
        let prefix_bytes = prefix.map_or(&[][..], |p| p.as_slice());
        let hdr_len = self.profile.header_bytes();
        let out_len = body.len().checked_add(hdr_len).ok_or(Error::Length)?;
        let total_len = prefix_bytes
            .len()
            .checked_add(out_len)
            .ok_or(Error::Length)?;
        self.header_bounds(total_len)?;
        let mut out = Vec::with_capacity(out_len);
        out.extend_from_slice(&body[..at]);
        out.resize(at + hdr_len, 0);
        out.extend_from_slice(&body[at..]);
        let range = at..at + hdr_len;
        self.fill_header(&mut out[range.clone()], total_len, stamp)?;
        let crc = self.crc_parts(prefix_bytes, &out, stamp.counter);
        self.write_crc(&mut out[range], crc);
        Ok(out)
    }
    /// Verify a protected payload using scatter-gather CRC without concatenating
    /// the 8-byte Ordinary Profile prefix and payload. On success returns
    /// `(header_start, header_end, stamp)` inside `data`.
    pub fn inspect_with_prefix(
        &self,
        prefix: Option<&[u8; 8]>,
        data: &[u8],
        expected: Option<MethodKind>,
    ) -> Result<(usize, usize, Stamp), ProfileCheckStatus> {
        let err = ProfileCheckStatus::Error;
        if prefix.is_some() == self.profile.method() {
            return Err(err);
        }
        let range = self.header_range(data.len()).map_err(|_| err)?;
        let prefix_bytes = prefix.map_or(&[][..], |p| p.as_slice());
        let total_len = prefix_bytes.len().checked_add(data.len()).ok_or(err)?;
        self.header_bounds(total_len).map_err(|_| err)?;
        let stamp = self.inspect_parts(prefix_bytes, data, range.clone(), total_len, expected)?;
        Ok((range.start, range.end, stamp))
    }
    pub fn protect_message(&self, message: &mut crate::Message, stamp: Stamp) -> Result<(), Error> {
        let prefix = (!self.profile.method()).then(|| message.protection_prefix());
        let out = self.protect_with_prefix(prefix.as_ref(), &message.payload, stamp)?;
        message.payload = bytes::Bytes::from(out);
        Ok(())
    }
    pub fn inspect_message(
        &self,
        message: &crate::Message,
    ) -> (bytes::Bytes, Result<Stamp, ProfileCheckStatus>) {
        use crate::protocol::message_type;
        let prefix = (!self.profile.method()).then(|| message.protection_prefix());
        let expected = if self.profile.method() {
            match message.message_type {
                message_type::REQUEST | message_type::REQUEST_NO_RETURN => {
                    Some(MethodKind::Request)
                }
                message_type::RESPONSE => Some(MethodKind::Response),
                message_type::ERROR => Some(MethodKind::ErrorResponse),
                _ => None,
            }
        } else {
            None
        };
        let data = &message.payload;
        let Ok(range) = self.header_range(data.len()) else {
            return (Default::default(), Err(ProfileCheckStatus::Error));
        };
        let prefix_bytes = prefix.as_ref().map_or(&[][..], |p| p.as_slice());
        let stamp = match prefix_bytes.len().checked_add(data.len()) {
            Some(total_len) if self.header_bounds(total_len).is_ok() => {
                self.inspect_parts(prefix_bytes, data, range.clone(), total_len, expected)
            }
            _ => Err(ProfileCheckStatus::Error),
        };
        let body = if range.start == 0 {
            data.slice(range.end..)
        } else {
            let mut bytes = Vec::with_capacity(data.len() - self.profile.header_bytes());
            bytes.extend_from_slice(&data[..range.start]);
            bytes.extend_from_slice(&data[range.end..]);
            bytes.into()
        };
        (body, stamp)
    }
    /// Unverified Source ID for attributing a damaged request to an already
    /// known stream. A reply must use the stamp returned by `inspect`.
    pub fn source_hint(&self, frame: &[u8]) -> Option<u32> {
        if !self.profile.method() {
            return None;
        }
        let end = (self.offset / 8) as usize + self.profile.header_bytes();
        let word = frame.get(end - 4..end)?.try_into().ok()?;
        Some(u32::from_be_bytes(word) & 0x0fff_ffff)
    }
    fn inspect_parts(
        &self,
        prefix: &[u8],
        body: &[u8],
        header_range: std::ops::Range<usize>,
        total_len: usize,
        expected: Option<MethodKind>,
    ) -> Result<Stamp, ProfileCheckStatus> {
        use Profile::*;
        let err = ProfileCheckStatus::Error;
        let h = &body[header_range];
        let p = self.profile;
        let (pos, width) = p.crc_field();
        let word = |i: usize| u32::from_be_bytes(h[i..i + 4].try_into().unwrap());
        let short = |i: usize| u16::from_be_bytes([h[i], h[i + 1]]) as u32;
        let (n, id, c) = match p {
            P04 | P04m | P44 | P44m => (Some(short(0)), Some(word(4)), short(2)),
            P07 | P07m | P08 | P08m => (Some(word(width)), Some(word(width + 8)), word(width + 4)),
            P05 => (None, None, h[2] as u32),
            P06 => (Some(short(2)), None, h[4] as u32),
            P11 | P22 => (None, None, (h[1] & 15) as u32),
        };
        if n.is_some_and(|n| n as usize != total_len)
            || id.is_some_and(|v| Some(v) != self.data_id)
            || c > p.counter_max()
            || (self.data_id_mode == Some(DataIdMode::Nibble)
                && self.data_id.is_none_or(|id| h[1] >> 4 != (id >> 8) as u8))
        {
            return Err(err);
        }
        let crc = self.crc_parts(prefix, body, c);
        if if p == P05 {
            h[..2] != (crc as u16).to_le_bytes()
        } else {
            h[pos..pos + width] != crc.to_be_bytes()[8 - width..]
        } {
            return Err(err);
        }
        let method = match (p.method(), expected) {
            (true, Some(kind)) => {
                let v = word(h.len() - 4);
                if v >> 28 != kind as u32 {
                    return Err(err);
                }
                Some(MethodHeader {
                    kind,
                    source_id: v & 0x0fff_ffff,
                })
            }
            (false, None) => None,
            _ => return Err(err),
        };
        Ok(Stamp { counter: c, method })
    }
    /// Verify integrity before the caller uses the source ID to select receive state.
    pub fn inspect(
        &self,
        frame: &[u8],
        expected: Option<MethodKind>,
    ) -> Result<Stamp, ProfileCheckStatus> {
        let range = self
            .header_bounds(frame.len())
            .map_err(|_| ProfileCheckStatus::Error)?;
        self.inspect_parts(&[], frame, range, frame.len(), expected)
    }
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum MethodKind {
    Request = 0,
    Response = 4,
    ErrorResponse = 5,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MethodHeader {
    pub kind: MethodKind,
    pub source_id: u32,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Stamp {
    pub counter: u32,
    pub method: Option<MethodHeader>,
}
impl Stamp {
    pub fn ordinary(counter: u32) -> Self {
        Self {
            counter,
            method: None,
        }
    }
    pub fn source_id(self) -> Option<u32> {
        self.method.map(|m| m.source_id)
    }
    pub fn reply(self, error: bool) -> Self {
        Self {
            method: self.method.map(|m| MethodHeader {
                kind: if error {
                    MethodKind::ErrorResponse
                } else {
                    MethodKind::Response
                },
                ..m
            }),
            ..self
        }
    }
    pub fn matches_request(self, request: Self) -> bool {
        self.counter == request.counter
            && self.method.map(|m| m.source_id) == request.method.map(|m| m.source_id)
    }
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u32)]
pub enum ProfileCheckStatus {
    Ok = 1,
    OkSomeLost,
    Repeated,
    WrongSequence,
    NoNewData,
    Error,
}
impl ProfileCheckStatus {
    pub fn accepted(self) -> bool {
        matches!(self, Self::Ok | Self::OkSomeLost)
    }
}

#[derive(Default, Debug)]
pub struct Sequence {
    previous: Option<u32>,
}
impl Sequence {
    /// Figure 6.21: a counter jump resynchronizes; an integrity failure never does.
    pub fn check(
        &mut self,
        cfg: &ProfileConfig,
        frame: Option<Result<Stamp, ProfileCheckStatus>>,
    ) -> ProfileCheckStatus {
        use ProfileCheckStatus::*;
        let stamp = match frame {
            None => return NoNewData,
            Some(Err(e)) => return e,
            Some(Result::Ok(s)) => s,
        };
        let max = cfg.profile.counter_max();
        if stamp.counter > max {
            return Error;
        }
        let prev = self.previous.replace(stamp.counter).unwrap_or(max);
        let delta = (u64::from(max) + 1 + u64::from(stamp.counter) - u64::from(prev))
            % (u64::from(max) + 1);
        match delta {
            0 => Repeated,
            d if d > u64::from(cfg.max_delta_counter) => WrongSequence,
            1 => Ok,
            _ => OkSomeLost,
        }
    }
}

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct E2eStatus {
    pub profile: ProfileCheckStatus,
    pub state: Option<SmState>,
}
