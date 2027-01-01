//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.
use crate::protocol::message_type;
#[cfg(test)]
use crate::protocol::return_code;
use crate::{ByteBudget, Bytes, Error, Message, Reservation};
use std::collections::{BTreeMap, HashMap, hash_map::RandomState};
use std::hash::BuildHasher;
#[derive(Debug, Clone)]
pub struct TpConfig {
    pub datagram_budget: usize,
}
impl TpConfig {
    fn plan(&self, len: usize) -> Result<(bool, usize, usize), Error> {
        let direct = self
            .datagram_budget
            .checked_sub(16)
            .ok_or(Error::Configuration)?
            .min(1400);
        let tp = len > direct;
        let (count, size) = if tp {
            let size = (self
                .datagram_budget
                .checked_sub(20)
                .ok_or(Error::Configuration)?
                / 16
                * 16)
                .min(1392);
            if size == 0 {
                return Err(Error::Configuration);
            }
            (len.div_ceil(size), size)
        } else {
            (1, len)
        };
        Ok((tp, count, size))
    }
    pub fn encoded_size(&self, len: usize) -> Result<usize, Error> {
        let (tp, count, _) = self.plan(len)?;
        count
            .checked_mul(if tp { 20 } else { 16 })
            .and_then(|h| h.checked_add(len))
            .ok_or(Error::TooLarge)
    }
}
/// Scatter representation: fixed SOME/IP/TP headers and a shared application slice.
#[derive(Debug, Clone)]
pub struct Segment {
    header: [u8; 20],
    pub payload: Bytes,
}
impl Segment {
    pub fn header(&self) -> &[u8] {
        if self.header[14] & message_type::TP_FLAG == 0 {
            &self.header[..16]
        } else {
            &self.header
        }
    }
    /// Replace the last datagram; the client and gateway writers reuse this allocation.
    pub fn encode_notification_into(&self, session_id: Option<u16>, out: &mut Vec<u8>) {
        out.clear();
        let header = self.header();
        out.reserve(header.len() + self.payload.len());
        out.extend_from_slice(header);
        if let Some(session) = session_id {
            out[10..12].copy_from_slice(&session.to_be_bytes());
        }
        out.extend_from_slice(&self.payload);
    }
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        self.encode_notification_into(None, out);
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }
}
/// R24-11 §4.2.1.4 and PRS_SOMEIP_00732. Validate the complete message before
/// yielding its first datagram. No payload copy or per-segment allocation.
pub fn segment_parts<'a>(
    m: &'a Message,
    c: &TpConfig,
) -> Result<impl ExactSizeIterator<Item = Segment> + use<'a>, Error> {
    let mut header = [0; 20];
    header[..16].copy_from_slice(&m.encode_header()?);
    if m.message_type & message_type::TP_FLAG != 0 {
        return Err(Error::InvalidSegment);
    }
    let (tp, count, size) = c.plan(m.payload.len())?;
    let len = m.payload.len();
    if tp {
        if m.session_id == 0 {
            return Err(Error::InvalidSegment);
        }
        header[14] |= message_type::TP_FLAG;
    }
    // PRS_SOMEIP_00733/00734/00736: equal aligned nonfinal lengths, ascending offsets.
    Ok((0..count).map(move |index| {
        let start = index * size;
        let end = start + size.min(len - start);
        let mut header = header;
        if tp {
            header[4..8].copy_from_slice(&((end - start + 12) as u32).to_be_bytes());
            // encode_header already checked that the complete payload fits u32.
            header[16..].copy_from_slice(&((start as u32) | u32::from(end < len)).to_be_bytes());
        }
        Segment {
            header,
            payload: m.payload.slice(start..end),
        }
    }))
}
#[cfg(test)]
fn fragments(message: &Message, config: &TpConfig) -> Result<Vec<Message>, Error> {
    segment_parts(message, config)?
        .map(|part| Message::decode_owned(part.encode().into(), usize::MAX, Default::default()))
        .collect()
}
#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct Key<P> {
    peer: P,
    service: u16,
    method: u16,
    client: u16,
    version: u8,
    kind: u8,
}
impl<P> Key<P> {
    fn new(peer: P, header: &Message) -> Self {
        Self {
            peer,
            service: header.service_id,
            method: header.method_id,
            client: header.client_id,
            version: header.interface_version,
            kind: header.message_type & !message_type::TP_FLAG,
        }
    }
}
#[derive(Clone, Copy)]
struct FastBuildHasher {
    seed: u64,
}
impl FastBuildHasher {
    fn new() -> Self {
        // Derive an unpredictable per-instance seed from the OS-seeded RandomState
        // so attacker-controlled network keys cannot trigger HashDoS collisions.
        Self {
            seed: RandomState::new().hash_one(0u64),
        }
    }
}
impl Default for FastBuildHasher {
    fn default() -> Self {
        Self::new()
    }
}
struct FastHasher(u64);
impl std::hash::BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(self.seed)
    }
}
impl std::hash::Hasher for FastHasher {
    fn finish(&self) -> u64 {
        let mut h = self.0;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h
    }
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517cc1b727220a95;
        let mut h = self.0;
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(chunk)).wrapping_mul(K);
        }
        for &b in remainder {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
        }
        self.0 = h;
    }
    fn write_u8(&mut self, i: u8) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517cc1b727220a95);
    }
    fn write_u16(&mut self, i: u16) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517cc1b727220a95);
    }
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517cc1b727220a95);
    }
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517cc1b727220a95);
    }
}
fn segment_bounds(
    raw: &[u8],
    session_id: u16,
    capacity: usize,
) -> Result<(usize, usize, bool), Error> {
    if raw.len() <= 4 || session_id == 0 {
        return Err(Error::InvalidSegment);
    }
    let h = u32::from_be_bytes(raw[..4].try_into().unwrap());
    // PRS_SOMEIP_00726: reserved bits are ignored, never validated.
    let start = (h & !15) as usize;
    let data = &raw[4..];
    let more = h & 1 != 0;
    let end = start.checked_add(data.len()).ok_or(Error::TooLarge)?;
    // PRS_SOMEIP_00042, PRS_SOMEIP_00728: the reassembled payload plus
    // the final eight SOME/IP header bytes must fit the 32-bit Length.
    // Reject an impossible original message before retaining fragments,
    // even when deployment buffering is larger than the protocol range.
    if end > u32::MAX as usize - crate::protocol::LENGTH_FIELD_OVERHEAD {
        return Err(Error::TooLarge);
    }
    // PRS_SOMEIP_00729: only nonfinal segment data must be 16-byte aligned.
    if more && !data.len().is_multiple_of(16) {
        return Err(Error::InvalidSegment);
    }
    // PRS_SOMEIP_00743: admission follows available receiver buffering.
    if end > capacity {
        return Err(Error::ResourceExhausted);
    }
    Ok((start, end, more))
}
const ASSEMBLY_OVERHEAD: usize = 128;
struct Assembly {
    message: Message,
    session: u16,
    /// Single budget reservation covering this assembly's buffered bytes and
    /// bookkeeping overhead. For in-order arrivals this covers the full capacity of `in_order_buf`
    /// plus `ASSEMBLY_OVERHEAD`; for out-of-order arrivals it covers all
    /// retained fragments plus per-fragment `ASSEMBLY_OVERHEAD`. On completion,
    /// the reservation is shrunk directly to `end` and attached to the output
    /// payload without taking a second `end`-sized reservation.
    reservation: Reservation,
    /// Fast contiguous accumulation buffer for in-order arrivals (`in_order == true`).
    /// Holds all assembled bytes in place so completion transfers ownership
    /// directly without a second copy.
    in_order_buf: Vec<u8>,
    data: Vec<(usize, Bytes)>,
    /// When true, `0..contiguous_end` is completely and contiguously covered
    /// in arrival order inside `in_order_buf`, so `covered` and `data` stay empty.
    in_order: bool,
    contiguous_end: usize,
    covered: BTreeMap<usize, usize>,
    end: usize,
    last_end: Option<usize>,
    time: u64,
}
impl Assembly {
    // PRS_SOMEIP_00743: charge spare capacity before allocating it. An
    // optional growth step must never cause a fitting segment to be rejected.
    fn reserve_contiguous(&mut self, end: usize, more: bool) -> Result<(), Error> {
        let capacity = self.in_order_buf.capacity();
        if end <= capacity {
            return Ok(());
        }
        let preferred = if more {
            capacity.saturating_mul(2).max(end)
        } else {
            end
        };
        let target = if preferred > end && self.reservation.try_grow(preferred - capacity).is_ok() {
            preferred
        } else {
            self.reservation
                .try_grow(end - capacity)
                .map_err(|_| Error::ResourceExhausted)?;
            end
        };
        if self
            .in_order_buf
            .try_reserve_exact(target - self.in_order_buf.len())
            .is_err()
        {
            self.reservation.shrink_to(capacity + ASSEMBLY_OVERHEAD);
            return Err(Error::ResourceExhausted);
        }
        Ok(())
    }

    fn spill_in_order(&mut self) {
        if !self.in_order {
            return;
        }
        if !self.in_order_buf.is_empty() {
            self.in_order_buf.shrink_to_fit();
            self.reservation
                .shrink_to(self.in_order_buf.capacity() + ASSEMBLY_OVERHEAD);
            let buf = std::mem::take(&mut self.in_order_buf);
            self.data.push((0, Bytes::from(buf)));
        }
        if self.contiguous_end > 0 {
            self.covered.insert(0, self.contiguous_end);
        }
        self.in_order = false;
    }
    fn merge_covered(&mut self, start: usize, end: usize) {
        debug_assert!(!self.in_order);
        // Merge coverage independently from arrival order. Retained fragments
        // carry metadata charges, bounding both this map and overwrite history.
        let (mut left, mut right) = (start, end);
        if let Some((&begin, &limit)) = self.covered.range(..=start).next_back()
            && limit >= start
        {
            self.covered.remove(&begin);
            left = begin;
            right = right.max(limit);
        }
        while let Some((&begin, &limit)) = self.covered.range(left..).next()
            && begin <= right
        {
            self.covered.remove(&begin);
            right = right.max(limit);
        }
        self.covered.insert(left, right);
    }
    fn is_complete(&self) -> bool {
        let Some(last) = self.last_end else {
            return false;
        };
        if last != self.end {
            return false;
        }
        if self.in_order {
            self.contiguous_end == self.end
        } else {
            self.covered.len() == 1 && self.covered.first_key_value() == Some((&0, &self.end))
        }
    }
}
/// Identifiers only. Diagnostic callbacks never receive message bytes.
#[derive(Clone, Copy, Debug)]
pub struct FragmentId {
    pub service: u16,
    pub method: u16,
    pub client: u16,
    pub session: u16,
}
impl From<&Message> for FragmentId {
    fn from(m: &Message) -> Self {
        Self {
            service: m.service_id,
            method: m.method_id,
            client: m.client_id,
            session: m.session_id,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassemblyFailure {
    InactivityTimeout,
    SessionSuperseded { by_session: u16 },
    Rejected(Error),
}
type Observer<P> = Box<dyn Fn(P, FragmentId, ReassemblyFailure) + Send + Sync>;
pub struct Reassembler<P = u64> {
    entries: HashMap<Key<P>, Assembly, FastBuildHasher>,
    observer: Option<Observer<P>>,
    budget: ByteBudget,
    max_sessions: usize,
    timeout_ms: u64,
    /// Lower bound on the earliest expiry timestamp across active assemblies,
    /// or `None` when `entries` is empty. Lets `expire` skip map scans before
    /// any assembly can time out.
    next_expiry: Option<u64>,
    /// Size of the most recently completed multi-segment in-order message,
    /// used as a bounded initial capacity hint for subsequent assemblies to
    /// avoid repeated doubling reallocations on steady large streams.
    last_in_order_len: usize,
}
impl<P: Copy + Eq + std::hash::Hash> Reassembler<P> {
    /// PRS_SOMEIP_00740, PRS_SOMEIP_00743: deployment supplies concurrent
    /// assembly and retained-byte limits, not a separate business-message cap.
    /// The byte limit covers fragments, per-fragment bookkeeping and the
    /// completed output while it remains referenced by its consumer.
    pub fn new(max_bytes: usize, max_sessions: usize, timeout_ms: u64) -> Self {
        Self::with_budget(ByteBudget::new(max_bytes), max_sessions, timeout_ms)
    }
    pub fn with_budget(budget: ByteBudget, max_sessions: usize, timeout_ms: u64) -> Self {
        Self {
            entries: HashMap::with_hasher(FastBuildHasher::new()),
            observer: None,
            budget,
            max_sessions,
            timeout_ms,
            next_expiry: None,
            last_in_order_len: 0,
        }
    }
    fn entry_expiry(time: u64, timeout_ms: u64) -> u64 {
        if timeout_ms == 0 {
            0
        } else {
            time.saturating_add(timeout_ms)
        }
    }
    fn record_expiry(&mut self, time: u64) {
        let expiry = Self::entry_expiry(time, self.timeout_ms);
        self.next_expiry = if self.entries.len() == 1 {
            Some(expiry)
        } else {
            Some(
                self.next_expiry
                    .map_or(expiry, |current| current.min(expiry)),
            )
        };
    }
    fn clear_expiry_if_empty(&mut self) {
        if self.entries.is_empty() {
            self.next_expiry = None;
        }
    }
    pub fn observe_failures(
        mut self,
        observer: impl Fn(P, FragmentId, ReassemblyFailure) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Box::new(observer));
        self
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn usage(&self) -> (usize, usize) {
        (self.entries.len(), self.budget.used())
    }
    pub fn expire(&mut self, now: u64) {
        let Some(next) = self.next_expiry else {
            debug_assert!(self.entries.is_empty());
            return;
        };
        if now < next {
            return;
        }
        let timeout_ms = self.timeout_ms;
        let mut earliest: Option<u64> = None;
        // PRS_SOMEIP_00379: cancel on reception inactivity, including equality.
        self.entries.retain(|key, a| {
            let expired = now.saturating_sub(a.time) >= timeout_ms;
            if expired {
                if let Some(report) = &self.observer {
                    report(
                        key.peer,
                        (&a.message).into(),
                        ReassemblyFailure::InactivityTimeout,
                    );
                }
                false
            } else {
                let expiry = Self::entry_expiry(a.time, timeout_ms);
                earliest = Some(earliest.map_or(expiry, |current| current.min(expiry)));
                true
            }
        });
        self.next_expiry = earliest;
    }
    /// peer must include domain, source and destination endpoint identity; caller validates configured message identity.
    /// Bounded out-of-order reception: gaps wait for the inactivity timeout.
    /// PRS_SOMEIP_00747: ascending and descending arrivals share one coverage algorithm.
    /// Completion requires contiguous coverage from zero to the declared end.
    /// This product tolerance intentionally differs from R24-11 PRS_SOMEIP_00749
    /// (immediate gap cancellation); overlap remains last-arrival-wins (00752).
    pub fn push(&mut self, peer: P, m: Message, now: u64) -> Result<Option<Message>, Error> {
        let identity = FragmentId::from(&m);
        let is_tp = m.message_type & message_type::TP_FLAG != 0;
        let payload = m.payload;
        let header = Message {
            payload: Bytes::new(),
            ..m
        };
        let result = self.accept_payload(peer, header, PayloadInput::Owned(payload), now);
        if is_tp
            && let Err(error) = &result
            && let Some(report) = &self.observer
        {
            report(peer, identity, ReassemblyFailure::Rejected(error.clone()));
        }
        result
    }
    /// Feed a decoded header and borrowed payload slice (for example directly
    /// from a reusable UDP receive buffer). In-order TP fragments append
    /// straight into the assembly buffer without allocating per-fragment `Bytes`.
    pub fn push_borrowed(
        &mut self,
        peer: P,
        header: Message,
        payload: &[u8],
        now: u64,
    ) -> Result<Option<Message>, Error> {
        let identity = FragmentId::from(&header);
        let is_tp = header.message_type & message_type::TP_FLAG != 0;
        let result = self.accept_payload(peer, header, PayloadInput::Borrowed(payload), now);
        if is_tp
            && let Err(error) = &result
            && let Some(report) = &self.observer
        {
            report(peer, identity, ReassemblyFailure::Rejected(error.clone()));
        }
        result
    }
    /// Append a prefix of TP payloads with the same validated SOME/IP header,
    /// peer and reception time as the preceding segment. The caller must feed
    /// the unconsumed suffix through normal admission, including the final
    /// segment. No speculative reservation survives a failed batch admission.
    pub fn extend_contiguous(
        &mut self,
        peer: P,
        header: &Message,
        payloads: &[&[u8]],
        now: u64,
    ) -> usize {
        if payloads.is_empty()
            || self.timeout_ms == 0
            || header.message_type & message_type::TP_FLAG == 0
        {
            return 0;
        }
        let Some(a) = self.entries.get_mut(&Key::new(peer, header)) else {
            return 0;
        };
        if !a.in_order || a.session != header.session_id || a.time != now {
            return 0;
        }
        // Leave gaps, overlaps and terminal offsets to normal admission.
        let mut end = a.end;
        let mut count = 0;
        for payload in payloads {
            let Ok((start, next, true)) =
                segment_bounds(payload, header.session_id, self.budget.capacity())
            else {
                break;
            };
            if start != end {
                break;
            }
            end = next;
            count += 1;
        }
        // PRS_SOMEIP_00743: if the batch does not fit, retry individually so
        // rejection still occurs on the first segment exceeding the byte budget.
        if count == 0 || a.reserve_contiguous(end, true).is_err() {
            return 0;
        }
        for payload in &payloads[..count] {
            a.in_order_buf.extend_from_slice(&payload[4..]);
        }
        a.end = end;
        a.contiguous_end = end;
        count
    }
    fn start_assembly(
        budget: &ByteBudget,
        header: Message,
        payload: PayloadInput<'_>,
        (start, end, more): (usize, usize, bool),
        now: u64,
        capacity_hint: usize,
    ) -> Result<Assembly, Error> {
        let session = header.session_id;
        let data_len = payload.as_slice().len() - 4;
        let charge = data_len
            .checked_add(ASSEMBLY_OVERHEAD)
            .ok_or(Error::ResourceExhausted)?;
        let hint = capacity_hint.min(128 * 1024);
        let (reservation, initial_capacity) = if start == 0
            && more
            && hint > data_len
            && let Some(hint_charge) = hint.checked_add(ASSEMBLY_OVERHEAD)
            && let Ok(reservation) = budget.try_reserve(hint_charge)
        {
            (reservation, hint)
        } else {
            (
                budget
                    .try_reserve(charge)
                    .map_err(|_| Error::ResourceExhausted)?,
                data_len,
            )
        };
        if start == 0 {
            let data = &payload.as_slice()[4..];
            let mut in_order_buf = Vec::new();
            in_order_buf
                .try_reserve_exact(initial_capacity)
                .map_err(|_| Error::ResourceExhausted)?;
            in_order_buf.extend_from_slice(data);
            Ok(Assembly {
                message: header,
                session,
                reservation,
                in_order_buf,
                data: Vec::new(),
                in_order: true,
                contiguous_end: end,
                covered: BTreeMap::new(),
                end,
                last_end: (!more).then_some(end),
                time: now,
            })
        } else {
            let mut covered = BTreeMap::new();
            covered.insert(start, end);
            Ok(Assembly {
                message: header,
                session,
                reservation,
                in_order_buf: Vec::new(),
                data: vec![(start, payload.into_payload_bytes())],
                in_order: false,
                contiguous_end: 0,
                covered,
                end,
                last_end: (!more).then_some(end),
                time: now,
            })
        }
    }
    fn accept_payload(
        &mut self,
        peer: P,
        header: Message,
        payload: PayloadInput<'_>,
        now: u64,
    ) -> Result<Option<Message>, Error> {
        self.expire(now);
        if header.message_type & message_type::TP_FLAG == 0 {
            let retained = match payload {
                PayloadInput::Owned(bytes) => self
                    .budget
                    .retain(bytes, 0)
                    .map_err(|_| Error::ResourceExhausted)?,
                PayloadInput::Borrowed(slice) => {
                    if slice.is_empty() {
                        Bytes::new()
                    } else {
                        let reservation = self
                            .budget
                            .try_reserve(slice.len())
                            .map_err(|_| Error::ResourceExhausted)?;
                        reservation.attach_vec(slice.to_vec())
                    }
                }
            };
            return Ok(Some(Message {
                payload: retained,
                ..header
            }));
        }
        let key = Key::new(peer, &header);
        // PRS_SOMEIP_00754: an obvious TP error cancels this buffer, including
        // truncated headers and misaligned nonfinal segments.
        let (start, end, more) = match segment_bounds(
            payload.as_slice(),
            header.session_id,
            self.budget.capacity(),
        ) {
            Ok(parsed) => parsed,
            Err(error) => {
                self.entries.remove(&key);
                self.clear_expiry_if_empty();
                return Err(error);
            }
        };
        let return_code = header.return_code;
        let entry_count = self.entries.len();
        // PRS_SOMEIP_00740: Key includes peer endpoint and Client ID.
        // PRS_SOMEIP_00742, PRS_SOMEIP_00750: a new session replaces the buffer;
        // different sessions in one buffer are never merged.
        let completed = match self.entries.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut occupied) => {
                if occupied.get().session != header.session_id {
                    let prev = occupied.remove();
                    if let Some(report) = &self.observer {
                        report(
                            peer,
                            (&prev.message).into(),
                            ReassemblyFailure::SessionSuperseded {
                                by_session: header.session_id,
                            },
                        );
                    }
                    drop(prev);
                    if self.entries.len() >= self.max_sessions {
                        self.clear_expiry_if_empty();
                        return Err(Error::ResourceExhausted);
                    }
                    let a = match Self::start_assembly(
                        &self.budget,
                        header,
                        payload,
                        (start, end, more),
                        now,
                        self.last_in_order_len,
                    ) {
                        Ok(a) => a,
                        Err(error) => {
                            self.clear_expiry_if_empty();
                            return Err(error);
                        }
                    };
                    if a.is_complete() {
                        self.clear_expiry_if_empty();
                        Some(a)
                    } else {
                        self.entries.insert(key, a);
                        self.record_expiry(now);
                        None
                    }
                } else {
                    let a = occupied.get_mut();
                    if let Some(last) = a.last_end
                        && (end > last || (!more && last != end))
                    {
                        occupied.remove();
                        self.clear_expiry_if_empty();
                        return Err(Error::InvalidSegment);
                    }
                    if !more && a.end > end {
                        occupied.remove();
                        self.clear_expiry_if_empty();
                        return Err(Error::InvalidSegment);
                    }
                    if a.in_order && start == a.contiguous_end {
                        let data = &payload.as_slice()[4..];
                        if a.reserve_contiguous(end, more).is_err() {
                            occupied.remove();
                            self.clear_expiry_if_empty();
                            return Err(Error::ResourceExhausted);
                        }
                        a.in_order_buf.extend_from_slice(data);
                        a.contiguous_end = end;
                        a.end = end;
                        a.time = now;
                        if !more {
                            a.last_end = Some(end);
                        }
                    } else {
                        let data_len = payload.as_slice().len() - 4;
                        let Some(charge) = data_len.checked_add(ASSEMBLY_OVERHEAD) else {
                            occupied.remove();
                            self.clear_expiry_if_empty();
                            return Err(Error::ResourceExhausted);
                        };
                        // Release unused contiguous space before admitting a gap or overlap.
                        a.spill_in_order();
                        if a.reservation.try_grow(charge).is_err() {
                            occupied.remove();
                            self.clear_expiry_if_empty();
                            return Err(Error::ResourceExhausted);
                        }
                        // PRS_SOMEIP_00752: keep arrival order; completion overwrites older bytes.
                        // PRS_SOMEIP_00753: optional cancellation on changed bytes is not selected.
                        a.data.push((start, payload.into_payload_bytes()));
                        a.merge_covered(start, end);
                        a.end = a.end.max(end);
                        a.time = now;
                        if !more {
                            a.last_end = Some(end);
                        }
                    }
                    // PRS_SOMEIP_00744: all bytes must be covered before application delivery.
                    if a.is_complete() {
                        let done = occupied.remove();
                        self.clear_expiry_if_empty();
                        Some(done)
                    } else {
                        self.record_expiry(now);
                        None
                    }
                }
            }
            std::collections::hash_map::Entry::Vacant(vacant) => {
                if entry_count >= self.max_sessions {
                    return Err(Error::ResourceExhausted);
                }
                let a = Self::start_assembly(
                    &self.budget,
                    header,
                    payload,
                    (start, end, more),
                    now,
                    self.last_in_order_len,
                )?;
                if a.is_complete() {
                    Some(a)
                } else {
                    vacant.insert(a);
                    self.record_expiry(now);
                    None
                }
            }
        };
        if let Some(mut a) = completed {
            // PRS_SOMEIP_00745, PRS_SOMEIP_00746: completing arrival's code,
            // adapted message type with no TP header in the delivered payload.
            a.message.message_type &= !message_type::TP_FLAG;
            a.message.return_code = return_code;
            if a.in_order {
                self.last_in_order_len = a.end;
                a.in_order_buf.shrink_to_fit();
                a.reservation.shrink_to(a.in_order_buf.capacity());
                a.message.payload = a.reservation.attach_vec(a.in_order_buf);
            } else {
                let mut payload = Vec::new();
                if payload.try_reserve_exact(a.end).is_err() {
                    return Err(Error::ResourceExhausted);
                }
                payload.resize(a.end, 0);
                for (start, bytes) in a.data {
                    payload[start..start + bytes.len()].copy_from_slice(&bytes);
                }
                // Complete coverage of `0..a.end` guarantees the retained fragments
                // already reserved at least `a.end` bytes plus bookkeeping overhead.
                a.reservation.shrink_to(a.end);
                a.message.payload = a.reservation.attach_vec(payload);
            }
            return Ok(Some(a.message));
        }
        Ok(None)
    }
}
enum PayloadInput<'a> {
    Owned(Bytes),
    Borrowed(&'a [u8]),
}
impl PayloadInput<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::Borrowed(slice) => slice,
        }
    }
    fn into_payload_bytes(self) -> Bytes {
        match self {
            Self::Owned(bytes) => bytes.slice(4..),
            Self::Borrowed(slice) => Bytes::copy_from_slice(&slice[4..]),
        }
    }
}
#[cfg(test)]
mod hasher_tests {
    use super::FastBuildHasher;
    use std::hash::BuildHasher;

    #[test]
    fn tp_fast_build_hasher_randomizes_seed_per_instance() {
        let key = (0x1234u16, 0x0001u16, 0x0002u16, 0x01u8);
        let first = FastBuildHasher::new();
        assert_eq!(first.hash_one(key), first.hash_one(key));
        let distinct = (0..16).any(|_| FastBuildHasher::new().hash_one(key) != first.hash_one(key));
        assert!(distinct, "FastBuildHasher must not use a fixed zero seed");
    }
}

#[cfg(test)]
#[path = "internal_tests/tp_more_tests.rs"]
mod more_tests;
#[cfg(test)]
#[path = "internal_tests/tp_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "internal_tests/tp_resource_tests.rs"]
mod resource_tests;

#[cfg(test)]
#[path = "internal_tests/tp_reordering_tests.rs"]
mod reordering_tests;

#[cfg(test)]
#[path = "internal_tests/tp_audit_closure_tests.rs"]
mod audit_closure_tests;
