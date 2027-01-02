//! Deterministic outbound network correlation, write-progress gating,
//! transport epoch rotation, and Client ID quarantine ledger.
//!
//! Pure protocol state machines: zero OS sockets, clocks, locks, atomics,
//! randomness, logging, or external-state closures.

use crate::call::{
    CallEventReject, CallMode, CallSlotState, ReplyKind, SendGate, SendProgress, TerminalKind,
};
use crate::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::FastBuildHasher;
use someipx_wire::protocol::message_type;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};

// ============================================================================
// Domain/Runtime Client ID Allocation & Datagram Quarantine Ledger
// ============================================================================

/// Error returned when a Client ID prefix has invalid bounds or zero free IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientIdError {
    InvalidBounds,
    Exhausted,
}

/// Pure-data 16-bit Client ID allocator with monotonic-clock datagram quarantine.
///
/// Stream (TCP/TLS) leases return immediately on release; datagram (UDP/DTLS)
/// leases keep their `used` bit set until `quarantine_until <= now` so late
/// UDP/DTLS responses cannot alias a newly allocated lease.
#[derive(Debug)]
pub struct ClientIdLedger {
    used: [u64; 1024],
    quarantined: BinaryHeap<Reverse<(MonoTime, u16)>>,
}

impl Default for ClientIdLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientIdLedger {
    pub const fn new() -> Self {
        Self {
            used: [0; 1024],
            quarantined: BinaryHeap::new(),
        }
    }

    /// Reclaim all quarantined Client IDs whose release deadline is `<= now`.
    pub fn reclaim_expired(&mut self, now: MonoTime) -> usize {
        let mut reclaimed = 0;
        while let Some(&Reverse((release_at, id))) = self.quarantined.peek() {
            if release_at > now {
                break;
            }
            self.quarantined.pop();
            let idx = usize::from(id);
            self.used[idx / 64] &= !(1u64 << (idx % 64));
            reclaimed += 1;
        }
        reclaimed
    }

    /// Compute the monotonic release timestamp for a datagram lease, covering
    /// both `now + delay` and `observed_latest_deadline + delay`.
    #[inline]
    pub const fn compute_quarantine_until(
        now: MonoTime,
        delay: MonoDuration,
        observed_max_deadline: Option<MonoTime>,
    ) -> MonoTime {
        let base = now.saturating_add(delay);
        match observed_max_deadline {
            Some(deadline) => {
                let extended = deadline.saturating_add(delay);
                if extended.as_micros() > base.as_micros() {
                    extended
                } else {
                    base
                }
            }
            None => base,
        }
    }

    /// Allocate the lowest available Client ID in the inclusive range `[first, last]`.
    pub fn allocate_at(
        &mut self,
        first: u16,
        last: u16,
        now: MonoTime,
    ) -> Result<u16, ClientIdError> {
        self.reclaim_expired(now);
        if first > last {
            return Err(ClientIdError::InvalidBounds);
        }
        let (first, last) = (usize::from(first), usize::from(last));
        for (offset, used) in self.used[first / 64..=last / 64].iter_mut().enumerate() {
            let base = (first / 64 + offset) * 64;
            let low = first.saturating_sub(base);
            let high = (last - base).min(63);
            let mask = (u64::MAX << low) & (u64::MAX >> (63 - high));
            let available = !*used & mask;
            if available != 0 {
                let bit = available.trailing_zeros();
                *used |= 1u64 << bit;
                return Ok((base + bit as usize) as u16);
            }
        }
        Err(ClientIdError::Exhausted)
    }

    /// Release `id`. If `quarantine_until` is `Some(until)` with `until > now`,
    /// keep the ID unavailable until `until` elapses.
    pub fn release_at(&mut self, id: u16, quarantine_until: Option<MonoTime>, now: MonoTime) {
        self.reclaim_expired(now);
        match quarantine_until {
            Some(until) if until > now => {
                self.quarantined.push(Reverse((until, id)));
            }
            _ => {
                let idx = usize::from(id);
                self.used[idx / 64] &= !(1u64 << (idx % 64));
            }
        }
    }
}

// ============================================================================
// Outbound Association Request Correlation & Transport Epoch State Machine
// ============================================================================

/// Upper bound on distinct Ordinary Profile E2E streams tracked per transport epoch.
pub const ORDINARY_E2E_MAX_STREAMS: usize = 4096;

/// Wire-level correlation key for one in-flight outbound SOME/IP request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutboundPendingKey {
    pub service_id: u16,
    pub method_id: u16,
    pub client_id: u16,
    pub session_id: u16,
}

/// Ordinary Profile E2E stream identity within one transport epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OrdinaryE2eStreamKey {
    pub service_id: u16,
    pub method_id: u16,
    pub client_id: u16,
}

/// Pure wire header fields needed to correlate an inbound SOME/IP response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundWireHeader {
    pub service_id: u16,
    pub method_id: u16,
    pub client_id: u16,
    pub session_id: u16,
    pub interface_version: u8,
    pub message_type: u8,
    pub return_code: u8,
}

impl OutboundWireHeader {
    #[inline]
    pub const fn pending_key(&self) -> OutboundPendingKey {
        OutboundPendingKey {
            service_id: self.service_id,
            method_id: self.method_id,
            client_id: self.client_id,
            session_id: self.session_id,
        }
    }
}

/// Typed diagnostic mismatch reason when an inbound message does not complete
/// any pending outbound request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResponseMismatch {
    BeforeSendCompleted,
    NoResponseExpected,
    MessageType,
    ServiceId,
    MethodId,
    InterfaceVersion,
    ClientId,
    NoPendingSession,
}

impl ResponseMismatch {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforeSendCompleted => "before_send_completed",
            Self::NoResponseExpected => "no_response_expected",
            Self::MessageType => "message_type",
            Self::ServiceId => "service_id",
            Self::MethodId => "method_id",
            Self::InterfaceVersion => "interface_version",
            Self::ClientId => "client_id",
            Self::NoPendingSession => "no_pending_session",
        }
    }
}

/// Error returned when planning an outbound submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundSubmitError {
    AlreadyPending,
    PendingCapacityFull,
    RetiredTransportQuota,
}

/// Decision returned by [`OutboundAssociationCore::classify_incoming`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundIncomingDecision {
    /// Proceed directly to submission (which may rotate if `pending` is empty).
    Proceed,
    /// Pending key already in flight on this association.
    AlreadyPending,
    /// Must wait for existing in-flight requests to drain before rotating epoch.
    DeferForRotation,
}

/// Decision returned by [`OutboundAssociationCore::on_response`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundResponseDecision {
    /// Response validly matched and completed the pending RR call.
    Complete {
        key: OutboundPendingKey,
        job_id: u64,
        terminal: TerminalKind,
    },
    /// Response was early, mismatched, or for an FF call; pending table untouched.
    Ignored(ResponseMismatch),
}

/// Decision returned by [`OutboundAssociationCore::on_rejected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundRejectedDecision {
    /// Rejection matched a sent pending RR request and failed it.
    FailMatched {
        key: OutboundPendingKey,
        job_id: u64,
        timed_out: bool,
    },
    /// Rejection did not match any eligible sent RR request; ignored.
    Orphan,
}

/// Decision returned by [`OutboundAssociationCore::on_ff_sent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundFfSentDecision {
    Completed {
        key: OutboundPendingKey,
        job_id: u64,
        terminal: TerminalKind,
    },
    Ignored,
}

/// Protocol state of one pending outbound request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundPendingEntry {
    pub job_id: u64,
    pub interface_version: u8,
    pub deadline: FineMonoTime,
    pub slot: CallSlotState,
}

/// Pure-data state machine for one outbound physical client association.
///
/// Sole owner of:
/// - In-flight outbound `pending` requests and exact `(key, job_id)` send tracking;
/// - `written_at <= received_at` gating at nanosecond `FineMonoTime` precision;
/// - Daemon Session ID (`1..=65535`) and Ordinary Profile E2E high-water marks;
/// - Transport epoch rotation and retired ephemeral UDP socket quarantine limits.
#[derive(Debug)]
pub struct OutboundAssociationCore {
    max_pending: usize,
    max_retired: usize,
    next_session_id: u32,
    next_job_id: u64,
    epoch: u64,
    ordinary_e2e_highest: HashMap<OrdinaryE2eStreamKey, u16, FastBuildHasher>,
    retired_epochs: VecDeque<(MonoTime, u64)>,
    pending: HashMap<OutboundPendingKey, OutboundPendingEntry, FastBuildHasher>,
}

impl OutboundAssociationCore {
    pub fn new(initial_next_session: u32, max_pending: usize, max_retired: usize) -> Self {
        Self {
            max_pending,
            max_retired,
            next_session_id: initial_next_session.max(1),
            next_job_id: 1,
            epoch: 1,
            ordinary_e2e_highest: HashMap::with_hasher(FastBuildHasher::new()),
            retired_epochs: VecDeque::new(),
            pending: HashMap::with_hasher(FastBuildHasher::new()),
        }
    }

    #[inline]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    #[inline]
    pub fn is_pending_empty(&self) -> bool {
        self.pending.is_empty()
    }

    #[inline]
    pub fn can_accept_more(&self) -> bool {
        (self.next_session_id <= 65535 || self.pending.is_empty())
            && self.pending.len() < self.max_pending
    }

    #[inline]
    pub fn retired_count(&self) -> usize {
        self.retired_epochs.len()
    }

    #[inline]
    pub fn next_retired_expiry(&self) -> Option<MonoTime> {
        self.retired_epochs.front().map(|(until, _)| *until)
    }

    #[inline]
    pub fn earliest_pending_deadline(&self) -> Option<FineMonoTime> {
        self.pending.values().map(|p| p.deadline).min()
    }

    #[inline]
    pub fn ordinary_needs_rotation(&self, key: OrdinaryE2eStreamKey, session_id: u16) -> bool {
        self.ordinary_e2e_highest
            .get(&key)
            .is_some_and(|&last| session_id <= last)
            || (self.ordinary_e2e_highest.len() >= ORDINARY_E2E_MAX_STREAMS
                && !self.ordinary_e2e_highest.contains_key(&key))
    }

    /// Classify an incoming request at actor admission time before calling `submit`.
    pub fn classify_incoming(
        &self,
        ordinary: Option<(OrdinaryE2eStreamKey, u16)>,
    ) -> OutboundIncomingDecision {
        if let Some((sk, sid)) = ordinary {
            let key = OutboundPendingKey {
                service_id: sk.service_id,
                method_id: sk.method_id,
                client_id: sk.client_id,
                session_id: sid,
            };
            if self.pending.contains_key(&key) {
                return OutboundIncomingDecision::AlreadyPending;
            }
            if self.ordinary_needs_rotation(sk, sid) && !self.pending.is_empty() {
                return OutboundIncomingDecision::DeferForRotation;
            }
        }
        OutboundIncomingDecision::Proceed
    }

    /// Check whether submitting this request requires rotating the transport epoch.
    pub fn needs_epoch_rotation(&self, ordinary: Option<(OrdinaryE2eStreamKey, u16)>) -> bool {
        self.next_session_id > 65535
            || ordinary.is_some_and(|(sk, sid)| self.ordinary_needs_rotation(sk, sid))
    }

    /// Rotate the transport epoch (`PRS_SOMEIP_00521`), optionally registering a
    /// retired ephemeral UDP socket in quarantine until `retire_until`.
    ///
    /// Returns the retired epoch ID (if `track_retired_socket` is true) so the
    /// driver can bind its retired socket handle to the exact same ID.
    pub fn rotate_epoch(
        &mut self,
        track_retired_socket: bool,
        retire_until: MonoTime,
    ) -> Result<Option<u64>, OutboundSubmitError> {
        if self.retired_epochs.len() >= self.max_retired {
            return Err(OutboundSubmitError::RetiredTransportQuota);
        }
        let retired_id = if track_retired_socket {
            let id = self.epoch;
            self.retired_epochs.push_back((retire_until, id));
            Some(id)
        } else {
            None
        };
        self.epoch = self.epoch.wrapping_add(1).max(1);
        self.next_session_id = 1;
        self.ordinary_e2e_highest.clear();
        Ok(retired_id)
    }

    /// Reclaim retired transport epochs whose quarantine deadline is `<= now`.
    pub fn reclaim_retired(&mut self, now: MonoTime) -> Vec<u64> {
        let mut reclaimed = Vec::new();
        while self
            .retired_epochs
            .front()
            .is_some_and(|(until, _)| *until <= now)
        {
            if let Some((_, id)) = self.retired_epochs.pop_front() {
                reclaimed.push(id);
            }
        }
        reclaimed
    }

    /// Allocate `(client_id, session_id, job_id)` for a request being committed
    /// onto the active connection. Advances session counters immediately before
    /// the write attempt (preserving non-reuse across write failures).
    pub fn allocate_request_ids(
        &mut self,
        service_id: u16,
        method_id: u16,
        association_client_id: u16,
        ordinary: Option<(OrdinaryE2eStreamKey, u16)>,
    ) -> Result<(OutboundPendingKey, u64), OutboundSubmitError> {
        if self.pending.len() >= self.max_pending {
            return Err(OutboundSubmitError::PendingCapacityFull);
        }
        let (client_id, session_id, advance_next) = match ordinary {
            Some((sk, sid)) => (sk.client_id, sid, false),
            None => (association_client_id, self.next_session_id as u16, true),
        };
        let key = OutboundPendingKey {
            service_id,
            method_id,
            client_id,
            session_id,
        };
        if self.pending.contains_key(&key) {
            return Err(OutboundSubmitError::AlreadyPending);
        }
        if advance_next {
            self.next_session_id += 1;
        } else if let Some((sk, sid)) = ordinary {
            self.ordinary_e2e_highest.insert(sk, sid);
        }
        let job_id = self.next_job_id;
        self.next_job_id = self.next_job_id.wrapping_add(1).max(1);
        Ok((key, job_id))
    }

    /// Insert a pending outbound request after ID allocation (for RR or queued FF).
    pub fn insert_pending(
        &mut self,
        key: OutboundPendingKey,
        job_id: u64,
        interface_version: u8,
        ff: bool,
        deadline: FineMonoTime,
        written_at: Option<FineMonoTime>,
    ) {
        let mode = if ff {
            CallMode::FireAndForgetSendWait
        } else {
            CallMode::RequestResponse
        };
        let mut slot = CallSlotState::new(mode, SendGate::RequireTimestampOrder, deadline, false);
        if let Some(at) = written_at {
            slot.record_send_progress(SendProgress::Complete(Some(at)));
        } else {
            slot.record_send_progress(SendProgress::Queued);
        }
        self.pending.insert(
            key,
            OutboundPendingEntry {
                job_id,
                interface_version,
                deadline,
                slot,
            },
        );
    }

    /// Record exact write completion timestamp for `(key, job_id)`.
    /// Ignored if the job was already superseded, cancelled, or removed.
    pub fn mark_send_completed(
        &mut self,
        key: OutboundPendingKey,
        job_id: u64,
        written_at: FineMonoTime,
    ) -> bool {
        if let Some(entry) = self.pending.get_mut(&key)
            && entry.job_id == job_id
        {
            entry
                .slot
                .record_send_progress(SendProgress::Complete(Some(written_at)));
            return true;
        }
        false
    }

    /// Handle an exact FF send-completion event matching `(key, job_id)`.
    pub fn on_ff_sent(
        &mut self,
        key: OutboundPendingKey,
        job_id: u64,
        now: FineMonoTime,
    ) -> OutboundFfSentDecision {
        let matches = self.pending.get(&key).is_some_and(|entry| {
            entry.job_id == job_id && matches!(entry.slot.mode, CallMode::FireAndForgetSendWait)
        });
        if !matches {
            return OutboundFfSentDecision::Ignored;
        }
        let mut entry = self.pending.remove(&key).unwrap();
        let (terminal, _) = entry
            .slot
            .decide_send_complete(true, now)
            .expect("FF send-wait slot must be waiting");
        OutboundFfSentDecision::Completed {
            key,
            job_id,
            terminal,
        }
    }

    fn check_entry_match(
        entry: &OutboundPendingEntry,
        header: &OutboundWireHeader,
        received_at: FineMonoTime,
    ) -> Result<(), ResponseMismatch> {
        match entry.slot.check_reply_gate(Some(received_at)) {
            Ok(()) => {}
            Err(CallEventReject::BeforeSendCompleted) => {
                return Err(ResponseMismatch::BeforeSendCompleted);
            }
            Err(CallEventReject::UnexpectedReplyForFireAndForget) => {
                return Err(ResponseMismatch::NoResponseExpected);
            }
            Err(_) => return Err(ResponseMismatch::NoPendingSession),
        }
        let base_type = header.message_type & !message_type::TP_FLAG;
        if !matches!(base_type, message_type::RESPONSE | message_type::ERROR) {
            return Err(ResponseMismatch::MessageType);
        }
        if header.interface_version != entry.interface_version {
            return Err(ResponseMismatch::InterfaceVersion);
        }
        Ok(())
    }

    /// Classify why a response whose `(service, method, client, session)` key
    /// is absent from `pending` failed to match, in a single pass preserving
    /// `ClientId > ServiceId > MethodId > NoPendingSession` priority.
    fn classify_missing_key(&self, header: &OutboundWireHeader) -> ResponseMismatch {
        let mut mismatch = ResponseMismatch::NoPendingSession;
        for k in self.pending.keys() {
            if k.session_id != header.session_id {
                continue;
            }
            if k.service_id == header.service_id && k.method_id == header.method_id {
                return ResponseMismatch::ClientId;
            }
            if k.client_id == header.client_id {
                if k.method_id == header.method_id {
                    mismatch = ResponseMismatch::ServiceId;
                } else if k.service_id == header.service_id
                    && mismatch == ResponseMismatch::NoPendingSession
                {
                    mismatch = ResponseMismatch::MethodId;
                }
            }
        }
        mismatch
    }

    /// Pure correlation gate shared between normal responses (`on_response`) and
    /// body-rejected responses (`on_rejected`).
    pub fn check_response_match(
        &self,
        header: &OutboundWireHeader,
        received_at: FineMonoTime,
    ) -> Result<(), ResponseMismatch> {
        let key = header.pending_key();
        let Some(entry) = self.pending.get(&key) else {
            return Err(self.classify_missing_key(header));
        };
        Self::check_entry_match(entry, header, received_at)
    }

    /// Evaluate and commit an inbound SOME/IP response using the shared
    /// [`CallSlotState::decide_reply`] rule.
    pub fn on_response(
        &mut self,
        header: &OutboundWireHeader,
        received_at: FineMonoTime,
        decision_now: FineMonoTime,
    ) -> OutboundResponseDecision {
        if let Err(reason) = self.check_response_match(header, received_at) {
            return OutboundResponseDecision::Ignored(reason);
        }
        let key = header.pending_key();
        let mut entry = self.pending.remove(&key).unwrap();
        let reply_kind = if (header.message_type & !message_type::TP_FLAG) == message_type::RESPONSE
        {
            ReplyKind::Response
        } else {
            ReplyKind::Error
        };
        let (terminal, _) = entry
            .slot
            .decide_reply(reply_kind, Some(received_at), decision_now)
            .expect("checked response must transition waiting slot");
        OutboundResponseDecision::Complete {
            key,
            job_id: entry.job_id,
            terminal,
        }
    }

    /// Evaluate a body-rejected inbound response (e.g., TP reassembly budget
    /// exhausted) through the exact same correlation gate as normal responses.
    pub fn on_rejected(
        &mut self,
        header: &OutboundWireHeader,
        received_at: FineMonoTime,
        decision_now: FineMonoTime,
    ) -> OutboundRejectedDecision {
        let key = header.pending_key();
        let Some(entry) = self.pending.get(&key) else {
            return OutboundRejectedDecision::Orphan;
        };
        if Self::check_entry_match(entry, header, received_at).is_err() {
            return OutboundRejectedDecision::Orphan;
        }
        let mut entry = self.pending.remove(&key).unwrap();
        let (terminal, _) = entry
            .slot
            .decide_terminal(TerminalKind::ResourceExhausted, decision_now, true)
            .expect("checked rejection must transition waiting slot");
        OutboundRejectedDecision::FailMatched {
            key,
            job_id: entry.job_id,
            timed_out: terminal == TerminalKind::Timeout,
        }
    }

    /// Remove and return keys of expired requests (`deadline <= now`) or caller-abandoned
    /// requests (explicitly passed in `abandoned_keys`), in deterministic sorted order.
    pub fn expire_pending(
        &mut self,
        now: FineMonoTime,
        abandoned_keys: &[OutboundPendingKey],
    ) -> Vec<(OutboundPendingKey, u64)> {
        let mut removed: Vec<(FineMonoTime, OutboundPendingKey, u64)> =
            Vec::with_capacity(abandoned_keys.len());
        for &key in abandoned_keys {
            if let Some(mut entry) = self.pending.remove(&key) {
                let _ = entry
                    .slot
                    .decide_terminal(TerminalKind::Timeout, now, false);
                removed.push((entry.deadline, key, entry.job_id));
            }
        }
        let expired_keys: Vec<OutboundPendingKey> = self
            .pending
            .iter()
            .filter_map(|(&key, entry)| entry.slot.is_expired_at(now).then_some(key))
            .collect();
        for key in expired_keys {
            if let Some(mut entry) = self.pending.remove(&key) {
                let _ = entry
                    .slot
                    .decide_terminal(TerminalKind::Timeout, now, false);
                removed.push((entry.deadline, key, entry.job_id));
            }
        }
        removed.sort_unstable_by_key(|&(deadline, key, _)| (deadline, key));
        removed
            .into_iter()
            .map(|(_, key, job_id)| (key, job_id))
            .collect()
    }

    /// Fail all pending requests on transport error/disconnect in deterministic
    /// ascending key order and reset Ordinary Profile E2E per-connection tracking.
    pub fn on_transport_failed(&mut self, now: FineMonoTime) -> Vec<(OutboundPendingKey, u64)> {
        self.ordinary_e2e_highest.clear();
        let mut keys: Vec<OutboundPendingKey> = self.pending.keys().copied().collect();
        keys.sort_unstable();
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(mut entry) = self.pending.remove(&key) {
                let _ = entry
                    .slot
                    .decide_terminal(TerminalKind::TransportFailed, now, false);
                out.push((key, entry.job_id));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_id_ledger_enforces_quarantine_and_exhaustion_recovery() {
        let mut ledger = ClientIdLedger::new();
        let t0 = MonoTime::from_micros(1_000_000);
        let id1 = ledger.allocate_at(0x0100, 0x0101, t0).unwrap();
        let id2 = ledger.allocate_at(0x0100, 0x0101, t0).unwrap();
        assert_eq!((id1, id2), (0x0100, 0x0101));
        assert_eq!(
            ledger.allocate_at(0x0100, 0x0101, t0),
            Err(ClientIdError::Exhausted)
        );

        // Stream release recycles immediately.
        ledger.release_at(id1, None, t0);
        assert_eq!(ledger.allocate_at(0x0100, 0x0101, t0), Ok(id1));

        // Datagram quarantine covers observed max deadline + delay.
        let delay = MonoDuration::from_secs(120).unwrap();
        let max_deadline = MonoTime::from_micros(5_000_000);
        let until = ClientIdLedger::compute_quarantine_until(t0, delay, Some(max_deadline));
        assert_eq!(until, max_deadline.saturating_add(delay));

        ledger.release_at(id1, Some(until), t0);
        assert_eq!(ledger.quarantined.len(), 1);
        // 1us before expiry -> still quarantined (exhausted).
        assert_eq!(
            ledger.allocate_at(
                0x0100,
                0x0101,
                until.saturating_sub(MonoDuration::from_micros(1))
            ),
            Err(ClientIdError::Exhausted)
        );
        // At exact expiry -> reclaimed and allocatable again.
        assert_eq!(ledger.allocate_at(0x0100, 0x0101, until), Ok(id1));
        assert_eq!(ledger.quarantined.len(), 0);
    }

    #[test]
    fn outbound_core_same_microsecond_opposite_order_and_exact_ff_job_id() {
        let mut core = OutboundAssociationCore::new(1, 64, 16);
        let deadline = FineMonoTime::from_nanos(10_000_000);
        let (rr_key, rr_job) = core.allocate_request_ids(0x1234, 1, 0x0042, None).unwrap();
        core.insert_pending(rr_key, rr_job, 1, false, deadline, None);

        // Write finishes at 1_000_002 ns; early reply arrived at 1_000_001 ns (same microsecond!).
        core.mark_send_completed(rr_key, rr_job, FineMonoTime::from_nanos(1_000_002));
        let hdr = OutboundWireHeader {
            service_id: rr_key.service_id,
            method_id: rr_key.method_id,
            client_id: rr_key.client_id,
            session_id: rr_key.session_id,
            interface_version: 1,
            message_type: message_type::RESPONSE,
            return_code: 0,
        };
        assert_eq!(
            core.on_response(
                &hdr,
                FineMonoTime::from_nanos(1_000_001),
                FineMonoTime::from_nanos(2_000_000)
            ),
            OutboundResponseDecision::Ignored(ResponseMismatch::BeforeSendCompleted)
        );
        assert!(core.pending.contains_key(&rr_key));

        // Same microsecond, opposite order (received_at == 1_000_003 ns >= 1_000_002 ns) succeeds.
        assert_eq!(
            core.on_response(
                &hdr,
                FineMonoTime::from_nanos(1_000_003),
                FineMonoTime::from_nanos(2_000_000)
            ),
            OutboundResponseDecision::Complete {
                key: rr_key,
                job_id: rr_job,
                terminal: TerminalKind::Response(ReplyKind::Response),
            }
        );

        // FF send completion must match exact job_id.
        let (ff_key, ff_job) = core.allocate_request_ids(0x1234, 2, 0x0042, None).unwrap();
        core.insert_pending(ff_key, ff_job, 1, true, deadline, None);
        assert_eq!(
            core.on_ff_sent(ff_key, ff_job + 99, FineMonoTime::from_nanos(3_000_000)),
            OutboundFfSentDecision::Ignored
        );
        assert!(core.pending.contains_key(&ff_key));
        assert_eq!(
            core.on_ff_sent(ff_key, ff_job, FineMonoTime::from_nanos(3_000_000)),
            OutboundFfSentDecision::Completed {
                key: ff_key,
                job_id: ff_job,
                terminal: TerminalKind::AcceptedSend,
            }
        );
    }

    #[test]
    fn outbound_core_expire_pending_and_mismatch_priority_are_exact() {
        let mut core = OutboundAssociationCore::new(1, 64, 16);
        let (k1, j1) = core.allocate_request_ids(0x1000, 1, 0x0010, None).unwrap();
        let (k2, j2) = core.allocate_request_ids(0x1000, 2, 0x0010, None).unwrap();
        let (k3, j3) = core.allocate_request_ids(0x2000, 1, 0x0010, None).unwrap();
        let t10 = FineMonoTime::from_nanos(10_000);
        let t20 = FineMonoTime::from_nanos(20_000);
        let t30 = FineMonoTime::from_nanos(30_000);
        core.insert_pending(k1, j1, 1, false, t30, Some(FineMonoTime::ZERO));
        core.insert_pending(k2, j2, 1, false, t10, Some(FineMonoTime::ZERO));
        core.insert_pending(k3, j3, 1, false, t20, Some(FineMonoTime::ZERO));

        // Single-pass mismatch classification preserves ClientId > ServiceId > MethodId > NoPendingSession.
        let hdr_client = OutboundWireHeader {
            service_id: k1.service_id,
            method_id: k1.method_id,
            client_id: 0x0099,
            session_id: k1.session_id,
            interface_version: 1,
            message_type: message_type::RESPONSE,
            return_code: 0,
        };
        assert_eq!(
            core.check_response_match(&hdr_client, FineMonoTime::from_nanos(1)),
            Err(ResponseMismatch::ClientId)
        );
        let hdr_service = OutboundWireHeader {
            service_id: 0x9999,
            method_id: k1.method_id,
            client_id: k1.client_id,
            session_id: k1.session_id,
            interface_version: 1,
            message_type: message_type::RESPONSE,
            return_code: 0,
        };
        assert_eq!(
            core.check_response_match(&hdr_service, FineMonoTime::from_nanos(1)),
            Err(ResponseMismatch::ServiceId)
        );
        let hdr_method = OutboundWireHeader {
            service_id: k1.service_id,
            method_id: 0x9999,
            client_id: k1.client_id,
            session_id: k1.session_id,
            interface_version: 1,
            message_type: message_type::RESPONSE,
            return_code: 0,
        };
        assert_eq!(
            core.check_response_match(&hdr_method, FineMonoTime::from_nanos(1)),
            Err(ResponseMismatch::MethodId)
        );
        let hdr_none = OutboundWireHeader {
            session_id: 0x9999,
            ..hdr_method
        };
        assert_eq!(
            core.check_response_match(&hdr_none, FineMonoTime::from_nanos(1)),
            Err(ResponseMismatch::NoPendingSession)
        );
        assert_eq!(
            core.on_rejected(
                &hdr_none,
                FineMonoTime::from_nanos(1),
                FineMonoTime::from_nanos(1)
            ),
            OutboundRejectedDecision::Orphan
        );

        // expire_pending removes abandoned (including duplicates / overlap with expired) and
        // expired entries in deterministic ascending (deadline, key) order.
        let removed = core.expire_pending(t20, &[k1, k1, k2]);
        assert_eq!(removed, vec![(k2, j2), (k3, j3), (k1, j1)]);
        assert!(core.is_pending_empty());
    }
}
