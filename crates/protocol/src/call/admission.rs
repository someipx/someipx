use super::slot::{OPERATION_REORDER_WINDOW, SeenWindow};
use std::collections::{BTreeMap, HashMap};

/// In-flight call entry tracked in per-session admission for lock-free two-step
/// `Call`/`Cancel` coordination across shards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlightCallOp {
    pub shard: u8,
    pub cancelled: Option<bool>,
}

/// Decision returned by [`SessionCallAdmission::admit_operation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitOpDecision {
    /// Session is closed, mismatched, or operation ID is outside/duplicated in window.
    StaleOrDuplicate,
    /// An early Cancel arrived before this Call entered dispatch.
    CancelledBeforeDispatch { deadline_elapsed: bool },
    /// Operation admitted; for calls, caller recorded in-flight op on `target_shard`.
    Admitted,
}

/// Decision returned by [`SessionCallAdmission::record_cancel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelRecordDecision {
    /// Target operation is already in flight on `shard`; caller should cancel it there.
    InFlight { shard: u8 },
    /// Target operation has not arrived yet and was stored in the bounded early-cancel map.
    RecordedEarly,
    /// Target operation is outside the reorder window, already seen, or cancel map is full.
    OutsideWindow,
}

/// Pure-data per-session operation dedup window, bounded early-cancel table,
/// and in-flight call tracker.
#[derive(Default, Clone, Debug)]
pub struct SessionCallAdmission {
    seen: SeenWindow,
    cancelled: BTreeMap<u64, bool>,
    in_flight_ops: HashMap<u64, InFlightCallOp>,
}

impl SessionCallAdmission {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn highest_seen(&self) -> u64 {
        self.seen.highest_id()
    }

    #[inline]
    pub fn pending_cancel_count(&self) -> usize {
        self.cancelled.len()
    }

    #[inline]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight_ops.len()
    }

    pub fn in_flight_shard(&self, operation: u64) -> Option<u8> {
        self.in_flight_ops.get(&operation).map(|op| op.shard)
    }

    pub fn in_flight_ops_iter(&self) -> impl Iterator<Item = (u64, InFlightCallOp)> + '_ {
        self.in_flight_ops.iter().map(|(&op, &info)| (op, info))
    }

    pub fn admit_operation(
        &mut self,
        op_id: u64,
        session_alive: bool,
        session_matches: bool,
        is_call: bool,
        in_flight_shard: Option<u8>,
    ) -> AdmitOpDecision {
        if !session_alive || !session_matches || !self.seen.accepts(op_id) {
            return AdmitOpDecision::StaleOrDuplicate;
        }
        self.seen.record(op_id);
        self.prune_expired_cancels();
        if is_call && let Some(deadline_elapsed) = self.cancelled.remove(&op_id) {
            return AdmitOpDecision::CancelledBeforeDispatch { deadline_elapsed };
        }
        if is_call && let Some(shard) = in_flight_shard {
            self.in_flight_ops.insert(
                op_id,
                InFlightCallOp {
                    shard,
                    cancelled: None,
                },
            );
        }
        AdmitOpDecision::Admitted
    }

    pub fn record_in_flight_call(&mut self, op_id: u64, shard: u8) {
        self.in_flight_ops.insert(
            op_id,
            InFlightCallOp {
                shard,
                cancelled: None,
            },
        );
    }

    pub fn record_cancel(
        &mut self,
        target_op: u64,
        deadline_elapsed: bool,
    ) -> CancelRecordDecision {
        if let Some(inflight) = self.in_flight_ops.get_mut(&target_op) {
            inflight.cancelled.get_or_insert(deadline_elapsed);
            return CancelRecordDecision::InFlight {
                shard: inflight.shard,
            };
        }
        if !self.seen.contains(target_op)
            && target_op
                > self
                    .seen
                    .highest_id()
                    .saturating_sub(OPERATION_REORDER_WINDOW)
            && target_op
                <= self
                    .seen
                    .highest_id()
                    .saturating_add(OPERATION_REORDER_WINDOW)
            && self.cancelled.len() < OPERATION_REORDER_WINDOW as usize
        {
            self.cancelled.entry(target_op).or_insert(deadline_elapsed);
            CancelRecordDecision::RecordedEarly
        } else {
            CancelRecordDecision::OutsideWindow
        }
    }

    /// Second step of two-step Call/Cancel: if a Cancel raced in while the Call
    /// was waiting for shard admission/authorization, consume the in-flight
    /// entry and return `Some(deadline_elapsed)`.
    pub fn take_post_auth_cancel(&mut self, op_id: u64) -> Option<bool> {
        let deadline_elapsed = self.in_flight_ops.get(&op_id)?.cancelled?;
        self.in_flight_ops.remove(&op_id);
        Some(deadline_elapsed)
    }

    pub fn remove_in_flight(&mut self, op_id: u64) {
        self.in_flight_ops.remove(&op_id);
    }

    fn prune_expired_cancels(&mut self) {
        if self.cancelled.is_empty() {
            return;
        }
        let floor = self
            .seen
            .highest_id()
            .saturating_sub(OPERATION_REORDER_WINDOW);
        while self
            .cancelled
            .first_key_value()
            .is_some_and(|(id, _)| *id <= floor)
        {
            self.cancelled.pop_first();
        }
    }
}
