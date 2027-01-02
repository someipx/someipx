use super::slot::{CallMode, CallSlotState, E2eTimeoutEffect, ReplyKind, SendGate, TerminalKind};
use crate::time::{FineMonoTime, MonoTime};
use std::collections::{BTreeMap, HashMap};

/// Kind of entry in [`SdkWaitTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkWaitKind {
    /// Control-plane waiter (no method deadline or E2E timeout side effect).
    Waiter,
    /// Centralized method call tracked by [`CallSlotState`].
    Method { slot: CallSlotState },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SdkDeadlineTarget {
    Centralized,
    Direct,
}

/// Next action returned by [`SdkWaitTable::poll_deadline`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkDeadlinePoll {
    Wait(Option<MonoTime>),
    DirectExpired {
        op_id: u64,
    },
    CentralizedExpired {
        op_id: u64,
        e2e_effect: E2eTimeoutEffect,
    },
}

/// Result of completing a centralized entry in [`SdkWaitTable::complete`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkCompletionDecision {
    Waiter,
    Method {
        terminal: TerminalKind,
        e2e_effect: E2eTimeoutEffect,
    },
}

/// Incoming outcome classification fed into [`SdkWaitTable::complete`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkReplyInput {
    /// Control/FF accepted or RR response reply arrived.
    Success(ReplyKind),
    /// FF local acceptance reply arrived.
    AcceptedSend,
    /// Error reply arrived from daemon or local disconnect.
    Error(TerminalKind),
}

#[derive(Clone, Copy, Debug)]
struct SdkWaitEntry {
    weight: usize,
    deadline: Option<MonoTime>,
    kind: SdkWaitKind,
}

/// Pure-data pending-operation and shared deadline table for one SDK control session.
///
/// Enforces byte bounds, earlier-deadline timer wakeups, unified single-winner
/// completion via [`CallSlotState`], and deterministic disconnect draining.
#[derive(Debug)]
pub struct SdkWaitTable {
    max_bytes: usize,
    pending_bytes: usize,
    entries: HashMap<u64, SdkWaitEntry>,
    deadlines: BTreeMap<(MonoTime, u64), SdkDeadlineTarget>,
    armed: Option<MonoTime>,
}

impl SdkWaitTable {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            pending_bytes: 0,
            entries: HashMap::new(),
            deadlines: BTreeMap::new(),
            armed: None,
        }
    }

    #[inline]
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn can_admit(&self, requested: usize) -> Result<(), (usize, usize, usize)> {
        if self
            .pending_bytes
            .checked_add(requested)
            .is_some_and(|total| total <= self.max_bytes)
        {
            Ok(())
        } else {
            Err((self.pending_bytes, self.max_bytes, requested))
        }
    }

    pub fn is_method_pending(&self, op_id: u64) -> bool {
        matches!(
            self.entries.get(&op_id).map(|e| e.kind),
            Some(SdkWaitKind::Method { .. })
        )
    }

    pub fn insert_waiter(&mut self, op_id: u64, weight: usize) -> bool {
        self.insert_entry(
            op_id,
            SdkWaitEntry {
                weight,
                deadline: None,
                kind: SdkWaitKind::Waiter,
            },
        )
    }

    pub fn insert_method(
        &mut self,
        op_id: u64,
        weight: usize,
        deadline: MonoTime,
        has_e2e: bool,
    ) -> bool {
        let slot = CallSlotState::new(
            CallMode::RequestResponse,
            SendGate::NotRequired,
            FineMonoTime::from_mono_time(deadline),
            has_e2e,
        );
        self.insert_entry(
            op_id,
            SdkWaitEntry {
                weight,
                deadline: Some(deadline),
                kind: SdkWaitKind::Method { slot },
            },
        )
    }

    fn insert_entry(&mut self, op_id: u64, entry: SdkWaitEntry) -> bool {
        let mut wake = false;
        if let Some(deadline) = entry.deadline {
            self.deadlines
                .insert((deadline, op_id), SdkDeadlineTarget::Centralized);
            wake = self.armed.is_none_or(|armed| deadline < armed);
        }
        if let Some(prev) = self.entries.insert(op_id, entry) {
            self.pending_bytes = self.pending_bytes.saturating_sub(prev.weight);
            if let Some(old_deadline) = prev.deadline {
                self.deadlines.remove(&(old_deadline, op_id));
            }
        }
        self.pending_bytes = self.pending_bytes.saturating_add(entry.weight);
        wake
    }

    /// Register a direct-connection call deadline in the shared session timer.
    /// Returns `true` if the timer task must be woken for an earlier deadline.
    pub fn add_direct_deadline(&mut self, deadline: MonoTime, op_id: u64) -> bool {
        self.deadlines
            .insert((deadline, op_id), SdkDeadlineTarget::Direct);
        self.armed.is_none_or(|armed| deadline < armed)
    }

    pub fn remove_direct_deadline(&mut self, deadline: MonoTime, op_id: u64) -> bool {
        self.deadlines.remove(&(deadline, op_id)).is_some()
    }

    pub fn remove(&mut self, op_id: u64) -> bool {
        self.take_entry(op_id).is_some()
    }

    fn take_entry(&mut self, op_id: u64) -> Option<SdkWaitEntry> {
        let entry = self.entries.remove(&op_id)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(entry.weight);
        if let Some(deadline) = entry.deadline {
            self.deadlines.remove(&(deadline, op_id));
        }
        Some(entry)
    }

    /// Complete a pending entry with a reply or error, applying the unified
    /// deadline (`now >= deadline` -> Timeout) and E2E timeout-once rules.
    pub fn complete(
        &mut self,
        op_id: u64,
        input: SdkReplyInput,
        now: MonoTime,
    ) -> Option<SdkCompletionDecision> {
        let entry = self.take_entry(op_id)?;
        let fine_now = FineMonoTime::from_mono_time(now);
        match entry.kind {
            SdkWaitKind::Waiter => Some(SdkCompletionDecision::Waiter),
            SdkWaitKind::Method { mut slot } => {
                let (terminal, e2e_effect) = match input {
                    SdkReplyInput::Success(reply_kind) => {
                        slot.decide_reply(reply_kind, None, fine_now).ok()?
                    }
                    SdkReplyInput::AcceptedSend => {
                        // Centralized FF returns Accepted; still cannot succeed at/after deadline.
                        if slot.is_expired_at(fine_now) {
                            slot.decide_terminal(TerminalKind::Timeout, fine_now, false)
                                .ok()?
                        } else {
                            slot.decide_terminal(TerminalKind::AcceptedSend, fine_now, false)
                                .ok()?
                        }
                    }
                    SdkReplyInput::Error(err_kind) => {
                        // Preserve daemon-reported error kind (e.g., Timeout steps E2E once;
                        // Cancelled/Disconnected/Unavailable do NOT step E2E).
                        slot.decide_terminal(err_kind, fine_now, false).ok()?
                    }
                };
                Some(SdkCompletionDecision::Method {
                    terminal,
                    e2e_effect,
                })
            }
        }
    }

    /// Poll the shared deadline table at `now`.
    pub fn poll_deadline(&mut self, now: MonoTime) -> SdkDeadlinePoll {
        self.armed = self.deadlines.keys().next().map(|(d, _)| *d);
        let Some((&(deadline, op_id), &target)) = self.deadlines.iter().next() else {
            return SdkDeadlinePoll::Wait(None);
        };
        if deadline > now {
            return SdkDeadlinePoll::Wait(Some(deadline));
        }
        match target {
            SdkDeadlineTarget::Direct => {
                self.deadlines.remove(&(deadline, op_id));
                SdkDeadlinePoll::DirectExpired { op_id }
            }
            SdkDeadlineTarget::Centralized => {
                let Some(entry) = self.take_entry(op_id) else {
                    self.deadlines.remove(&(deadline, op_id));
                    return self.poll_deadline(now);
                };
                let e2e_effect = match entry.kind {
                    SdkWaitKind::Method { mut slot } => {
                        let (_, effect) = slot
                            .decide_terminal(
                                TerminalKind::Timeout,
                                FineMonoTime::from_mono_time(now),
                                false,
                            )
                            .expect("pending method slot must be waiting");
                        effect
                    }
                    SdkWaitKind::Waiter => E2eTimeoutEffect::None,
                };
                SdkDeadlinePoll::CentralizedExpired { op_id, e2e_effect }
            }
        }
    }

    /// Drain all entries on control disconnect in deterministic ascending `op_id` order.
    pub fn disconnect(&mut self) -> Vec<u64> {
        self.deadlines.clear();
        self.pending_bytes = 0;
        self.armed = None;
        let mut ids: Vec<u64> = self.entries.drain().map(|(id, _)| id).collect();
        ids.sort_unstable();
        ids
    }
}
