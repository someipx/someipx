use super::slot::{CallMode, CallSlotState, ReplyKind, TerminalKind};
use crate::id::{DomainServiceKey, HandleId, SessionId};
use crate::time::{FineMonoTime, MonoTime};
use someipx_wire::FastBuildHasher;
use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BinaryHeap, HashMap};

/// Pure protocol record for one in-flight centralized call in a `DomainShard`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CentralizedCallRecord {
    pub token: u64,
    pub caller: SessionId,
    pub operation: u64,
    pub handler: SessionId,
    pub handler_handle: HandleId,
    pub handler_is_remote: bool,
    pub service: DomainServiceKey,
    pub method: u16,
    pub access_token: Option<HandleId>,
    pub field_handle: Option<HandleId>,
    pub field_e2e: bool,
    pub deadline: MonoTime,
    pub slot: CallSlotState,
}

impl CentralizedCallRecord {
    #[inline]
    pub fn is_send_only(&self) -> bool {
        matches!(self.slot.mode, CallMode::FireAndForgetSendWait)
    }
}

/// Inspection result when validating an incoming centralized `Command::Reply`
/// before committing payload retention or Field Setter state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CentralizedReplyCheck {
    NotFound,
    FireAndForgetHasNoReply,
    WrongHandler,
    Ready {
        field_handle: Option<HandleId>,
        field_e2e: bool,
        timed_out: bool,
    },
}

/// Single-lookup outcome for [`CentralizedCallTable::complete_reply_or_check_field`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompleteReplyOutcome<M = ()> {
    NotFound,
    FireAndForgetHasNoReply,
    WrongHandler,
    NeedsFieldCommit {
        field_handle: HandleId,
        field_e2e: bool,
        timed_out: bool,
    },
    Completed(CentralizedTermination<M>),
}

/// Outcome of terminating a centralized call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CentralizedTermination<M = ()> {
    pub record: CentralizedCallRecord,
    pub meta: M,
    pub terminal: TerminalKind,
}

/// Explicit typed cleanup scope for [`CentralizedCallTable::drain_scope`] (no closures).
#[derive(Clone, Debug)]
pub enum CentralizedCleanupScope<'a> {
    All,
    AccessToken(HandleId),
    HandlerHandle {
        handle: HandleId,
        withdrawn_provider_service: Option<(SessionId, &'a DomainServiceKey)>,
    },
    RemoteService(&'a DomainServiceKey),
    RemoteDomain(&'a str),
    SessionDisconnect(SessionId),
}

/// Pure-data centralized call table owned by each `DomainShard`.
///
/// Maintains O(1) lookup by `token` (with optional opaque execution metadata `M`
/// stored inline alongside the protocol record to avoid shadow maps), an atomic
/// derived `(caller, operation) -> token` index for O(1) cancellation, and a
/// min-heap ordered by `(deadline, token)` for deterministic expiry without
/// scanning the whole table.
#[derive(Debug)]
pub struct CentralizedCallTable<M = ()> {
    calls: HashMap<u64, (CentralizedCallRecord, M), FastBuildHasher>,
    /// Derived index updated atomically with `calls`; rebuildable and never authoritative.
    by_caller_op: HashMap<(SessionId, u64), u64, FastBuildHasher>,
    deadlines: BinaryHeap<Reverse<(MonoTime, u64)>>,
}

impl<M> Default for CentralizedCallTable<M> {
    fn default() -> Self {
        Self {
            calls: HashMap::with_hasher(FastBuildHasher::new()),
            by_caller_op: HashMap::with_hasher(FastBuildHasher::new()),
            deadlines: BinaryHeap::new(),
        }
    }
}

impl CentralizedCallTable<()> {
    pub fn insert(&mut self, record: CentralizedCallRecord) {
        self.insert_with_meta(record, ());
    }
}

impl<M> CentralizedCallTable<M> {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.calls.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    #[inline]
    pub fn deadline_heap_len(&self) -> usize {
        self.deadlines.len()
    }

    #[inline]
    pub fn get(&self, token: u64) -> Option<&CentralizedCallRecord> {
        self.calls.get(&token).map(|(rec, _)| rec)
    }

    #[inline]
    pub fn get_entry(&self, token: u64) -> Option<(&CentralizedCallRecord, &M)> {
        self.calls.get(&token).map(|(rec, meta)| (rec, meta))
    }

    #[inline]
    pub fn get_meta_mut(&mut self, token: u64) -> Option<&mut M> {
        self.calls.get_mut(&token).map(|(_, meta)| meta)
    }

    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&u64, &CentralizedCallRecord)> {
        self.calls.iter().map(|(tok, (rec, _))| (tok, rec))
    }

    #[inline]
    pub fn iter_entries(&self) -> impl Iterator<Item = (&u64, &CentralizedCallRecord, &M)> {
        self.calls.iter().map(|(tok, (rec, meta))| (tok, rec, meta))
    }

    pub fn insert_with_meta(&mut self, record: CentralizedCallRecord, meta: M) {
        let token = record.token;
        let deadline = record.deadline;
        let caller_op = (record.caller, record.operation);
        if let Some((prev, _)) = self.calls.insert(token, (record, meta)) {
            self.by_caller_op.remove(&(prev.caller, prev.operation));
        }
        self.by_caller_op.insert(caller_op, token);
        self.deadlines.push(Reverse((deadline, token)));
    }

    /// Update deadline for an active call (used by deterministic tests).
    pub fn update_deadline(&mut self, token: u64, deadline: MonoTime) -> bool {
        let Some((rec, _)) = self.calls.get_mut(&token) else {
            return false;
        };
        rec.deadline = deadline;
        rec.slot.deadline = FineMonoTime::from_mono_time(deadline);
        self.deadlines.push(Reverse((deadline, token)));
        true
    }

    pub fn next_deadline(&self) -> Option<MonoTime> {
        self.deadlines.peek().map(|Reverse((d, _))| *d)
    }

    /// Remove a call without deciding a business reply (e.g., rollback after
    /// handler queue send failure).
    pub fn remove_raw(&mut self, token: u64) -> Option<(CentralizedCallRecord, M)> {
        let (rec, meta) = self.calls.remove(&token)?;
        if self.by_caller_op.get(&(rec.caller, rec.operation)) == Some(&token) {
            self.by_caller_op.remove(&(rec.caller, rec.operation));
        }
        self.maybe_compact_deadlines();
        Some((rec, meta))
    }

    /// Validate a centralized `Command::Reply` without consuming the call slot,
    /// so payload retention and Field Setter checks run before removal.
    pub fn check_reply(
        &self,
        token: u64,
        handler: SessionId,
        now: MonoTime,
    ) -> CentralizedReplyCheck {
        let Some((rec, _)) = self.calls.get(&token) else {
            return CentralizedReplyCheck::NotFound;
        };
        if rec.is_send_only() {
            return CentralizedReplyCheck::FireAndForgetHasNoReply;
        }
        if rec.handler != handler {
            return CentralizedReplyCheck::WrongHandler;
        }
        CentralizedReplyCheck::Ready {
            field_handle: rec.field_handle,
            field_e2e: rec.field_e2e,
            timed_out: rec.slot.is_expired_at(FineMonoTime::from_mono_time(now)),
        }
    }

    /// Single-lookup fast path for incoming centralized replies:
    /// - Ordinary method replies are validated, removed, and decided in one hash lookup.
    /// - Field Setter replies return [`CompleteReplyOutcome::NeedsFieldCommit`] without
    ///   consuming the call slot so payload budget validation runs first.
    pub fn complete_reply_or_check_field(
        &mut self,
        token: u64,
        handler: SessionId,
        reply_kind: ReplyKind,
        now: MonoTime,
    ) -> CompleteReplyOutcome<M> {
        let fine_now = FineMonoTime::from_mono_time(now);
        let (mut rec, meta) = match self.calls.entry(token) {
            Entry::Vacant(_) => return CompleteReplyOutcome::NotFound,
            Entry::Occupied(entry) => {
                let (rec, _) = entry.get();
                if rec.is_send_only() {
                    return CompleteReplyOutcome::FireAndForgetHasNoReply;
                }
                if rec.handler != handler {
                    return CompleteReplyOutcome::WrongHandler;
                }
                if let Some(field_handle) = rec.field_handle {
                    return CompleteReplyOutcome::NeedsFieldCommit {
                        field_handle,
                        field_e2e: rec.field_e2e,
                        timed_out: rec.slot.is_expired_at(fine_now),
                    };
                }
                entry.remove()
            }
        };
        if self.by_caller_op.get(&(rec.caller, rec.operation)) == Some(&token) {
            self.by_caller_op.remove(&(rec.caller, rec.operation));
        }
        self.maybe_compact_deadlines();
        let Ok((terminal, _)) = rec.slot.decide_reply(reply_kind, None, fine_now) else {
            return CompleteReplyOutcome::NotFound;
        };
        CompleteReplyOutcome::Completed(CentralizedTermination {
            record: rec,
            meta,
            terminal,
        })
    }

    /// Atomically commit a validated centralized reply using the shared
    /// [`CallSlotState::decide_reply`] rule.
    pub fn complete_reply(
        &mut self,
        token: u64,
        handler: SessionId,
        reply_kind: ReplyKind,
        now: MonoTime,
    ) -> Option<CentralizedTermination<M>> {
        {
            let (rec, _) = self.calls.get(&token)?;
            if rec.is_send_only() || rec.handler != handler {
                return None;
            }
        }
        let (mut rec, meta) = self.remove_raw(token)?;
        let (terminal, _) = rec
            .slot
            .decide_reply(reply_kind, None, FineMonoTime::from_mono_time(now))
            .ok()?;
        Some(CentralizedTermination {
            record: rec,
            meta,
            terminal,
        })
    }

    /// Complete a send-only (remote proxy FF) call via [`CallSlotState::decide_send_complete`].
    pub fn complete_send(
        &mut self,
        token: u64,
        succeeded: bool,
        now: MonoTime,
    ) -> Option<CentralizedTermination<M>> {
        if !self.calls.get(&token)?.0.is_send_only() {
            return None;
        }
        let (mut rec, meta) = self.remove_raw(token)?;
        let (terminal, _) = rec
            .slot
            .decide_send_complete(succeeded, FineMonoTime::from_mono_time(now))
            .ok()?;
        Some(CentralizedTermination {
            record: rec,
            meta,
            terminal,
        })
    }

    /// Terminate a call by token with an explicit terminal kind (e.g., transport failure).
    pub fn fail_call(
        &mut self,
        token: u64,
        kind: TerminalKind,
        now: MonoTime,
        apply_deadline_override: bool,
    ) -> Option<CentralizedTermination<M>> {
        let (mut rec, meta) = self.remove_raw(token)?;
        let (terminal, _) = rec
            .slot
            .decide_terminal(
                kind,
                FineMonoTime::from_mono_time(now),
                apply_deadline_override,
            )
            .ok()?;
        Some(CentralizedTermination {
            record: rec,
            meta,
            terminal,
        })
    }

    /// Cancel an active call owned by `(caller, operation)` in O(1) via the derived index.
    pub fn cancel_by_caller_op(
        &mut self,
        caller: SessionId,
        operation: u64,
        deadline_elapsed: bool,
        now: MonoTime,
    ) -> Option<CentralizedTermination<M>> {
        let token = *self.by_caller_op.get(&(caller, operation))?;
        // Verify against authoritative record (derived index never authorizes alone).
        if !self
            .calls
            .get(&token)
            .is_some_and(|(r, _)| r.caller == caller && r.operation == operation)
        {
            return None;
        }
        let kind = if deadline_elapsed {
            TerminalKind::Timeout
        } else {
            TerminalKind::Cancelled
        };
        self.fail_call(token, kind, now, false)
    }

    /// Pop all calls with `deadline <= now` in deterministic `(deadline, token)` order.
    pub fn expire_at(&mut self, now: MonoTime) -> Vec<CentralizedTermination<M>> {
        let mut expired = Vec::new();
        let fine_now = FineMonoTime::from_mono_time(now);
        while let Some(&Reverse((deadline, token))) = self.deadlines.peek() {
            if deadline > now {
                break;
            }
            self.deadlines.pop();
            if !self
                .calls
                .get(&token)
                .is_some_and(|(r, _)| r.slot.is_expired_at(fine_now))
            {
                continue;
            }
            if let Some(term) = self.fail_call(token, TerminalKind::Timeout, now, false) {
                expired.push(term);
            }
        }
        expired
    }

    /// Deterministically terminate all calls matching an explicit cleanup scope,
    /// ordered by ascending `token`.
    pub fn drain_scope(
        &mut self,
        scope: CentralizedCleanupScope<'_>,
        kind: TerminalKind,
        now: MonoTime,
    ) -> Vec<CentralizedTermination<M>> {
        let mut tokens: Vec<u64> = self
            .calls
            .iter()
            .filter_map(|(&tok, (rec, _))| {
                let matched = match &scope {
                    CentralizedCleanupScope::All => true,
                    CentralizedCleanupScope::AccessToken(h) => rec.access_token == Some(*h),
                    CentralizedCleanupScope::HandlerHandle {
                        handle,
                        withdrawn_provider_service,
                    } => {
                        rec.handler_handle == *handle
                            || withdrawn_provider_service.is_some_and(|(owner, svc)| {
                                rec.handler == owner && &rec.service == svc
                            })
                    }
                    CentralizedCleanupScope::RemoteService(svc) => {
                        rec.handler_is_remote && &rec.service == *svc
                    }
                    CentralizedCleanupScope::RemoteDomain(dom) => {
                        rec.handler_is_remote && rec.service.domain == *dom
                    }
                    CentralizedCleanupScope::SessionDisconnect(sess) => {
                        rec.caller == *sess || rec.handler == *sess
                    }
                };
                matched.then_some(tok)
            })
            .collect();
        tokens.sort_unstable();
        let mut out = Vec::with_capacity(tokens.len());
        for tok in tokens {
            if let Some(term) = self.fail_call(tok, kind, now, false) {
                out.push(term);
            }
        }
        out
    }

    /// Verify derived index matches authoritative table (useful in simulation/fuzz invariants).
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.by_caller_op.len() != self.calls.len() {
            return Err("by_caller_op length diverges from calls");
        }
        for (&tok, (rec, _)) in &self.calls {
            if rec.token != tok {
                return Err("record token mismatch");
            }
            if !rec.slot.is_waiting() {
                return Err("non-waiting call remained in active table");
            }
            if self.by_caller_op.get(&(rec.caller, rec.operation)) != Some(&tok) {
                return Err("by_caller_op missing or wrong mapping");
            }
        }
        Ok(())
    }

    fn maybe_compact_deadlines(&mut self) {
        if self.calls.is_empty() {
            self.deadlines.clear();
        } else if self.deadlines.len() > 256
            && self.deadlines.len() > self.calls.len().saturating_mul(4)
        {
            self.deadlines = self
                .calls
                .iter()
                .map(|(&id, (rec, _))| Reverse((rec.deadline, id)))
                .collect();
        }
    }
}
