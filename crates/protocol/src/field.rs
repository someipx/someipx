//! Deterministic provider-side Field registration lifecycle, session-binding
//! isolation, monotonic update sequencing, out-of-order acknowledgement
//! protection, and recovery cache eligibility state machine.
//!
//! Pure protocol state and computation: zero OS APIs, sockets, Tokio types,
//! clocks, or closures. Actual business payload storage and E2E cryptography
//! remain in the SDK execution layer.

use crate::id::{HandleId, ServiceKey, SessionBindingId};
use std::collections::BTreeMap;

/// Monotonic local registration incarnation for one registered Field on a provider SDK.
///
/// Unregistering and re-registering the same Field always allocates a strictly
/// distinct `FieldRegistrationId`, preventing late completions from an ended
/// registration from mutating or rebinding to the replacement registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldRegistrationId(pub u64);

impl FieldRegistrationId {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Globally monotonic Field value submission sequence within one provider SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldSeq(pub u64);

impl FieldSeq {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Canonical identity of one Field within a provider application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProviderFieldKey {
    pub service: ServiceKey,
    pub getter: Option<u16>,
    pub setter: Option<u16>,
    pub notifier: Option<u16>,
}

/// Captured identity for one in-flight Field update or Setter commit.
///
/// Binds the operation simultaneously to:
/// - `registration_id`: local SDK Field registration incarnation (survives reconnect,
///   changes on unregister/re-register),
/// - `binding_id`: monotonic daemon control-session binding generation (changes on
///   every disconnect and every reconnect even when the new daemon assigns the
///   exact same numeric `HandleId`),
/// - `daemon_handle`: the daemon handle allocated in that session, and
/// - `seq`: globally monotonic Field update sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldCommitToken {
    pub key: ProviderFieldKey,
    pub registration_id: FieldRegistrationId,
    pub binding_id: SessionBindingId,
    pub daemon_handle: HandleId,
    pub seq: FieldSeq,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FieldEntry {
    registration_id: FieldRegistrationId,
    binding_id: SessionBindingId,
    daemon_handle: Option<HandleId>,
    submitted_seq: u64,
    confirmed_seq: Option<u64>,
}

/// Authoritative provider-side Field registration and commit sequencing state machine.
///
/// Guarantees:
/// - Late acknowledgements never regress the confirmed recovery value.
/// - Unregistering and re-registering a Field isolates all prior in-flight
///   Setter or `publish_field` completions from the new registration.
/// - Disconnecting detaches the handle and strictly advances [`SessionBindingId`],
///   blocking any new commits while disconnected and rejecting all pre-disconnect
///   tokens even if a restarted daemon later allocates the identical numeric [`HandleId`].
/// - Reconnecting rebinds the daemon handle under a fresh [`SessionBindingId`]
///   while preserving the local [`FieldRegistrationId`] and confirmed recovery value.
#[derive(Debug, Default, Clone)]
pub struct ProviderFieldTracker {
    next_registration_id: u64,
    next_binding_id: u64,
    next_seq: u64,
    entries: BTreeMap<ProviderFieldKey, FieldEntry>,
}

impl ProviderFieldTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_registration_id(&mut self) -> FieldRegistrationId {
        self.next_registration_id = self.next_registration_id.wrapping_add(1).max(1);
        FieldRegistrationId(self.next_registration_id)
    }

    fn alloc_binding_id(&mut self) -> SessionBindingId {
        self.next_binding_id = self.next_binding_id.wrapping_add(1).max(1);
        SessionBindingId(self.next_binding_id)
    }

    /// Allocate the next monotonic Field sequence number.
    pub fn next_seq(&mut self) -> FieldSeq {
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        FieldSeq(self.next_seq)
    }

    /// Register a Field with its initial daemon handle and whether an initial
    /// value was already accepted by the daemon.
    ///
    /// Returns both the local [`FieldRegistrationId`] and the initial control
    /// [`SessionBindingId`].
    pub fn register(
        &mut self,
        key: ProviderFieldKey,
        daemon_handle: HandleId,
        has_initial_value: bool,
    ) -> (FieldRegistrationId, SessionBindingId) {
        let registration_id = self.alloc_registration_id();
        let binding_id = self.alloc_binding_id();
        let (submitted_seq, confirmed_seq) = if has_initial_value {
            let seq = self.next_seq().raw();
            (seq, Some(seq))
        } else {
            (0, None)
        };
        self.entries.insert(
            key,
            FieldEntry {
                registration_id,
                binding_id,
                daemon_handle: (daemon_handle.raw() != 0).then_some(daemon_handle),
                submitted_seq,
                confirmed_seq,
            },
        );
        (registration_id, binding_id)
    }

    /// Remove a Field registration, invalidating all prior in-flight tokens.
    pub fn unregister(&mut self, key: ProviderFieldKey) -> bool {
        self.entries.remove(&key).is_some()
    }

    /// Detach an active local Field registration on control-channel disconnect.
    ///
    /// Strictly advances [`SessionBindingId`] and clears the daemon handle so no
    /// in-flight or queued operation from the ended session can commit, while
    /// keeping the local registration and confirmed recovery value intact.
    pub fn detach_handle(
        &mut self,
        key: ProviderFieldKey,
        registration_id: FieldRegistrationId,
    ) -> Option<SessionBindingId> {
        let entry = self.entries.get(&key)?;
        if entry.registration_id != registration_id {
            return None;
        }
        let binding_id = self.alloc_binding_id();
        let entry = self.entries.get_mut(&key).unwrap();
        entry.binding_id = binding_id;
        entry.daemon_handle = None;
        Some(binding_id)
    }

    /// Rebind an active local Field registration to its newly allocated daemon
    /// handle after control-channel reconnect, without reviving unregistered fields.
    ///
    /// Always allocates a strictly distinct [`SessionBindingId`] so reusing the
    /// same numeric `HandleId` across daemon restarts never re-validates old tokens.
    /// Passing `HandleId(0)` detaches the handle (equivalent to [`Self::detach_handle`]).
    pub fn rebind_handle(
        &mut self,
        key: ProviderFieldKey,
        registration_id: FieldRegistrationId,
        new_handle: HandleId,
    ) -> Option<SessionBindingId> {
        let entry = self.entries.get(&key)?;
        if entry.registration_id != registration_id {
            return None;
        }
        let binding_id = self.alloc_binding_id();
        let entry = self.entries.get_mut(&key).unwrap();
        entry.binding_id = binding_id;
        entry.daemon_handle = (new_handle.raw() != 0).then_some(new_handle);
        Some(binding_id)
    }

    /// Query the current registration identity, session binding, and attached
    /// daemon handle for `key`. Returns `None` if unregistered or detached.
    pub fn current_binding(
        &self,
        key: ProviderFieldKey,
    ) -> Option<(FieldRegistrationId, SessionBindingId, HandleId)> {
        let entry = self.entries.get(&key)?;
        let handle = entry.daemon_handle?;
        Some((entry.registration_id, entry.binding_id, handle))
    }

    /// Capture a [`FieldCommitToken`] bound to the exact current registration
    /// incarnation, session binding, and daemon handle.
    ///
    /// Rejects if unregistered, detached, or if any of `(registration_id,
    /// binding_id, daemon_handle)` does not match the current active binding.
    pub fn begin_commit(
        &mut self,
        key: ProviderFieldKey,
        expected_registration_id: FieldRegistrationId,
        expected_binding_id: SessionBindingId,
        expected_handle: HandleId,
    ) -> Option<FieldCommitToken> {
        let entry = self.entries.get(&key)?;
        if entry.registration_id != expected_registration_id
            || entry.binding_id != expected_binding_id
            || entry.daemon_handle != Some(expected_handle)
        {
            return None;
        }
        let seq = self.next_seq();
        Some(FieldCommitToken {
            key,
            registration_id: expected_registration_id,
            binding_id: expected_binding_id,
            daemon_handle: expected_handle,
            seq,
        })
    }

    /// Record that `token` has been submitted to the daemon (FIFO order).
    pub fn record_submitted(&mut self, token: FieldCommitToken) -> bool {
        let Some(entry) = self.entries.get_mut(&token.key) else {
            return false;
        };
        if entry.registration_id != token.registration_id
            || entry.binding_id != token.binding_id
            || entry.daemon_handle != Some(token.daemon_handle)
        {
            return false;
        }
        if token.seq.raw() > entry.submitted_seq {
            entry.submitted_seq = token.seq.raw();
        }
        true
    }

    /// Decide whether a delayed E2E Setter follow-up `UpdateField` is still
    /// eligible to be emitted on `token.daemon_handle`.
    ///
    /// Never rebinds an old completion to a newer registration, session binding,
    /// or daemon handle, and skips emission if a newer submission has already
    /// superseded `token`.
    pub fn should_emit_setter_update(&self, token: FieldCommitToken) -> bool {
        let Some(entry) = self.entries.get(&token.key) else {
            return false;
        };
        entry.registration_id == token.registration_id
            && entry.binding_id == token.binding_id
            && entry.daemon_handle == Some(token.daemon_handle)
            && entry.submitted_seq <= token.seq.raw()
    }

    /// Decide whether an acknowledged update/setter completion may commit its
    /// business payload to the SDK recovery cache.
    ///
    /// Rejects stale registrations, pre-reconnect session bindings (even when
    /// the daemon reuses the same numeric handle), detached fields, and
    /// out-of-order late acknowledgements older than `confirmed_seq`.
    pub fn try_confirm(&mut self, token: FieldCommitToken) -> bool {
        let Some(entry) = self.entries.get_mut(&token.key) else {
            return false;
        };
        if entry.registration_id != token.registration_id
            || entry.binding_id != token.binding_id
            || entry.daemon_handle != Some(token.daemon_handle)
        {
            return false;
        }
        if entry
            .confirmed_seq
            .is_some_and(|prev| token.seq.raw() <= prev)
        {
            return false;
        }
        entry.confirmed_seq = Some(token.seq.raw());
        true
    }

    /// Whether `key` currently has a confirmed recovery value.
    pub fn has_confirmed_value(&self, key: ProviderFieldKey) -> bool {
        self.entries
            .get(&key)
            .is_some_and(|e| e.confirmed_seq.is_some())
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> ProviderFieldKey {
        ProviderFieldKey {
            service: ServiceKey {
                service: 0x1234,
                instance: 1,
                major: 1,
            },
            getter: Some(2),
            setter: Some(3),
            notifier: Some(0x8001),
        }
    }

    #[test]
    fn out_of_order_and_duplicate_ack_never_regresses_or_recommits() {
        let mut tracker = ProviderFieldTracker::new();
        let k = key();
        let (reg, bind) = tracker.register(k, HandleId(10), true);
        let t1 = tracker.begin_commit(k, reg, bind, HandleId(10)).unwrap();
        assert!(tracker.record_submitted(t1));
        let t2 = tracker.begin_commit(k, reg, bind, HandleId(10)).unwrap();
        assert!(tracker.record_submitted(t2));

        // Newer t2 acknowledged first -> confirmed once; duplicate t2 rejected.
        assert!(tracker.try_confirm(t2));
        assert!(!tracker.try_confirm(t2));
        // Older t1 acknowledged late -> rejected, never regresses!
        assert!(!tracker.try_confirm(t1));
    }

    #[test]
    fn unregister_and_reregister_isolates_late_setter_and_publish_completions() {
        let mut tracker = ProviderFieldTracker::new();
        let k = key();
        let (reg1, bind1) = tracker.register(k, HandleId(10), true);
        let old_setter = tracker.begin_commit(k, reg1, bind1, HandleId(10)).unwrap();

        // Unregister and re-register WITHOUT initial value.
        assert!(tracker.unregister(k));
        let (reg2, bind2) = tracker.register(k, HandleId(20), false);
        assert_ne!(reg1, reg2);
        assert_ne!(bind1, bind2);

        // Old setter cannot emit UpdateField or pollute new registration's cache.
        assert!(!tracker.should_emit_setter_update(old_setter));
        assert!(!tracker.try_confirm(old_setter));
        assert!(!tracker.has_confirmed_value(k));

        // Even if the daemon reuses HandleId(10), reg1 != reg3 and bind1 != bind3 block it.
        assert!(tracker.unregister(k));
        let (reg3, bind3) = tracker.register(k, HandleId(10), false);
        assert_ne!(reg1, reg3);
        assert_ne!(bind1, bind3);
        assert!(!tracker.should_emit_setter_update(old_setter));
        assert!(!tracker.try_confirm(old_setter));
    }

    #[test]
    fn reconnect_with_identical_numeric_handle_rejects_pre_disconnect_tokens() {
        let mut tracker = ProviderFieldTracker::new();
        let k = key();
        let (reg, bind1) = tracker.register(k, HandleId(32), true);
        let pre_disconnect = tracker.begin_commit(k, reg, bind1, HandleId(32)).unwrap();
        assert!(tracker.record_submitted(pre_disconnect));

        // Disconnect detaches handle and advances binding_id.
        let detached_bind = tracker.detach_handle(k, reg).unwrap();
        assert_ne!(detached_bind, bind1);
        assert!(tracker.current_binding(k).is_none());
        assert!(
            tracker
                .begin_commit(k, reg, detached_bind, HandleId(0))
                .is_none()
        );
        assert!(tracker.begin_commit(k, reg, bind1, HandleId(32)).is_none());
        assert!(!tracker.should_emit_setter_update(pre_disconnect));
        assert!(!tracker.try_confirm(pre_disconnect));

        // Restarted daemon allocates the EXACT SAME numeric HandleId(32)!
        let bind2 = tracker.rebind_handle(k, reg, HandleId(32)).unwrap();
        assert_ne!(bind2, bind1);
        assert_ne!(bind2, detached_bind);
        assert!(tracker.has_confirmed_value(k));
        assert_eq!(tracker.current_binding(k), Some((reg, bind2, HandleId(32))));

        // Old token AND old binding_id are STILL rejected despite identical handle 32!
        assert!(!tracker.should_emit_setter_update(pre_disconnect));
        assert!(!tracker.try_confirm(pre_disconnect));
        assert!(!tracker.record_submitted(pre_disconnect));
        assert!(tracker.begin_commit(k, reg, bind1, HandleId(32)).is_none());

        // New session binding commits cleanly.
        let post_reconnect = tracker.begin_commit(k, reg, bind2, HandleId(32)).unwrap();
        assert!(tracker.should_emit_setter_update(post_reconnect));
        assert!(tracker.record_submitted(post_reconnect));
        assert!(tracker.try_confirm(post_reconnect));
    }

    #[test]
    fn reconnect_with_different_numeric_handle_preserves_recovery_and_blocks_old() {
        let mut tracker = ProviderFieldTracker::new();
        let k = key();
        let (reg, bind1) = tracker.register(k, HandleId(10), true);
        let pre_reconnect = tracker.begin_commit(k, reg, bind1, HandleId(10)).unwrap();

        let bind2 = tracker.rebind_handle(k, reg, HandleId(50)).unwrap();
        assert_ne!(bind1, bind2);
        assert!(tracker.has_confirmed_value(k));
        assert_eq!(tracker.current_binding(k), Some((reg, bind2, HandleId(50))));

        assert!(!tracker.should_emit_setter_update(pre_reconnect));
        assert!(!tracker.try_confirm(pre_reconnect));

        let post_reconnect = tracker.begin_commit(k, reg, bind2, HandleId(50)).unwrap();
        assert!(tracker.should_emit_setter_update(post_reconnect));
        assert!(tracker.record_submitted(post_reconnect));
        assert!(tracker.try_confirm(post_reconnect));
    }

    #[test]
    fn superseded_setter_skips_update_field() {
        let mut tracker = ProviderFieldTracker::new();
        let k = key();
        let (reg, bind) = tracker.register(k, HandleId(10), true);
        let older_setter = tracker.begin_commit(k, reg, bind, HandleId(10)).unwrap();
        let newer_publish = tracker.begin_commit(k, reg, bind, HandleId(10)).unwrap();
        assert!(tracker.record_submitted(newer_publish));

        assert!(!tracker.should_emit_setter_update(older_setter));
        assert!(tracker.try_confirm(newer_publish));
        assert!(!tracker.try_confirm(older_setter));
    }
}
