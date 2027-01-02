//! Fault-triggered resource rejection and recovery diagnostics.
//!
//! Fixed enum keys with atomic 1-second rate limiting and priority log emission.
//! Healthy paths perform one relaxed atomic load; repeat faults never lock or
//! allocate. Callers must supply metadata only: never credentials or payloads.

use std::fmt;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

pub const RESOURCE_TARGET: &str = "resource.diagnostics";

macro_rules! resource_enum {
    ($name:ident, $count:expr, $($var:ident => $str:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum $name { $($var),+ }
        impl $name {
            const COUNT: usize = $count;
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$var => $str),+ }
            }
        }
    };
}

resource_enum!(ResourceKind, 21,
    SdkReceiveBytes => "sdk_receive_bytes",
    SdkPendingRecords => "sdk_pending_records",
    SdkOperationId => "sdk_operation_id",
    SdkLaneBytes => "sdk_lane_bytes",
    SdkSendQueue => "sdk_send_queue",
    DirectReceiveBytes => "direct_receive_bytes",
    DirectPendingRecords => "direct_pending_records",
    DirectOperationId => "direct_operation_id",
    DirectLaneBytes => "direct_lane_bytes",
    DirectSendQueue => "direct_send_queue",
    CallbackResultBytes => "callback_result_bytes",
    CallbackIncomingSlots => "callback_incoming_slots",
    CallbackIncomingBytes => "callback_incoming_bytes",
    CInputStaging => "c_input_staging",
    DaemonSessionQueue => "daemon.session_queue",
    DaemonRegistry => "daemon.registry",
    DaemonSessions => "daemon.sessions",
    DaemonIpcReceive => "daemon.ipc_receive",
    DaemonIpcConnections => "daemon.ipc_connections",
    DaemonCentralizedCalls => "daemon.centralized_calls",
    DaemonRetainedField => "daemon.retained_field",
);

resource_enum!(ResourceReason, 5,
    ItemsExhausted => "items_exhausted",
    BytesExhausted => "bytes_exhausted",
    SingleItemTooLarge => "single_item_too_large",
    IdSpaceExhausted => "id_space_exhausted",
    AllocFailed => "alloc_failed",
);

const SLOTS: usize = ResourceKind::COUNT * ResourceReason::COUNT;

struct Slot {
    last_sec: AtomicU64,
    suppressed: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Self {
            last_sec: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }
}

fn gate_rejection_slot(slot: &Slot, now_ms: u64) -> Option<u64> {
    let sec = (now_ms / 1_000).saturating_add(1);
    let prev = slot.last_sec.load(Ordering::Relaxed);
    let won = prev < sec
        && slot
            .last_sec
            .compare_exchange(prev, sec, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok();
    if !won {
        slot.suppressed.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    Some(slot.suppressed.swap(0, Ordering::Relaxed))
}

fn gate_recovery_slot(slot: &Slot) -> Option<u64> {
    if slot.last_sec.swap(0, Ordering::AcqRel) == 0 {
        return None;
    }
    Some(slot.suppressed.swap(0, Ordering::Relaxed))
}

fn emit_rejection_log(
    target: &str,
    kind: ResourceKind,
    reason: ResourceReason,
    suppressed: u64,
    details: fmt::Arguments<'_>,
) {
    if details.as_str() == Some("") {
        crate::emit_priority(
            log::Level::Warn,
            target,
            format_args!(
                "resource_rejected resource={} reason={} suppressed={suppressed}",
                kind.as_str(),
                reason.as_str(),
            ),
        );
    } else {
        crate::emit_priority(
            log::Level::Warn,
            target,
            format_args!(
                "resource_rejected resource={} reason={} suppressed={suppressed} {details}",
                kind.as_str(),
                reason.as_str(),
            ),
        );
    }
}

fn emit_recovery_log(
    target: &str,
    kind: ResourceKind,
    reason: ResourceReason,
    suppressed: u64,
    details: fmt::Arguments<'_>,
) {
    if details.as_str() == Some("") {
        crate::emit_priority(
            log::Level::Info,
            target,
            format_args!(
                "resource_recovered resource={} reason={} suppressed={suppressed}",
                kind.as_str(),
                reason.as_str(),
            ),
        );
    } else {
        crate::emit_priority(
            log::Level::Info,
            target,
            format_args!(
                "resource_recovered resource={} reason={} suppressed={suppressed} {details}",
                kind.as_str(),
                reason.as_str(),
            ),
        );
    }
}

/// Compact per-kind rejection tracker (5 reason slots = 88 bytes) for owners
/// that track rejections for a single `ResourceKind`.
pub struct KindRejectionTracker {
    kind: ResourceKind,
    active: AtomicU8,
    slots: [Slot; ResourceReason::COUNT],
}

impl KindRejectionTracker {
    pub const fn new(kind: ResourceKind) -> Self {
        const { assert!(ResourceReason::COUNT <= 8) };
        Self {
            kind,
            active: AtomicU8::new(0),
            slots: [const { Slot::new() }; ResourceReason::COUNT],
        }
    }

    #[inline]
    pub fn has_active(&self) -> bool {
        self.active.load(Ordering::Relaxed) != 0
    }

    fn gate_rejection(&self, reason: ResourceReason, now_ms: u64) -> Option<u64> {
        let suppressed = gate_rejection_slot(&self.slots[reason as usize], now_ms)?;
        self.active
            .fetch_or(1u8 << (reason as u8), Ordering::Release);
        Some(suppressed)
    }

    fn gate_recovery(&self, reason: ResourceReason) -> Option<u64> {
        let bit = 1u8 << (reason as u8);
        if self.active.load(Ordering::Relaxed) & bit == 0 {
            return None;
        }
        let slot = &self.slots[reason as usize];
        let suppressed = gate_recovery_slot(slot)?;
        self.active.fetch_and(!bit, Ordering::AcqRel);
        if slot.last_sec.load(Ordering::Acquire) != 0 {
            self.active.fetch_or(bit, Ordering::Release);
        }
        Some(suppressed)
    }

    pub fn record_rejection(
        &self,
        reason: ResourceReason,
        target: &str,
        details: fmt::Arguments<'_>,
    ) {
        if let Some(suppressed) = self.gate_rejection(reason, crate::record::monotonic_ms()) {
            emit_rejection_log(target, self.kind, reason, suppressed, details);
        }
    }

    pub fn record_recovery(
        &self,
        reason: ResourceReason,
        target: &str,
        details: fmt::Arguments<'_>,
    ) {
        if let Some(suppressed) = self.gate_recovery(reason) {
            emit_recovery_log(target, self.kind, reason, suppressed, details);
        }
    }
}

pub struct RejectionTracker {
    active: AtomicU64,
    slots: [Slot; SLOTS],
}
impl Default for RejectionTracker {
    fn default() -> Self {
        Self::new()
    }
}
impl RejectionTracker {
    pub const fn new() -> Self {
        Self {
            active: AtomicU64::new(0),
            slots: [const { Slot::new() }; SLOTS],
        }
    }
    #[inline]
    pub fn has_active(&self) -> bool {
        self.active.load(Ordering::Relaxed) != 0
    }
    #[inline]
    fn idx(kind: ResourceKind, reason: ResourceReason) -> usize {
        (kind as usize) * ResourceReason::COUNT + (reason as usize)
    }
    fn gate_rejection(
        &self,
        kind: ResourceKind,
        reason: ResourceReason,
        now_ms: u64,
    ) -> Option<u64> {
        let suppressed = gate_rejection_slot(&self.slots[Self::idx(kind, reason)], now_ms)?;
        self.active
            .fetch_or(1u64 << (kind as u8), Ordering::Release);
        Some(suppressed)
    }
    fn take_recovery(&self, kind: ResourceKind, reason: ResourceReason) -> Option<u64> {
        let bit = 1u64 << (kind as u8);
        if self.active.load(Ordering::Relaxed) & bit == 0 {
            return None;
        }
        let suppressed = gate_recovery_slot(&self.slots[Self::idx(kind, reason)])?;
        self.active.fetch_and(!bit, Ordering::AcqRel);
        let base = (kind as usize) * ResourceReason::COUNT;
        if (base..base + ResourceReason::COUNT)
            .any(|i| self.slots[i].last_sec.load(Ordering::Acquire) != 0)
        {
            self.active.fetch_or(bit, Ordering::Release);
        }
        Some(suppressed)
    }
    pub fn record_rejection(
        &self,
        kind: ResourceKind,
        reason: ResourceReason,
        detail: fmt::Arguments<'_>,
    ) {
        if let Some(suppressed) = self.gate_rejection(kind, reason, crate::record::monotonic_ms()) {
            emit_rejection_log(RESOURCE_TARGET, kind, reason, suppressed, detail);
        }
    }
    pub fn record_recovered(&self, kind: ResourceKind, reason: ResourceReason) {
        if let Some(suppressed) = self.take_recovery(kind, reason) {
            emit_recovery_log(RESOURCE_TARGET, kind, reason, suppressed, format_args!(""));
        }
    }
}

#[cfg(test)]
#[path = "internal_tests/resource_tests.rs"]
mod tests;
