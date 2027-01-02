//! Per-shard padded runtime counters, scheduler-lag histograms, and fast fixed-key hash map helpers.

use crate::limits::MAX_REACTORS;
pub use someipx_wire::FastBuildHasher;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Metric {
    CallSuccess = 0,
    CallError = 1,
    Timeout = 2,
    Cancelled = 3,
    OperationError = 4,
    SessionQueueFailure = 5,
    CallFailures = 6,
    UndeliveredFailures = 7,
    AbandonedCalls = 8,
    SubscriptionFailures = 9,
    PublishRemainingRejected = 10,
}

const METRIC_COUNT: usize = 11;

const METRIC_NAMES: [&str; METRIC_COUNT] = [
    "call_success",
    "call_error",
    "timeout",
    "cancelled",
    "operation_error",
    "session_queue_failure",
    "call_failures",
    "undelivered_failures",
    "abandoned_calls",
    "subscription_failures",
    "publish_remaining_rejected",
];

#[derive(Default)]
#[repr(align(128))]
struct MetricSlot {
    counters: [AtomicU64; METRIC_COUNT],
    scheduler_samples: AtomicU64,
    scheduler_max_us: AtomicU64,
    scheduler_over_10ms: AtomicU64,
}

pub(crate) struct RuntimeMetrics {
    slots: [MetricSlot; MAX_REACTORS + 1],
}

impl Default for RuntimeMetrics {
    fn default() -> Self {
        Self {
            slots: std::array::from_fn(|_| MetricSlot::default()),
        }
    }
}

impl RuntimeMetrics {
    #[inline]
    pub(crate) fn inc_shard(&self, shard: usize, metric: Metric) {
        self.slots[shard.min(MAX_REACTORS)].counters[metric as usize]
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn observe_scheduler_lag(&self, shard: usize, lag: Duration) {
        let slot = &self.slots[shard.min(MAX_REACTORS)];
        let micros = lag.as_micros().min(u64::MAX as u128) as u64;
        slot.scheduler_samples.fetch_add(1, Ordering::Relaxed);
        slot.scheduler_max_us.fetch_max(micros, Ordering::Relaxed);
        if lag > Duration::from_millis(10) {
            slot.scheduler_over_10ms.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn scheduler_snapshot(&self) -> (u64, u64, u64) {
        use Ordering::Relaxed;
        let mut samples = 0u64;
        let mut max_us = 0u64;
        let mut over_10ms = 0u64;
        for slot in &self.slots {
            samples = samples.saturating_add(slot.scheduler_samples.load(Relaxed));
            max_us = max_us.max(slot.scheduler_max_us.load(Relaxed));
            over_10ms = over_10ms.saturating_add(slot.scheduler_over_10ms.load(Relaxed));
        }
        (samples, max_us, over_10ms)
    }

    pub(crate) fn snapshot(&self) -> BTreeMap<String, u64> {
        use Ordering::Relaxed;
        let mut out = BTreeMap::new();
        for (idx, &name) in METRIC_NAMES.iter().enumerate() {
            let value = self.slots.iter().fold(0u64, |acc, s| {
                acc.saturating_add(s.counters[idx].load(Relaxed))
            });
            if value != 0 {
                out.insert(name.into(), value);
            }
        }
        out
    }
}

pub(crate) type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;

#[cfg(test)]
mod tests {
    use super::FastBuildHasher;
    use std::hash::BuildHasher;

    #[test]
    fn runtime_fast_build_hasher_randomizes_seed_per_instance() {
        let key = (0x1234u16, 0x0001u16, 1u8, 0x0002u16);
        let first = FastBuildHasher::default();
        assert_eq!(first.hash_one(key), first.hash_one(key));
        let distinct =
            (0..16).any(|_| FastBuildHasher::default().hash_one(key) != first.hash_one(key));
        assert!(distinct, "FastBuildHasher must randomize per-map seeds");
    }
}
