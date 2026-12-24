//! Per-shard padded runtime counters and fast fixed-key hash map helpers.

use crate::limits::MAX_REACTORS;
use parking_lot::Mutex;
use someipx_ipc::ServiceKey;
use std::collections::{BTreeMap, HashMap, hash_map::RandomState};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
#[repr(align(128))]
struct MetricSlot {
    call_success: AtomicU64,
    call_error: AtomicU64,
    timeout: AtomicU64,
    cancelled: AtomicU64,
    operation_error: AtomicU64,
    session_queue_failure: AtomicU64,
    call_failures: AtomicU64,
    undelivered_failures: AtomicU64,
    abandoned_calls: AtomicU64,
    subscription_failures: AtomicU64,
    publish_remaining_rejected: AtomicU64,
}

impl MetricSlot {
    #[inline]
    fn try_inc(&self, name: &str) -> bool {
        use Ordering::Relaxed;
        match name {
            "call_success" => self.call_success.fetch_add(1, Relaxed),
            "call_error" => self.call_error.fetch_add(1, Relaxed),
            "timeout" => self.timeout.fetch_add(1, Relaxed),
            "cancelled" => self.cancelled.fetch_add(1, Relaxed),
            "operation_error" => self.operation_error.fetch_add(1, Relaxed),
            "session_queue_failure" => self.session_queue_failure.fetch_add(1, Relaxed),
            "call_failures" => self.call_failures.fetch_add(1, Relaxed),
            "undelivered_failures" => self.undelivered_failures.fetch_add(1, Relaxed),
            "abandoned_calls" => self.abandoned_calls.fetch_add(1, Relaxed),
            "subscription_failures" => self.subscription_failures.fetch_add(1, Relaxed),
            "publish_remaining_rejected" => self.publish_remaining_rejected.fetch_add(1, Relaxed),
            _ => return false,
        };
        true
    }
}

pub(crate) struct RuntimeMetrics {
    slots: [MetricSlot; MAX_REACTORS + 1],
    other: Mutex<BTreeMap<String, u64>>,
}

impl Default for RuntimeMetrics {
    fn default() -> Self {
        Self {
            slots: std::array::from_fn(|_| MetricSlot::default()),
            other: Mutex::new(BTreeMap::new()),
        }
    }
}

impl RuntimeMetrics {
    #[inline]
    pub(crate) fn inc_shard(&self, shard: usize, name: &str) {
        let slot = &self.slots[shard.min(MAX_REACTORS)];
        if !slot.try_inc(name) {
            *self.other.lock().entry(name.into()).or_default() += 1;
        }
    }

    pub(crate) fn snapshot(&self) -> BTreeMap<String, u64> {
        use Ordering::Relaxed;
        let mut out = self.other.lock().clone();
        let sum = |f: fn(&MetricSlot) -> &AtomicU64| -> u64 {
            self.slots
                .iter()
                .fold(0u64, |acc, s| acc.saturating_add(f(s).load(Relaxed)))
        };
        for (name, value) in [
            ("call_success", sum(|s| &s.call_success)),
            ("call_error", sum(|s| &s.call_error)),
            ("timeout", sum(|s| &s.timeout)),
            ("cancelled", sum(|s| &s.cancelled)),
            ("operation_error", sum(|s| &s.operation_error)),
            ("session_queue_failure", sum(|s| &s.session_queue_failure)),
            ("call_failures", sum(|s| &s.call_failures)),
            ("undelivered_failures", sum(|s| &s.undelivered_failures)),
            ("abandoned_calls", sum(|s| &s.abandoned_calls)),
            ("subscription_failures", sum(|s| &s.subscription_failures)),
            (
                "publish_remaining_rejected",
                sum(|s| &s.publish_remaining_rejected),
            ),
        ] {
            if value != 0 {
                out.insert(name.into(), value);
            }
        }
        out
    }
}

#[derive(Clone, Copy)]
pub struct FastBuildHasher {
    seed: u64,
}

impl FastBuildHasher {
    #[inline]
    pub fn new() -> Self {
        Self {
            seed: RandomState::new().hash_one(0u64),
        }
    }
}

impl Default for FastBuildHasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

pub struct FastHasher(u64);

impl std::hash::Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    #[inline]
    fn finish(&self) -> u64 {
        let mut h = self.0;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h
    }
}

impl std::hash::BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(self.seed)
    }
}

pub(crate) type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub(crate) type MemberIndexKey = (u16, u16, u8, u16);
pub(crate) type ProvideIndexKey = (u64, u16, u16, u8);

pub(crate) fn member_index_key(service: &ServiceKey, member: u16) -> MemberIndexKey {
    (
        service.service_id,
        service.instance_id,
        service.major,
        member,
    )
}

pub(crate) fn provide_index_key(owner: u64, service: &ServiceKey) -> ProvideIndexKey {
    (
        owner,
        service.service_id,
        service.instance_id,
        service.major,
    )
}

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
