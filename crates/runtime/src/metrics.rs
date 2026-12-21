//! Runtime counters and fast fixed-key hash map helpers.

use super::{HashMap, Mutex, ServiceKey};

#[derive(Default)]
pub(super) struct RuntimeMetrics {
    call_success: std::sync::atomic::AtomicU64,
    call_error: std::sync::atomic::AtomicU64,
    timeout: std::sync::atomic::AtomicU64,
    cancelled: std::sync::atomic::AtomicU64,
    operation_error: std::sync::atomic::AtomicU64,
    session_queue_failure: std::sync::atomic::AtomicU64,
    call_failures: std::sync::atomic::AtomicU64,
    undelivered_failures: std::sync::atomic::AtomicU64,
    abandoned_calls: std::sync::atomic::AtomicU64,
    subscription_failures: std::sync::atomic::AtomicU64,
    other: Mutex<std::collections::BTreeMap<String, u64>>,
}
impl RuntimeMetrics {
    pub(super) fn inc(&self, name: &str) {
        use std::sync::atomic::Ordering::Relaxed;
        match name {
            "call_success" => {
                self.call_success.fetch_add(1, Relaxed);
            }
            "call_error" => {
                self.call_error.fetch_add(1, Relaxed);
            }
            "timeout" => {
                self.timeout.fetch_add(1, Relaxed);
            }
            "cancelled" => {
                self.cancelled.fetch_add(1, Relaxed);
            }
            "operation_error" => {
                self.operation_error.fetch_add(1, Relaxed);
            }
            "session_queue_failure" => {
                self.session_queue_failure.fetch_add(1, Relaxed);
            }
            "call_failures" => {
                self.call_failures.fetch_add(1, Relaxed);
            }
            "undelivered_failures" => {
                self.undelivered_failures.fetch_add(1, Relaxed);
            }
            "abandoned_calls" => {
                self.abandoned_calls.fetch_add(1, Relaxed);
            }
            "subscription_failures" => {
                self.subscription_failures.fetch_add(1, Relaxed);
            }
            other => {
                *self.other.lock().unwrap().entry(other.into()).or_default() += 1;
            }
        }
    }
    pub(super) fn snapshot(&self) -> std::collections::BTreeMap<String, u64> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut out = self.other.lock().unwrap().clone();
        for (name, counter) in [
            ("call_success", &self.call_success),
            ("call_error", &self.call_error),
            ("timeout", &self.timeout),
            ("cancelled", &self.cancelled),
            ("operation_error", &self.operation_error),
            ("session_queue_failure", &self.session_queue_failure),
            ("call_failures", &self.call_failures),
            ("undelivered_failures", &self.undelivered_failures),
            ("abandoned_calls", &self.abandoned_calls),
            ("subscription_failures", &self.subscription_failures),
        ] {
            let value = counter.load(Relaxed);
            if value != 0 {
                out.insert(name.into(), value);
            }
        }
        out
    }
}
#[derive(Default, Clone, Copy)]
pub struct FastBuildHasher;
#[derive(Default)]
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
        self.0
    }
}
impl std::hash::BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher::default()
    }
}
pub(super) type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub(super) type MemberIndexKey = (u16, u16, u8, u16);
pub(super) type ProvideIndexKey = (u64, u16, u16, u8);
pub(super) fn member_index_key(service: &ServiceKey, member: u16) -> MemberIndexKey {
    (
        service.service_id,
        service.instance_id,
        service.major,
        member,
    )
}
pub(super) fn provide_index_key(owner: u64, service: &ServiceKey) -> ProvideIndexKey {
    (
        owner,
        service.service_id,
        service.instance_id,
        service.major,
    )
}
