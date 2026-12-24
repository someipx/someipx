//! Lock-free fixed-interval rate limiters for high-frequency fault logging.
//!
//! Designed for static allocation (`const fn`) with zero heap allocations on
//! suppressed paths so network error floods cannot starve logs or the CPU.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

struct Slot {
    last_bucket: AtomicU64,
    suppressed: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Self {
            last_bucket: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    #[inline]
    fn check(&self, interval_ms: u64, now_ms: u64) -> Option<u64> {
        let bucket = now_ms / interval_ms + 1;
        let prev = self.last_bucket.load(Ordering::Relaxed);
        if prev < bucket
            && self
                .last_bucket
                .compare_exchange(prev, bucket, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            return Some(self.suppressed.swap(0, Ordering::Relaxed));
        }
        self.suppressed.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// Fixed-interval atomic rate limiter backed by node-wide monotonic time.
pub struct RateLimiter {
    interval_ms: u64,
    slot: Slot,
}

impl RateLimiter {
    /// Allow at most one log event per `interval_secs` seconds (minimum 1s).
    pub const fn new(interval_secs: u64) -> Self {
        let secs = if interval_secs == 0 { 1 } else { interval_secs };
        Self::with_millis(secs * 1000)
    }

    /// Allow at most one log event per `interval_ms` milliseconds (minimum 1ms).
    pub const fn with_millis(interval_ms: u64) -> Self {
        Self {
            interval_ms: if interval_ms == 0 { 1 } else { interval_ms },
            slot: Slot::new(),
        }
    }

    /// Check whether an event should be emitted now.
    ///
    /// Returns `Some(suppressed)` when allowed (carrying how many events were
    /// suppressed since the previous emission), or `None` when suppressed.
    #[inline]
    pub fn check(&self) -> Option<u64> {
        self.check_at(crate::monotonic_ms())
    }

    #[inline]
    pub fn check_at(&self, now_ms: u64) -> Option<u64> {
        self.slot.check(self.interval_ms, now_ms)
    }
}

/// Fixed-size array of independent rate limiters keyed by slot index.
///
/// Use this when distinct fault reasons or error kinds should not mask each
/// other within the same rate-limit interval.
pub struct KeyedRateLimiter<const N: usize> {
    interval_ms: u64,
    slots: [Slot; N],
}

impl<const N: usize> KeyedRateLimiter<N> {
    pub const fn new(interval_secs: u64) -> Self {
        let secs = if interval_secs == 0 { 1 } else { interval_secs };
        Self {
            interval_ms: secs * 1000,
            slots: [const { Slot::new() }; N],
        }
    }

    #[inline]
    pub fn check(&self, slot: usize) -> Option<u64> {
        self.check_at(slot, crate::monotonic_ms())
    }

    #[inline]
    pub fn check_at(&self, slot: usize, now_ms: u64) -> Option<u64> {
        let idx = if slot < N { slot } else { N - 1 };
        self.slots[idx].check(self.interval_ms, now_ms)
    }
}

/// Helper that formats `" suppressed=N"` when `N > 0`, and empty otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suppressed(pub u64);

impl fmt::Display for Suppressed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 > 0 {
            write!(f, " suppressed={}", self.0)
        } else {
            Ok(())
        }
    }
}
