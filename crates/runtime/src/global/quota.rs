//! Hierarchical sharded byte quota (`ShardedQuota`) and per-shard lease (`QuotaLease`).

use someipx_observability::resource::{
    KindRejectionTracker, RESOURCE_TARGET, ResourceKind, ResourceReason,
};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) const QUOTA_CHUNK_BYTES: usize = 64 * 1024;

/// Hierarchical byte quota: each shard leases `chunk`-sized blocks from the
/// global ceiling and falls back to exact `needed` bytes when global free space
/// drops below `chunk`, guaranteeing exact single-shard boundaries and zero
/// false OOM near capacity under multi-core load.
pub(crate) struct ShardedQuota {
    pub(crate) rejections: KindRejectionTracker,
    limit: usize,
    chunk: usize,
    leased: AtomicUsize,
}

impl ShardedQuota {
    pub(crate) const fn new(kind: ResourceKind, limit: usize, chunk: usize) -> Self {
        Self {
            rejections: KindRejectionTracker::new(kind),
            limit,
            chunk,
            leased: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn admitted(&self) {
        if self.rejections.has_active() {
            self.rejections.record_recovery(
                ResourceReason::SingleItemTooLarge,
                RESOURCE_TARGET,
                format_args!(""),
            );
            self.rejections.record_recovery(
                ResourceReason::BytesExhausted,
                RESOURCE_TARGET,
                format_args!(""),
            );
        }
    }

    #[inline]
    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    #[inline]
    pub(crate) fn chunk(&self) -> usize {
        self.chunk
    }

    #[inline]
    pub(crate) fn leased(&self) -> usize {
        self.leased.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn set_leased_for_test(&self, val: usize) {
        self.leased.store(val, Ordering::Release);
    }
}

#[derive(Default)]
pub(crate) struct QuotaLease {
    used: usize,
    reserved: usize,
}

impl QuotaLease {
    #[inline]
    pub(crate) fn used(&self) -> usize {
        self.used
    }

    #[inline]
    pub(crate) fn reserved(&self) -> usize {
        self.reserved
    }

    // Keep the rejected global lease snapshot from the failed comparison.
    // A later atomic load can already include a concurrent shard's return.
    fn reject(
        &self,
        global: &ShardedQuota,
        leased: usize,
        bytes: usize,
        detail: std::fmt::Arguments<'_>,
    ) -> ResourceReason {
        let reason = if bytes > global.limit {
            ResourceReason::SingleItemTooLarge
        } else {
            ResourceReason::BytesExhausted
        };
        let slack = self.reserved - self.used;
        global.rejections.record_rejection(
            reason,
            RESOURCE_TARGET,
            format_args!(
                "{detail} leased={leased} limit={} shard_used={} shard_reserved={} reusable={slack} requested={bytes} needed={}",
                global.limit,
                self.used,
                self.reserved,
                bytes.saturating_sub(slack)
            ),
        );
        reason
    }

    pub(crate) fn reject_overflow(&self, global: &ShardedQuota, detail: std::fmt::Arguments<'_>) {
        self.reject(global, global.leased(), usize::MAX, detail);
    }

    pub(crate) fn try_acquire(
        &mut self,
        global: &ShardedQuota,
        bytes: usize,
        detail: std::fmt::Arguments<'_>,
    ) -> Result<(), ResourceReason> {
        let Some(new_used) = self.used.checked_add(bytes).filter(|n| *n <= global.limit) else {
            return Err(self.reject(global, global.leased(), bytes, detail));
        };
        if new_used <= self.reserved {
            self.used = new_used;
            global.admitted();
            return Ok(());
        }
        let needed = new_used - self.reserved;
        let preferred = needed.max(global.chunk);
        let mut current = global.leased.load(Ordering::Relaxed);
        loop {
            let available = global.limit.saturating_sub(current);
            if available < needed {
                return Err(self.reject(global, current, bytes, detail));
            }
            let borrow = if available >= preferred {
                preferred
            } else {
                needed
            };
            match global.leased.compare_exchange_weak(
                current,
                current + borrow,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.reserved += borrow;
                    self.used = new_used;
                    global.admitted();
                    return Ok(());
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Release `bytes` previously acquired from this shard lease. Rejects any
    /// over-release (`bytes > self.used`) without mutating `used`, `reserved`,
    /// or `global.leased`, so an illegal release can never zero active usage.
    pub(crate) fn try_release(
        &mut self,
        global: &ShardedQuota,
        bytes: usize,
    ) -> Result<(), (usize, usize)> {
        let Some(new_used) = self.used.checked_sub(bytes) else {
            return Err((self.used, bytes));
        };
        self.used = new_used;
        let slack = self.reserved - self.used;
        let give_back = if self.used == 0 && self.reserved > 0 {
            self.reserved
        } else if slack >= global.chunk.saturating_mul(2) {
            slack - global.chunk
        } else {
            0
        };
        if give_back > 0 {
            self.reserved -= give_back;
            let decremented =
                global
                    .leased
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                        current.checked_sub(give_back)
                    });
            if decremented.is_ok() && global.rejections.has_active() {
                global.rejections.record_recovery(
                    ResourceReason::BytesExhausted,
                    RESOURCE_TARGET,
                    format_args!(""),
                );
            }
            debug_assert!(
                decremented.is_ok(),
                "global sharded quota leased underflow: give_back={give_back}"
            );
        }
        Ok(())
    }

    pub(crate) fn release(&mut self, global: &ShardedQuota, bytes: usize) {
        if let Err((used, requested)) = self.try_release(global, bytes) {
            static OVER_RELEASE_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = OVER_RELEASE_RATE.check() {
                log::error!(
                    target: "runtime.quota",
                    "event=quota_lease_over_release used={used} requested={requested} reserved={}{}",
                    self.reserved,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            debug_assert!(
                false,
                "quota lease over-release: used={used} requested={requested}"
            );
        }
    }
}
