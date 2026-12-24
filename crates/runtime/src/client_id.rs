//! Process- or runtime-scoped Client ID pool with datagram quarantine.
use crate::limits::*;
use parking_lot::Mutex;
use std::time::{Duration, Instant};

/// Process-wide Client ID pool shared between outbound transport associations
/// and Ordinary Profile E2E applications. Stream (TCP/TLS) and non-datagram E2E
/// leases return immediately on drop; datagram (UDP/DTLS) leases enter a
/// monotonic-clock quarantine before becoming allocatable again so late
/// responses cannot collide with a new lease.
pub(crate) struct ClientIds {
    used: [u64; 1024],
    quarantined: std::collections::BinaryHeap<std::cmp::Reverse<(Instant, u16)>>,
}
impl ClientIds {
    pub(crate) const fn new() -> Self {
        Self {
            used: [0; 1024],
            quarantined: std::collections::BinaryHeap::new(),
        }
    }
    fn reclaim_expired(&mut self, now: Instant) {
        while let Some(&std::cmp::Reverse((release_at, id))) = self.quarantined.peek() {
            if release_at > now {
                break;
            }
            self.quarantined.pop();
            let idx = usize::from(id);
            self.used[idx / 64] &= !(1u64 << (idx % 64));
        }
    }
    pub(crate) fn allocate_at(
        &mut self,
        prefix: someipx_config::ClientIdPrefix,
        now: Instant,
    ) -> std::io::Result<u16> {
        self.reclaim_expired(now);
        let (first, last) = prefix.bounds().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid Client ID prefix")
        })?;
        let (first, last) = (usize::from(first), usize::from(last));
        for (offset, used) in self.used[first / 64..=last / 64].iter_mut().enumerate() {
            let base = (first / 64 + offset) * 64;
            let low = first.saturating_sub(base);
            let high = (last - base).min(63);
            let mask = (u64::MAX << low) & (u64::MAX >> (63 - high));
            let available = !*used & mask;
            if available != 0 {
                let bit = available.trailing_zeros();
                *used |= 1u64 << bit;
                return Ok((base + bit as usize) as u16);
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::OutOfMemory,
            format!(
                "Client ID prefix value={} bits={} exhausted",
                prefix.value, prefix.bits
            ),
        ))
    }
    pub(crate) fn release_at(&mut self, id: u16, quarantine_until: Option<Instant>, now: Instant) {
        self.reclaim_expired(now);
        match quarantine_until {
            Some(until) if until > now => {
                // Keep the `used` bit set until `until` elapses.
                self.quarantined.push(std::cmp::Reverse((until, id)));
            }
            _ => {
                let idx = usize::from(id);
                self.used[idx / 64] &= !(1u64 << (idx % 64));
            }
        }
    }
}
/// Monotonic-clock Client ID allocator supporting immediate stream reuse and
/// timed datagram quarantine. Accepts an injectable clock for deterministic tests.
pub struct ClientIdPool {
    inner: Mutex<ClientIds>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
}
impl Default for ClientIdPool {
    fn default() -> Self {
        Self::new()
    }
}
impl ClientIdPool {
    pub fn new() -> Self {
        Self::with_clock(Instant::now)
    }
    pub fn with_clock(clock: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        Self {
            inner: Mutex::new(ClientIds::new()),
            clock: Box::new(clock),
        }
    }
    fn now(&self) -> Instant {
        (self.clock)()
    }
    pub fn allocate(
        self: &std::sync::Arc<Self>,
        prefix: someipx_config::ClientIdPrefix,
        quarantine: Option<Duration>,
    ) -> std::io::Result<ClientIdLease> {
        let now = self.now();
        let value = self.inner.lock().allocate_at(prefix, now)?;
        Ok(ClientIdLease {
            value,
            quarantine,
            min_release_at: Mutex::new(None),
            pool: std::sync::Arc::clone(self),
        })
    }
    fn release(&self, id: u16, quarantine_until: Option<Instant>) {
        let now = self.now();
        self.inner.lock().release_at(id, quarantine_until, now);
    }
}

pub struct ClientIdLease {
    pub value: u16,
    quarantine: Option<Duration>,
    min_release_at: Mutex<Option<Instant>>,
    pool: std::sync::Arc<ClientIdPool>,
}
impl std::fmt::Debug for ClientIdLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientIdLease")
            .field("value", &self.value)
            .field("quarantine", &self.quarantine)
            .finish()
    }
}
impl ClientIdLease {
    /// Record an in-flight datagram request's deadline so quarantine on drop
    /// extends past the latest response window plus the datagram lifetime margin.
    pub fn observe_deadline(&self, deadline: Instant) {
        if self.quarantine.is_some() {
            let mut guard = self.min_release_at.lock();
            if guard.is_none_or(|existing| deadline > existing) {
                *guard = Some(deadline);
            }
        }
    }
}
impl Drop for ClientIdLease {
    fn drop(&mut self) {
        let until = self.quarantine.map(|delay| {
            let now = self.pool.now();
            let base = now.checked_add(delay).unwrap_or(now);
            let from_deadline = self
                .min_release_at
                .lock()
                .and_then(|deadline| deadline.checked_add(delay));
            from_deadline.map_or(base, |extended| base.max(extended))
        });
        self.pool.release(self.value, until);
    }
}
/// Compute the quarantine duration for a datagram transport Client ID lease.
/// Stream transports return `None` (immediate recycle on drop).
pub fn client_id_quarantine(
    transport: &someipx_config::Transport,
    tp_reassembly_timeout_ms: u64,
) -> Option<Duration> {
    match transport {
        someipx_config::Transport::Tcp | someipx_config::Transport::Tls => None,
        someipx_config::Transport::Udp | someipx_config::Transport::Dtls => {
            Some(DATAGRAM_CLIENT_ID_QUARANTINE.max(Duration::from_millis(tp_reassembly_timeout_ms)))
        }
    }
}
