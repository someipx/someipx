//! Process- or runtime-scoped Client ID pool with datagram quarantine.
//!
//! All bitset allocation, quarantine deadlines, and exhaustion decisions are
//! owned by [`someipx_protocol::outbound::ClientIdLedger`]. This module wraps
//! it with locking, monotonic clock conversion, and RAII lease drop handling.

use crate::limits::*;
use parking_lot::Mutex;
use someipx_protocol::outbound::{ClientIdError, ClientIdLedger};
use someipx_protocol::time::{MonoDuration, MonoTime};
use std::time::{Duration, Instant};

/// Monotonic-clock Client ID allocator supporting immediate stream reuse and
/// timed datagram quarantine. Accepts an injectable clock for deterministic tests.
pub struct ClientIdPool {
    inner: Mutex<ClientIdLedger>,
    origin: Instant,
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
        let origin = clock();
        Self {
            inner: Mutex::new(ClientIdLedger::new()),
            origin,
            clock: Box::new(clock),
        }
    }

    #[inline]
    fn mono_from_instant(&self, instant: Instant) -> MonoTime {
        MonoTime::from_micros(
            instant
                .saturating_duration_since(self.origin)
                .as_micros()
                .min(u64::MAX as u128) as u64,
        )
    }

    #[inline]
    fn mono_now(&self) -> MonoTime {
        self.mono_from_instant((self.clock)())
    }

    pub fn allocate(
        self: &std::sync::Arc<Self>,
        prefix: someipx_config::ClientIdPrefix,
        quarantine: Option<Duration>,
    ) -> std::io::Result<ClientIdLease> {
        let (first, last) = prefix.bounds().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid Client ID prefix")
        })?;
        let now = self.mono_now();
        let value = self
            .inner
            .lock()
            .allocate_at(first, last, now)
            .map_err(|err| match err {
                ClientIdError::InvalidBounds => std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid Client ID prefix",
                ),
                ClientIdError::Exhausted => std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    format!(
                        "Client ID prefix value={} bits={} exhausted",
                        prefix.value, prefix.bits
                    ),
                ),
            })?;
        Ok(ClientIdLease {
            value,
            quarantine: quarantine.map(MonoDuration::from_std_saturating),
            min_release_at: Mutex::new(None),
            pool: std::sync::Arc::clone(self),
        })
    }

    fn release(&self, id: u16, quarantine_until: Option<MonoTime>) {
        let now = self.mono_now();
        self.inner.lock().release_at(id, quarantine_until, now);
    }
}

pub struct ClientIdLease {
    pub value: u16,
    quarantine: Option<MonoDuration>,
    min_release_at: Mutex<Option<MonoTime>>,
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
            let deadline_mono = self.pool.mono_from_instant(deadline);
            let mut guard = self.min_release_at.lock();
            if guard.is_none_or(|existing| deadline_mono > existing) {
                *guard = Some(deadline_mono);
            }
        }
    }
}

impl Drop for ClientIdLease {
    fn drop(&mut self) {
        let until = self.quarantine.map(|delay| {
            let now = self.pool.mono_now();
            let observed = *self.min_release_at.lock();
            ClientIdLedger::compute_quarantine_until(now, delay, observed)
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
