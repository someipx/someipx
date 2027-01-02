//! Same-host stage times and verified cross-process monotonic deadlines.
//! Values are monotonic nanoseconds, not Unix timestamps. Process-local
//! `std::time::Instant` is never serialized across processes.
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static UNIX_OFFSET_NS: OnceLock<i128> = OnceLock::new();

fn unix_offset_ns() -> i128 {
    *UNIX_OFFSET_NS.get_or_init(|| {
        let mono_before =
            LocalDeadline::now_ns(LocalDeadline::current_clock()).unwrap_or(0) as i128;
        let unix_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as i128;
        let mono_after = LocalDeadline::now_ns(LocalDeadline::current_clock()).unwrap_or(0) as i128;
        let mono_mid = mono_before + (mono_after - mono_before) / 2;
        unix_ns - mono_mid
    })
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplyTiming {
    pub sdk_received: u64,
    pub callback_started: u64,
    pub reply_submitted: u64,
    pub write_started: u64,
}

/// Same-host cross-process monotonic clock domain.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LocalClockKind {
    /// No verified cross-process monotonic clock is available.
    #[default]
    Unavailable = 0,
    /// POSIX `CLOCK_MONOTONIC` (on macOS, system-wide and continuous across sleep).
    Monotonic = 1,
    /// Linux `CLOCK_BOOTTIME` (system-wide and advances across system suspend).
    BootTime = 2,
}

impl LocalClockKind {
    pub const fn from_wire(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Unavailable),
            1 => Some(Self::Monotonic),
            2 => Some(Self::BootTime),
            _ => None,
        }
    }
}

/// Cross-process absolute deadline anchored to a verified local clock domain.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalDeadline {
    pub kind: LocalClockKind,
    pub deadline_ns: u64,
}

impl LocalDeadline {
    pub const UNAVAILABLE: Self = Self {
        kind: LocalClockKind::Unavailable,
        deadline_ns: 0,
    };

    /// Verified cross-process clock used on this platform for local IPC deadlines.
    pub const fn current_clock() -> LocalClockKind {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            LocalClockKind::BootTime
        }
        #[cfg(target_os = "macos")]
        {
            LocalClockKind::Monotonic
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        {
            LocalClockKind::Unavailable
        }
    }

    /// Read the current timestamp in nanoseconds for `kind`, if supported on this host.
    pub fn now_ns(kind: LocalClockKind) -> Option<u64> {
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        {
            let clock_id = match kind {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                LocalClockKind::BootTime => libc::CLOCK_BOOTTIME,
                #[cfg(target_os = "macos")]
                LocalClockKind::Monotonic => libc::CLOCK_MONOTONIC,
                _ => return None,
            };
            let mut t = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            if unsafe { libc::clock_gettime(clock_id, &mut t) } != 0 {
                return None;
            }
            if t.tv_sec < 0 || t.tv_nsec < 0 {
                return None;
            }
            (t.tv_sec as u64)
                .checked_mul(1_000_000_000)?
                .checked_add(t.tv_nsec as u64)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        {
            let _ = kind;
            None
        }
    }

    /// Anchor a relative timeout to the current cross-process monotonic clock.
    pub fn from_timeout(timeout: Duration) -> Option<Self> {
        let kind = Self::current_clock();
        let now = Self::now_ns(kind)?;
        let delta = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
        Some(Self {
            kind,
            deadline_ns: now.saturating_add(delta),
        })
    }

    /// Validate wire invariants: `Unavailable` must carry a zero timestamp.
    pub const fn is_valid(&self) -> bool {
        match self.kind {
            LocalClockKind::Unavailable => self.deadline_ns == 0,
            LocalClockKind::Monotonic | LocalClockKind::BootTime => true,
        }
    }

    /// Remaining duration against an already-sampled `now_ns` from the same clock.
    pub const fn remaining_at(&self, now_ns: u64) -> Duration {
        Duration::from_nanos(self.deadline_ns.saturating_sub(now_ns))
    }

    /// Remaining duration on this host, or `None` if the clock domain cannot be verified.
    pub fn remaining(&self) -> Option<Duration> {
        if self.kind == LocalClockKind::Unavailable || self.kind != Self::current_clock() {
            return None;
        }
        let now = Self::now_ns(self.kind)?;
        Some(self.remaining_at(now))
    }

    /// `Some(true)` if expired, `Some(false)` if still within deadline, `None` if unverifiable.
    pub fn is_expired(&self) -> Option<bool> {
        self.remaining().map(|rem| rem.is_zero())
    }

    /// Convert to a process-local `Instant` for local timers without losing elapsed time.
    pub fn to_instant(&self) -> Option<Instant> {
        let rem = self.remaining()?;
        Instant::now().checked_add(rem)
    }

    /// Advisory Unix epoch milliseconds derived from this verified monotonic
    /// deadline using a cached process-wide nanosecond epoch offset (zero syscalls on hot path).
    #[inline]
    pub fn advisory_unix_ms_unchecked(&self) -> u64 {
        let unix_ns = (self.deadline_ns as i128).saturating_add(unix_offset_ns());
        (unix_ns.max(0) / 1_000_000).min(u64::MAX as i128) as u64
    }

    /// Advisory Unix epoch milliseconds matching the remaining monotonic budget.
    /// Returns `0` when expired or unverifiable.
    pub fn to_advisory_unix_ms(&self) -> u64 {
        if self.is_expired() != Some(false) {
            return 0;
        }
        self.advisory_unix_ms_unchecked()
    }
}

pub fn monotonic_ns() -> u64 {
    #[cfg(unix)]
    {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // CLOCK_MONOTONIC has one origin across the daemon and its local SDKs.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } == 0
            && t.tv_sec >= 0
            && t.tv_nsec >= 0
        {
            return (t.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(t.tv_nsec as u64);
        }
    }
    // A missing timestamp makes the sample incomplete; it never affects communication.
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_and_mismatched_clocks_fail_closed() {
        assert!(LocalDeadline::UNAVAILABLE.is_valid());
        assert_eq!(LocalDeadline::UNAVAILABLE.remaining(), None);
        assert_eq!(LocalDeadline::UNAVAILABLE.is_expired(), None);
        assert_eq!(LocalDeadline::UNAVAILABLE.to_instant(), None);
        assert_eq!(LocalDeadline::UNAVAILABLE.to_advisory_unix_ms(), 0);
        assert!(
            !(LocalDeadline {
                kind: LocalClockKind::Unavailable,
                deadline_ns: 1,
            })
            .is_valid()
        );

        let wrong_kind = match LocalDeadline::current_clock() {
            LocalClockKind::Monotonic => LocalClockKind::BootTime,
            LocalClockKind::BootTime => LocalClockKind::Monotonic,
            LocalClockKind::Unavailable => LocalClockKind::Monotonic,
        };
        let wrong = LocalDeadline {
            kind: wrong_kind,
            deadline_ns: u64::MAX,
        };
        assert_eq!(wrong.remaining(), None);
        assert_eq!(wrong.is_expired(), None);
        assert_eq!(wrong.to_advisory_unix_ms(), 0);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn local_deadline_matches_child_process_clock_and_expires() {
        let now = LocalDeadline::now_ns(LocalDeadline::current_clock()).unwrap();
        let child_out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "timing::tests::local_deadline_child_clock_probe",
                "--nocapture",
            ])
            .env("SOMEIPX_TEST_DEADLINE_PARENT_NS", now.to_string())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child_out.stdout);
        assert!(
            child_out.status.success() && stdout.contains("1 passed"),
            "stdout={stdout} stderr={}",
            String::from_utf8_lossy(&child_out.stderr)
        );

        let expired = LocalDeadline {
            kind: LocalDeadline::current_clock(),
            deadline_ns: now.saturating_sub(1_000_000),
        };
        assert_eq!(expired.is_expired(), Some(true));
        assert_eq!(expired.remaining(), Some(Duration::ZERO));
        assert_eq!(expired.to_advisory_unix_ms(), 0);

        let live = LocalDeadline::from_timeout(Duration::from_millis(250)).unwrap();
        let rem = live.remaining().unwrap();
        assert!(rem > Duration::ZERO && rem <= Duration::from_millis(250));
        assert_eq!(live.is_expired(), Some(false));
        let advisory = live.to_advisory_unix_ms();
        let now_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(advisory > now_unix_ms && advisory - now_unix_ms <= 250);
        assert!(live.to_instant().unwrap() >= Instant::now());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn local_deadline_child_clock_probe() {
        let Some(parent_ns) = std::env::var("SOMEIPX_TEST_DEADLINE_PARENT_NS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            return;
        };
        let child_ns = LocalDeadline::now_ns(LocalDeadline::current_clock()).unwrap();
        assert!(
            child_ns >= parent_ns,
            "child clock {child_ns} trailed parent clock {parent_ns}"
        );
        // Spawning a test binary on a loaded host takes well under 30s.
        assert!(
            child_ns - parent_ns < 30_000_000_000,
            "unexpected clock delta {}",
            child_ns - parent_ns
        );
    }
}
