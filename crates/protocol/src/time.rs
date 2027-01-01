//! Integer monotonic time and duration primitives with microsecond precision.
//!
//! Microsecond resolution accommodates SOME/IP-TP inter-segment spacing while
//! preserving millisecond and second boundaries used by SOME/IP-SD timers and TTLs.

use core::fmt;
use core::time::Duration;

const MICROS_PER_MILLI: u64 = 1_000;
const MICROS_PER_SEC: u64 = 1_000_000;
const NANOS_PER_MICRO: u128 = 1_000;

/// Fine-grained nanosecond monotonic timestamp relative to a single shared origin.
///
/// Preserves exact sub-microsecond ordering between send-completion and
/// packet-reception timestamps so two distinct instants within the same
/// microsecond can never collapse and admit an early response.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FineMonoTime(u128);

impl FineMonoTime {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(u128::MAX);

    #[inline]
    pub const fn from_nanos(nanos: u128) -> Self {
        Self(nanos)
    }

    #[inline]
    pub const fn from_mono_time(time: MonoTime) -> Self {
        Self((time.as_micros() as u128).saturating_mul(NANOS_PER_MICRO))
    }

    #[inline]
    pub const fn as_nanos(self) -> u128 {
        self.0
    }
}

impl fmt::Debug for FineMonoTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FineMonoTime({}ns)", self.0)
    }
}

impl fmt::Display for FineMonoTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ns", self.0)
    }
}

/// Monotonic timestamp expressed in integer microseconds from an arbitrary origin.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonoTime(u64);

impl MonoTime {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(u64::MAX);

    #[inline]
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros)
    }

    #[inline]
    pub const fn from_millis(millis: u64) -> Option<Self> {
        match millis.checked_mul(MICROS_PER_MILLI) {
            Some(micros) => Some(Self(micros)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_from_millis(millis: u64) -> Self {
        Self(millis.saturating_mul(MICROS_PER_MILLI))
    }

    #[inline]
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn as_millis(self) -> u64 {
        self.0 / MICROS_PER_MILLI
    }

    #[inline]
    pub const fn checked_add(self, duration: MonoDuration) -> Option<Self> {
        match self.0.checked_add(duration.0) {
            Some(total) => Some(Self(total)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_add(self, duration: MonoDuration) -> Self {
        Self(self.0.saturating_add(duration.0))
    }

    #[inline]
    pub const fn checked_sub(self, duration: MonoDuration) -> Option<Self> {
        match self.0.checked_sub(duration.0) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_sub(self, duration: MonoDuration) -> Self {
        Self(self.0.saturating_sub(duration.0))
    }

    #[inline]
    pub const fn duration_since(self, earlier: Self) -> Option<MonoDuration> {
        match self.0.checked_sub(earlier.0) {
            Some(delta) => Some(MonoDuration(delta)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_duration_since(self, earlier: Self) -> MonoDuration {
        MonoDuration(self.0.saturating_sub(earlier.0))
    }
}

impl fmt::Debug for MonoTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MonoTime({}us)", self.0)
    }
}

impl fmt::Display for MonoTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}us", self.0)
    }
}

/// Non-negative monotonic duration expressed in integer microseconds.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonoDuration(u64);

impl MonoDuration {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(u64::MAX);

    #[inline]
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros)
    }

    #[inline]
    pub const fn from_millis(millis: u64) -> Option<Self> {
        match millis.checked_mul(MICROS_PER_MILLI) {
            Some(micros) => Some(Self(micros)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_from_millis(millis: u64) -> Self {
        Self(millis.saturating_mul(MICROS_PER_MILLI))
    }

    #[inline]
    pub const fn from_secs(secs: u64) -> Option<Self> {
        match secs.checked_mul(MICROS_PER_SEC) {
            Some(micros) => Some(Self(micros)),
            None => None,
        }
    }

    #[inline]
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn as_millis(self) -> u64 {
        self.0 / MICROS_PER_MILLI
    }

    #[inline]
    pub const fn as_millis_ceil(self) -> u64 {
        self.0.div_ceil(MICROS_PER_MILLI)
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(total) => Some(Self(total)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    #[inline]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(diff) => Some(Self(diff)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self(self.0.saturating_sub(rhs.0))
    }

    #[inline]
    pub const fn checked_mul(self, factor: u64) -> Option<Self> {
        match self.0.checked_mul(factor) {
            Some(prod) => Some(Self(prod)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_mul(self, factor: u64) -> Self {
        Self(self.0.saturating_mul(factor))
    }

    #[inline]
    pub const fn to_std(self) -> Duration {
        Duration::from_micros(self.0)
    }

    #[inline]
    pub fn from_std_saturating(duration: Duration) -> Self {
        let micros = duration.as_micros();
        if micros > u128::from(u64::MAX) {
            Self::MAX
        } else {
            Self(micros as u64)
        }
    }
}

impl fmt::Debug for MonoDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MonoDuration({}us)", self.0)
    }
}

impl fmt::Display for MonoDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}us", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn microsecond_boundaries_and_overflow() {
        let t0 = MonoTime::from_micros(500);
        let d_ms = MonoDuration::from_millis(50).unwrap();
        let deadline = t0.checked_add(d_ms).unwrap();
        assert_eq!(deadline, MonoTime::from_micros(50_500));
        assert!(MonoTime::from_micros(50_499) < deadline);
        assert_eq!(MonoTime::from_micros(50_500), deadline);
        assert!(MonoTime::from_micros(50_501) > deadline);
        assert_eq!(
            deadline.saturating_duration_since(MonoTime::from_micros(50_499)),
            MonoDuration::from_micros(1)
        );
        assert_eq!(
            MonoDuration::from_micros(1).as_millis(),
            0,
            "floor ms for 1us"
        );
        assert_eq!(
            MonoDuration::from_micros(1).as_millis_ceil(),
            1,
            "ceil ms for 1us"
        );

        assert_eq!(
            MonoTime::MAX.checked_add(MonoDuration::from_micros(1)),
            None
        );
        assert_eq!(
            MonoTime::MAX.saturating_add(MonoDuration::from_micros(1)),
            MonoTime::MAX
        );
        assert_eq!(MonoTime::from_millis(u64::MAX), None);
        assert_eq!(MonoTime::saturating_from_millis(u64::MAX), MonoTime::MAX);
        assert_eq!(MonoDuration::from_secs(u64::MAX), None);
        assert_eq!(
            MonoTime::ZERO.duration_since(MonoTime::from_micros(1)),
            None
        );
        assert_eq!(
            MonoTime::ZERO.saturating_duration_since(MonoTime::from_micros(1)),
            MonoDuration::ZERO
        );
    }
}
