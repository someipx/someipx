//! Pure SOME/IP-SD timing, lease, delay sampling, and offer scheduling primitives.
//!
//! All deadlines are stored in [`MonoTime`] (integer microseconds) while preserving
//! the protocol's millisecond offer/retry units and second TTL boundaries.

use crate::time::{MonoDuration, MonoTime};
use someipx_wire::Error as WireError;
use someipx_wire::sd::MAX_TTL;

/// Maximum valid SD random delay bound in milliseconds (60 seconds).
pub const MAX_DELAY_MS: u64 = 60_000;

/// Explicit delay sampling supplied by the caller/driver at transition time.
///
/// `SdMachine` never retains RNG state or calls system randomness directly.
pub trait DelaySampler {
    /// Sample an inclusive delay in milliseconds within `[min_ms, max_ms]`.
    fn sample_delay_ms(&mut self, min_ms: u64, max_ms: u64) -> Result<u64, super::SdError>;
}

/// Deterministic constant-delay sampler useful for tests and fixed schedules.
#[derive(Debug, Clone, Copy, Default)]
pub struct FixedDelaySampler {
    /// Selected delay clamped to `[min_ms, max_ms]`, or `min_ms` when `None`.
    pub value_ms: Option<u64>,
}

impl FixedDelaySampler {
    pub const fn min() -> Self {
        Self { value_ms: None }
    }

    pub const fn exact(ms: u64) -> Self {
        Self { value_ms: Some(ms) }
    }
}

impl DelaySampler for FixedDelaySampler {
    fn sample_delay_ms(&mut self, min_ms: u64, max_ms: u64) -> Result<u64, super::SdError> {
        validate_delay_range(min_ms, max_ms)?;
        Ok(match self.value_ms {
            Some(v) => v.clamp(min_ms, max_ms),
            None => min_ms,
        })
    }
}

/// Validate an inclusive SD delay range `[min_ms, max_ms]` in milliseconds.
pub fn validate_delay_range(min_ms: u64, max_ms: u64) -> Result<(), super::SdError> {
    if min_ms > max_ms || max_ms > MAX_DELAY_MS {
        return Err(WireError::Configuration.into());
    }
    Ok(())
}

/// Sample and bounds-check an inclusive millisecond delay.
pub(crate) fn sample_delay(
    min_ms: u64,
    max_ms: u64,
    sampler: &mut impl DelaySampler,
) -> Result<MonoDuration, super::SdError> {
    validate_delay_range(min_ms, max_ms)?;
    let sampled = if min_ms == max_ms {
        min_ms
    } else {
        let value = sampler.sample_delay_ms(min_ms, max_ms)?;
        if value < min_ms || value > max_ms {
            return Err(WireError::Configuration.into());
        }
        value
    };
    MonoDuration::from_millis(sampled).ok_or_else(|| WireError::Length.into())
}

/// Lease expiration state for a remote Offer or subscription registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lease {
    Expired,
    Until(MonoTime),
    Infinite,
}

impl Lease {
    /// Convert a 24-bit SOME/IP-SD TTL (in seconds) relative to `now`.
    pub fn from_ttl(now: MonoTime, ttl_seconds: u32) -> Result<Self, WireError> {
        match ttl_seconds {
            0 => Ok(Self::Expired),
            MAX_TTL => Ok(Self::Infinite),
            1..=0xff_fffe => {
                let duration =
                    MonoDuration::from_secs(u64::from(ttl_seconds)).ok_or(WireError::Length)?;
                let deadline = now.checked_add(duration).ok_or(WireError::Length)?;
                Ok(Self::Until(deadline))
            }
            _ => Err(WireError::Length),
        }
    }

    #[inline]
    pub fn valid(self, now: MonoTime) -> bool {
        match self {
            Self::Infinite => true,
            Self::Until(deadline) => now < deadline,
            Self::Expired => false,
        }
    }

    #[inline]
    pub fn deadline(self) -> Option<MonoTime> {
        match self {
            Self::Until(deadline) => Some(deadline),
            Self::Expired | Self::Infinite => None,
        }
    }
}

/// Per-service Offer schedule parameters in AUTOSAR SOME/IP-SD millisecond units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferTiming {
    pub initial_ms: u64,
    pub repetition_base_ms: u64,
    pub repetitions: u8,
    pub cyclic_ms: u64,
}

/// Offer scheduling and multicast-Find response policy for one service instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferConfig {
    pub schedule: OfferTiming,
    pub response_min_ms: u64,
    pub response_max_ms: u64,
}

/// Active client Find scheduling parameters in millisecond units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindTiming {
    pub initial_min_ms: u64,
    pub initial_max_ms: u64,
    pub repetition_base_ms: u64,
    pub repetitions: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferTrigger {
    Scheduled,
    MulticastFindResponse,
    UnicastFindResponse,
}

/// Pure server Offer timing state machine (AUTOSAR R24-11 `PRS_SOMEIPSD_00404..00434`).
///
/// Queue admission reserves a due Offer; only an actual confirmed send advances
/// its phase or resets the response/cyclic timer.
#[derive(Debug, Clone)]
pub struct OfferScheduler {
    timing: OfferTiming,
    active: bool,
    next: Option<MonoTime>,
    sent: u8,
    main: bool,
    queued: bool,
    last_sent: Option<MonoTime>,
}

impl OfferScheduler {
    pub fn new(timing: OfferTiming) -> Result<Self, WireError> {
        // PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: cyclic_ms == 0 is valid and
        // disables periodic multicast Offers once Main Phase is reached.
        if timing.repetition_base_ms == 0 || timing.repetitions > 31 {
            return Err(WireError::Configuration);
        }
        Ok(Self {
            timing,
            active: false,
            next: None,
            sent: 0,
            main: false,
            queued: false,
            last_sent: None,
        })
    }

    pub fn start(&mut self, now: MonoTime) {
        self.active = true;
        self.next =
            MonoDuration::from_millis(self.timing.initial_ms).and_then(|d| now.checked_add(d));
        self.sent = 0;
        self.last_sent = None;
        self.main = false;
        self.queued = false;
    }

    pub fn stop(&mut self) {
        self.active = false;
        self.next = None;
        self.main = false;
        self.queued = false;
    }

    pub fn in_initial_wait(&self) -> bool {
        self.active && self.next.is_some() && self.sent == 0 && !self.main
    }

    /// PRS_SOMEIPSD_00423: choose multicast in Main Phase once the latest actual
    /// Offer is at least half a cyclic interval old.
    /// PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: when `cyclic_ms == 0`, there is
    /// no cyclic Offer timer in Main Phase so half-cycle multicast optimization
    /// does not apply.
    pub fn multicast_find_response(&self, now: MonoTime) -> bool {
        self.active
            && self.timing.cyclic_ms > 0
            && self.next.is_some()
            && self.main
            && self.last_sent.is_some_and(|sent| {
                let elapsed_us = u128::from(now.saturating_duration_since(sent).as_micros());
                let cyclic_us = u128::from(self.timing.cyclic_ms) * 1_000;
                elapsed_us.saturating_mul(2) >= cyclic_us
            })
    }

    pub fn deadline(&self) -> Option<MonoTime> {
        if !self.active || self.queued {
            None
        } else {
            self.next
        }
    }

    pub fn due(&self, now: MonoTime) -> bool {
        self.deadline().is_some_and(|at| now >= at)
    }

    pub fn queued(&mut self) {
        if self.active {
            self.queued = true;
        }
    }

    pub fn send_failed(&mut self, retry_at: MonoTime) {
        self.queued = false;
        if self.active && self.next.is_some() {
            self.next = Some(retry_at);
        }
    }

    pub fn sent(&mut self, now: MonoTime, trigger: OfferTrigger) {
        if !self.active {
            return;
        }
        // PRS_SOMEIPSD_00434: responding to Find via multicast resets the
        // current phase's timer without consuming a scheduled repetition. A
        // unicast Find reply (`PRS_SOMEIPSD_00423`) refreshes `last_sent` for
        // subsequent half-cycle checks without postponing or cancelling the
        // scheduled multicast Offer relied upon by other peers on the link.
        // Initial Wait never accepts Find, even when its first Offer is queued.
        if matches!(
            trigger,
            OfferTrigger::MulticastFindResponse | OfferTrigger::UnicastFindResponse
        ) && self.in_initial_wait()
        {
            return;
        }
        if trigger == OfferTrigger::UnicastFindResponse {
            self.last_sent = Some(now);
            return;
        }
        self.queued = false;
        self.last_sent = Some(now);
        let delay_ms = if self.main {
            // PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: when cyclic_ms == 0,
            // Main Phase schedules no periodic Offer (`next = None`).
            (self.timing.cyclic_ms > 0).then_some(self.timing.cyclic_ms)
        } else if trigger == OfferTrigger::MulticastFindResponse {
            self.timing
                .repetition_base_ms
                .checked_mul(1u64 << self.sent.saturating_sub(1))
        } else if self.sent < self.timing.repetitions {
            let delay = self
                .timing
                .repetition_base_ms
                .checked_mul(1u64 << self.sent);
            self.sent += 1;
            delay
        } else {
            self.main = true;
            // PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: entering Main Phase with
            // cyclic_ms == 0 leaves `next = None` (passive Find responder only).
            (self.timing.cyclic_ms > 0).then_some(self.timing.cyclic_ms)
        };
        // PRS_SOMEIPSD_00404..00413: intervals run from the actual send,
        // not a failed queue admission or a blocked socket write.
        self.next = delay_ms
            .and_then(MonoDuration::from_millis)
            .and_then(|delay| now.checked_add(delay));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> MonoTime {
        MonoTime::from_millis(v).unwrap()
    }

    #[test]
    fn lease_exact_microsecond_and_overflow_boundaries() {
        let t0 = MonoTime::from_micros(500);
        let lease = Lease::from_ttl(t0, 1).unwrap();
        assert_eq!(lease, Lease::Until(MonoTime::from_micros(1_000_500)));
        assert!(lease.valid(MonoTime::from_micros(1_000_499)));
        assert!(!lease.valid(MonoTime::from_micros(1_000_500)));
        assert!(!lease.valid(MonoTime::from_micros(1_000_501)));

        assert!(
            Lease::from_ttl(MonoTime::ZERO, MAX_TTL)
                .unwrap()
                .valid(MonoTime::MAX)
        );
        assert_eq!(Lease::from_ttl(MonoTime::ZERO, 0).unwrap(), Lease::Expired);
        assert!(
            Lease::from_ttl(MonoTime::from_micros(u64::MAX - 500), 1).is_err(),
            "finite TTL overflow must fail explicitly"
        );
        assert!(Lease::from_ttl(MonoTime::ZERO, MAX_TTL + 1).is_err());
    }

    #[test]
    fn find_half_cycle_boundary_tracks_actual_sends_and_restarts() {
        let mut scheduler = OfferScheduler::new(OfferTiming {
            initial_ms: 100,
            repetition_base_ms: 20,
            repetitions: 0,
            cyclic_ms: 1000,
        })
        .unwrap();
        scheduler.start(ms(0));
        assert!(!scheduler.multicast_find_response(ms(900))); // still Initial Wait
        scheduler.sent(ms(100), OfferTrigger::Scheduled);
        assert!(!scheduler.multicast_find_response(MonoTime::from_micros(599_999)));
        assert!(scheduler.multicast_find_response(ms(600)));
        scheduler.queued();
        assert!(scheduler.multicast_find_response(ms(700))); // queue is not a send
        scheduler.sent(ms(710), OfferTrigger::MulticastFindResponse);
        assert!(!scheduler.multicast_find_response(ms(1209)));
        assert!(scheduler.multicast_find_response(ms(1210)));
        assert_eq!(scheduler.deadline(), Some(ms(1710)));
        scheduler.sent(ms(1300), OfferTrigger::UnicastFindResponse);
        assert_eq!(
            scheduler.deadline(),
            Some(ms(1710)),
            "unicast Find reply must preserve scheduled multicast deadline"
        );
        assert!(!scheduler.multicast_find_response(ms(1799)));
        assert!(scheduler.multicast_find_response(ms(1800)));
        scheduler.stop();
        assert!(!scheduler.multicast_find_response(ms(2000)));
        scheduler.start(ms(2000));
        assert!(!scheduler.multicast_find_response(ms(3000)));
    }

    #[test]
    fn find_response_resets_current_interval_without_consuming_repetitions() {
        let mut scheduler = OfferScheduler::new(OfferTiming {
            initial_ms: 10,
            repetition_base_ms: 20,
            repetitions: 2,
            cyclic_ms: 100,
        })
        .unwrap();
        scheduler.start(ms(0));
        scheduler.queued();
        scheduler.sent(ms(50), OfferTrigger::MulticastFindResponse);
        assert!(scheduler.in_initial_wait());
        assert_eq!(scheduler.deadline(), None);
        scheduler.send_failed(ms(60));
        assert_eq!(scheduler.deadline(), Some(ms(60)));
        scheduler.queued();
        scheduler.sent(ms(100), OfferTrigger::Scheduled);
        assert_eq!(scheduler.deadline(), Some(ms(120)));
        scheduler.sent(ms(110), OfferTrigger::MulticastFindResponse);
        assert_eq!(scheduler.deadline(), Some(ms(130)));
        scheduler.sent(ms(125), OfferTrigger::MulticastFindResponse);
        assert_eq!(scheduler.deadline(), Some(ms(145)));
        scheduler.sent(ms(145), OfferTrigger::Scheduled);
        assert_eq!(scheduler.deadline(), Some(ms(185)));
        scheduler.sent(ms(160), OfferTrigger::MulticastFindResponse);
        assert_eq!(scheduler.deadline(), Some(ms(200)));
        scheduler.sent(ms(200), OfferTrigger::Scheduled);
        assert_eq!(scheduler.deadline(), Some(ms(300)));
        scheduler.queued();
        assert_eq!(scheduler.deadline(), None);
        scheduler.sent(ms(250), OfferTrigger::UnicastFindResponse);
        assert_eq!(scheduler.deadline(), None);
        scheduler.sent(ms(350), OfferTrigger::MulticastFindResponse);
        assert_eq!(scheduler.deadline(), Some(ms(450)));
        scheduler.stop();
        scheduler.sent(ms(500), OfferTrigger::Scheduled);
        assert_eq!(scheduler.deadline(), None);
    }

    #[test]
    fn deterministic_offer_schedule_and_cyclic_zero() {
        let mut s = OfferScheduler::new(OfferTiming {
            initial_ms: 10,
            repetition_base_ms: 20,
            repetitions: 2,
            cyclic_ms: 100,
        })
        .unwrap();
        s.start(ms(0));
        assert!(!s.due(MonoTime::from_micros(9_999)));
        assert!(s.due(ms(10)));
        s.queued();
        assert!(s.in_initial_wait());
        assert_eq!(s.deadline(), None);
        s.sent(ms(10), OfferTrigger::Scheduled);
        assert_eq!(s.deadline(), Some(ms(30)));
        assert!(s.due(ms(30)));
        s.sent(ms(30), OfferTrigger::Scheduled);
        assert_eq!(s.deadline(), Some(ms(70)));
        assert!(s.due(ms(70)));
        s.sent(ms(70), OfferTrigger::Scheduled);
        assert_eq!(s.deadline(), Some(ms(170)));
        s.stop();
        assert!(!s.due(ms(200)));

        let mut z = OfferScheduler::new(OfferTiming {
            initial_ms: 10,
            repetition_base_ms: 20,
            repetitions: 2,
            cyclic_ms: 0,
        })
        .unwrap();
        z.start(ms(0));
        assert!(z.in_initial_wait());
        assert_eq!(z.deadline(), Some(ms(10)));
        z.sent(ms(10), OfferTrigger::Scheduled);
        assert_eq!(z.deadline(), Some(ms(30)));
        z.sent(ms(30), OfferTrigger::Scheduled);
        assert_eq!(z.deadline(), Some(ms(70)));
        z.sent(ms(70), OfferTrigger::Scheduled);
        assert!(!z.in_initial_wait());
        assert_eq!(z.deadline(), None);
        assert!(!z.due(ms(70)));
        assert!(!z.due(MonoTime::MAX));
        assert!(!z.multicast_find_response(ms(70)));
        assert!(!z.multicast_find_response(ms(1_000_000)));
        z.sent(ms(500), OfferTrigger::UnicastFindResponse);
        assert_eq!(z.deadline(), None);
        z.sent(ms(600), OfferTrigger::MulticastFindResponse);
        assert_eq!(z.deadline(), None);
        z.stop();
        z.start(ms(1000));
        assert!(z.in_initial_wait());
        assert_eq!(z.deadline(), Some(ms(1010)));
    }
}
