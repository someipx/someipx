//! Service Discovery (SD) endpoint binding and role timing policy types.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr};

/// Per-domain SD network binding and default policies for each protocol role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    /// Additional event destinations permitted for incoming Subscribe endpoints.
    #[serde(default)]
    pub allowed_subscriber_addresses: BTreeSet<IpAddr>,
    pub local_port: Option<u16>,
    pub target: std::net::SocketAddr,
    #[serde(default)]
    pub offer: OfferTiming,
    #[serde(default)]
    pub find: Option<FindTiming>,
    #[serde(default)]
    pub subscription: SubscriptionTiming,
}
impl Discovery {
    /// UDP source and receive port; normally the domain's multicast port.
    pub fn bind_port(&self) -> u16 {
        self.local_port.unwrap_or(self.target.port())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OfferTiming {
    pub initial_delay_min_ms: u64,
    pub initial_delay_max_ms: u64,
    pub repetition_base_ms: u64,
    pub repetitions: u8,
    pub cyclic_offer_ms: u64,
    pub request_response_min_ms: u64,
    pub request_response_max_ms: u64,
}

/// Only explicitly specified service values replace the domain Offer policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OfferTimingOverride {
    pub initial_delay_min_ms: Option<u64>,
    pub initial_delay_max_ms: Option<u64>,
    pub repetition_base_ms: Option<u64>,
    pub repetitions: Option<u8>,
    pub cyclic_offer_ms: Option<u64>,
    pub request_response_min_ms: Option<u64>,
    pub request_response_max_ms: Option<u64>,
}
impl OfferTimingOverride {
    pub(crate) fn resolve(&self, base: OfferTiming) -> Result<OfferTiming, &'static str> {
        let timing = OfferTiming {
            initial_delay_min_ms: self
                .initial_delay_min_ms
                .unwrap_or(base.initial_delay_min_ms),
            initial_delay_max_ms: self
                .initial_delay_max_ms
                .unwrap_or(base.initial_delay_max_ms),
            repetition_base_ms: self.repetition_base_ms.unwrap_or(base.repetition_base_ms),
            repetitions: self.repetitions.unwrap_or(base.repetitions),
            cyclic_offer_ms: self.cyclic_offer_ms.unwrap_or(base.cyclic_offer_ms),
            request_response_min_ms: self
                .request_response_min_ms
                .unwrap_or(base.request_response_min_ms),
            request_response_max_ms: self
                .request_response_max_ms
                .unwrap_or(base.request_response_max_ms),
        };
        if !timing.valid() {
            return Err(
                "invalid effective Offer timing: check delay ranges, repetitions and cyclic interval",
            );
        }
        Ok(timing)
    }
}
impl Default for OfferTiming {
    fn default() -> Self {
        Self {
            initial_delay_min_ms: 0,
            initial_delay_max_ms: initial_max(),
            repetition_base_ms: sd_base(),
            repetitions: sd_repetitions(),
            cyclic_offer_ms: sd_cycle(),
            request_response_min_ms: 0,
            request_response_max_ms: response_max(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FindTiming {
    pub initial_delay_min_ms: u64,
    pub initial_delay_max_ms: u64,
    pub repetition_base_ms: u64,
    pub repetitions: u8,
}
impl Default for FindTiming {
    fn default() -> Self {
        Self {
            initial_delay_min_ms: 0,
            initial_delay_max_ms: initial_max(),
            repetition_base_ms: sd_base(),
            repetitions: sd_repetitions(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SubscriptionTiming {
    pub request_response_min_ms: u64,
    pub request_response_max_ms: u64,
    pub retry_delay_ms: u64,
    /// PRS_SOMEIPSD_00808: finite retransmissions, excluding the initial send;
    /// zero disables timed retries. PRS_SOMEIPSD_00809's optional INF is not selected.
    pub retry_max: u32,
}
impl Default for SubscriptionTiming {
    fn default() -> Self {
        Self {
            request_response_min_ms: 0,
            // PRS_SOMEIPSD_00502: without a configured response delay the
            // consumer subscribes immediately on receiving an Offer.
            request_response_max_ms: 0,
            retry_delay_ms: sd_retry_delay(),
            retry_max: sd_retry_count(),
        }
    }
}

impl OfferTiming {
    pub(crate) fn valid(&self) -> bool {
        // PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: cyclic_offer_ms = 0 disables
        // periodic multicast Offers in Main Phase (passive Find responder only).
        valid_repetition(
            self.initial_delay_min_ms,
            self.initial_delay_max_ms,
            self.repetition_base_ms,
            self.repetitions,
        ) && self.cyclic_offer_ms <= 86_400_000
            && valid_delay(self.request_response_min_ms, self.request_response_max_ms)
    }
}
impl FindTiming {
    pub(crate) fn valid(&self) -> bool {
        valid_repetition(
            self.initial_delay_min_ms,
            self.initial_delay_max_ms,
            self.repetition_base_ms,
            self.repetitions,
        )
    }
}
impl SubscriptionTiming {
    pub(crate) fn valid(&self) -> bool {
        valid_delay(self.request_response_min_ms, self.request_response_max_ms)
            && (1..=86_400_000).contains(&self.retry_delay_ms)
    }
}

fn valid_delay(min: u64, max: u64) -> bool {
    min <= max && max <= 60_000
}
fn valid_repetition(min: u64, max: u64, base: u64, repetitions: u8) -> bool {
    valid_delay(min, max) && (1..=60_000).contains(&base) && repetitions <= 16
}
fn initial_max() -> u64 {
    100
}
fn response_max() -> u64 {
    50
}
fn sd_base() -> u64 {
    100
}
fn sd_repetitions() -> u8 {
    3
}
fn sd_cycle() -> u64 {
    1000
}
fn sd_retry_delay() -> u64 {
    500
}
fn sd_retry_count() -> u32 {
    3
}
