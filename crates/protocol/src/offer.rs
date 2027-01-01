//! Deterministic network Offer eligibility state machine.
//!
//! Separates local capability completeness ([`LocalOfferPeriod`], owned by
//! [`crate::service::ServiceRegistry`]) from domain-level network Offer
//! eligibility (owned here) and wire Offer/StopOffer timing/transmission
//! (owned by [`crate::sd::SdMachine`]).
//!
//! Pure protocol data and computation: zero OS APIs, sockets, Tokio types,
//! clocks, or closures.

use crate::id::{LocalOfferPeriod, ProviderTransport, ServiceKey};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// Normalized offer timing configuration relevant to network Offer eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkOfferTimingSpec {
    pub initial_delay_min_ms: u64,
    pub initial_delay_max_ms: u64,
    pub repetition_base_ms: u64,
    pub repetitions: u32,
    pub cyclic_offer_ms: u64,
    pub request_response_min_ms: u64,
    pub request_response_max_ms: u64,
}

/// Normalized multicast eventgroup rule relevant to network Offer eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkMulticastSpec {
    pub group: u16,
    pub endpoint: SocketAddr,
    pub threshold: usize,
}

/// Normalized effective configuration of one provided service relevant to network
/// Offer announcements.
///
/// Equality compares only network-offer-relevant fields so unrelated config
/// revisions for other services never cause unnecessary StopOffer/Offer churn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkOfferSpec {
    pub minor: u32,
    pub ttl_seconds: u32,
    pub udp_port: Option<u16>,
    pub tcp_port: Option<u16>,
    pub groups: BTreeSet<u16>,
    pub event_transports: BTreeMap<u16, (ProviderTransport, BTreeSet<u16>)>,
    pub field_notifiers: BTreeSet<u16>,
    pub multicast_groups: Vec<NetworkMulticastSpec>,
    pub offer_timing: NetworkOfferTimingSpec,
}

impl NetworkOfferSpec {
    #[inline]
    fn has_network_endpoints(&self) -> bool {
        self.udp_port.is_some() || self.tcp_port.is_some()
    }

    #[inline]
    fn requires_udp_ready(&self) -> bool {
        self.event_transports
            .values()
            .any(|(transport, _)| *transport == ProviderTransport::Udp)
    }
}

/// Normalized desired network Offer input for one locally complete service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredNetworkOffer {
    pub local_offer_period: LocalOfferPeriod,
    pub spec: NetworkOfferSpec,
    /// Daemon-observed UDP sender readiness for this service.
    pub udp_ready: bool,
}

impl DesiredNetworkOffer {
    /// Whether this locally complete service currently satisfies network Offer
    /// endpoint readiness rules.
    #[inline]
    fn endpoint_eligible(&self) -> bool {
        self.spec.has_network_endpoints() && (!self.spec.requires_udp_ready() || self.udp_ready)
    }
}

/// Deterministic action emitted by [`NetworkOfferTracker::plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkOfferAction {
    /// Withdraw the active network Offer from `SdMachine`.
    ///
    /// Call [`NetworkOfferTracker::commit_withdraw_accepted`] only after
    /// `SdMachine::withdraw` succeeds; if it fails, the active slot stays
    /// retained as a bounded pending withdraw obligation and blocks re-offering.
    Withdraw(ServiceKey),
    /// Start a network Offer in `SdMachine` for `(key, local_offer_period)`.
    ///
    /// Call [`NetworkOfferTracker::commit_offer_accepted`] only after
    /// `SdMachine::provide` succeeds; if it fails (e.g. previous StopOffer still
    /// flushing), the next `plan` retries cleanly.
    Offer {
        key: ServiceKey,
        local_offer_period: LocalOfferPeriod,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveNetworkOffer {
    local_offer_period: LocalOfferPeriod,
    spec: NetworkOfferSpec,
}

/// Authoritative per-domain network Offer eligibility state machine.
///
/// Bounded strictly by the number of actively offered services in the domain.
#[derive(Debug, Default, Clone)]
pub struct NetworkOfferTracker {
    active: BTreeMap<ServiceKey, ActiveNetworkOffer>,
}

impl NetworkOfferTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Compute the ordered list of network Offer withdrawals and starts required
    /// to reconcile active offers against `domain_available` and `desired`.
    ///
    /// Withdrawals are always emitted before starts so an incarnation or spec
    /// change withdraws the old SD registration before announcing the new one.
    /// If the driver fails to accept a `Withdraw`, that key remains in `active`
    /// and is never offered again until `commit_withdraw_accepted` is called.
    pub fn plan(
        &self,
        domain_available: bool,
        desired: &BTreeMap<ServiceKey, DesiredNetworkOffer>,
    ) -> Vec<NetworkOfferAction> {
        let mut actions = Vec::new();
        let mut withdrawing = BTreeSet::new();

        for (key, active) in &self.active {
            let keep = domain_available
                && desired.get(key).is_some_and(|want| {
                    want.local_offer_period == active.local_offer_period
                        && want.spec == active.spec
                        && want.endpoint_eligible()
                });
            if !keep {
                withdrawing.insert(*key);
                actions.push(NetworkOfferAction::Withdraw(*key));
            }
        }

        if domain_available {
            for (key, want) in desired {
                if !want.endpoint_eligible() {
                    continue;
                }
                // Keys currently in `active` (even if just planned for Withdraw)
                // wait until `commit_withdraw_accepted` confirms the withdrawal
                // before a replacement Offer is emitted in the same or next pass.
                if !self.active.contains_key(key) || withdrawing.contains(key) {
                    actions.push(NetworkOfferAction::Offer {
                        key: *key,
                        local_offer_period: want.local_offer_period,
                    });
                }
            }
        }

        actions
    }

    /// Record that `SdMachine::withdraw(key)` succeeded.
    pub fn commit_withdraw_accepted(&mut self, key: ServiceKey) -> bool {
        self.active.remove(&key).is_some()
    }

    /// Record that `SdMachine::provide(key, ...)` succeeded.
    pub fn commit_offer_accepted(
        &mut self,
        key: ServiceKey,
        local_offer_period: LocalOfferPeriod,
        spec: NetworkOfferSpec,
    ) {
        self.active.insert(
            key,
            ActiveNetworkOffer {
                local_offer_period,
                spec,
            },
        );
    }

    /// Whether `key` currently has an accepted network Offer (including one
    /// whose withdrawal has not yet been accepted by `SdMachine`).
    #[inline]
    pub fn is_offered(&self, key: &ServiceKey) -> bool {
        self.active.contains_key(key)
    }

    /// Current `LocalOfferPeriod` of an accepted network Offer.
    #[inline]
    pub fn offered_period(&self, key: &ServiceKey) -> Option<LocalOfferPeriod> {
        self.active.get(key).map(|a| a.local_offer_period)
    }

    /// Current `NetworkOfferSpec` of an accepted network Offer.
    #[inline]
    pub fn offered_spec(&self, key: &ServiceKey) -> Option<&NetworkOfferSpec> {
        self.active.get(key).map(|a| &a.spec)
    }

    /// Iterate over currently offered service keys in canonical sorted order.
    pub fn offered_keys(&self) -> impl Iterator<Item = &ServiceKey> {
        self.active.keys()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.active.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(id: u16) -> ServiceKey {
        ServiceKey {
            service: id,
            instance: 1,
            major: 1,
        }
    }

    fn spec(udp_port: Option<u16>, tcp_port: Option<u16>, udp_event: bool) -> NetworkOfferSpec {
        let mut event_transports = BTreeMap::new();
        if udp_event {
            event_transports.insert(0x8001, (ProviderTransport::Udp, BTreeSet::from([1])));
        } else {
            event_transports.insert(0x8001, (ProviderTransport::Tcp, BTreeSet::from([1])));
        }
        NetworkOfferSpec {
            minor: 0,
            ttl_seconds: 10,
            udp_port,
            tcp_port,
            groups: BTreeSet::from([1]),
            event_transports,
            field_notifiers: BTreeSet::new(),
            multicast_groups: Vec::new(),
            offer_timing: NetworkOfferTimingSpec {
                initial_delay_min_ms: 0,
                initial_delay_max_ms: 0,
                repetition_base_ms: 0,
                repetitions: 0,
                cyclic_offer_ms: 100,
                request_response_min_ms: 0,
                request_response_max_ms: 0,
            },
        }
    }

    #[test]
    fn waits_for_udp_endpoint_readiness_without_affecting_local_offer_period() {
        let mut tracker = NetworkOfferTracker::new();
        let k = svc(0x1234);
        let s = spec(Some(30500), None, true);
        let mut desired = BTreeMap::from([(
            k,
            DesiredNetworkOffer {
                local_offer_period: LocalOfferPeriod(1),
                spec: s.clone(),
                udp_ready: false,
            },
        )]);

        // Local capability complete (LocalOfferPeriod(1)), but UDP endpoint not ready yet.
        assert!(tracker.plan(true, &desired).is_empty());
        assert!(!tracker.is_offered(&k));

        // UDP endpoint becomes ready -> Offer emitted for same LocalOfferPeriod(1).
        desired.get_mut(&k).unwrap().udp_ready = true;
        assert_eq!(
            tracker.plan(true, &desired),
            vec![NetworkOfferAction::Offer {
                key: k,
                local_offer_period: LocalOfferPeriod(1),
            }]
        );
        tracker.commit_offer_accepted(k, LocalOfferPeriod(1), s.clone());
        assert!(tracker.is_offered(&k));

        // Transient UDP drop -> Withdraw; LocalOfferPeriod(1) stays untouched.
        desired.get_mut(&k).unwrap().udp_ready = false;
        assert_eq!(
            tracker.plan(true, &desired),
            vec![NetworkOfferAction::Withdraw(k)]
        );
        assert!(tracker.commit_withdraw_accepted(k));
        assert!(!tracker.is_offered(&k));

        // UDP recovers -> re-Offer with same LocalOfferPeriod(1).
        desired.get_mut(&k).unwrap().udp_ready = true;
        assert_eq!(
            tracker.plan(true, &desired),
            vec![NetworkOfferAction::Offer {
                key: k,
                local_offer_period: LocalOfferPeriod(1),
            }]
        );
    }

    #[test]
    fn incarnation_and_relevant_spec_changes_withdraw_before_reoffer_unrelated_ignored() {
        let mut tracker = NetworkOfferTracker::new();
        let k1 = svc(0x1234);
        let k2 = svc(0x5678);
        let s1 = spec(Some(30500), None, true);
        let s2 = spec(Some(30501), None, true);
        let mut desired = BTreeMap::from([
            (
                k1,
                DesiredNetworkOffer {
                    local_offer_period: LocalOfferPeriod(1),
                    spec: s1.clone(),
                    udp_ready: true,
                },
            ),
            (
                k2,
                DesiredNetworkOffer {
                    local_offer_period: LocalOfferPeriod(2),
                    spec: s2.clone(),
                    udp_ready: true,
                },
            ),
        ]);
        for action in tracker.plan(true, &desired) {
            if let NetworkOfferAction::Offer {
                key,
                local_offer_period,
            } = action
            {
                tracker.commit_offer_accepted(key, local_offer_period, desired[&key].spec.clone());
            }
        }
        assert_eq!(tracker.len(), 2);

        // Identical snapshot -> zero churn.
        assert!(tracker.plan(true, &desired).is_empty());

        // Same key stopped and re-provided between snapshots (LocalOfferPeriod 1 -> 3).
        // k2 is untouched.
        desired.get_mut(&k1).unwrap().local_offer_period = LocalOfferPeriod(3);
        let actions = tracker.plan(true, &desired);
        assert_eq!(
            actions,
            vec![
                NetworkOfferAction::Withdraw(k1),
                NetworkOfferAction::Offer {
                    key: k1,
                    local_offer_period: LocalOfferPeriod(3),
                }
            ]
        );
        // Simulate withdraw succeeding, provide failing (e.g. StopOffer still flushing).
        assert!(tracker.commit_withdraw_accepted(k1));
        assert!(!tracker.is_offered(&k1));
        // Next plan retries ONLY Offer for k1; k2 stays untouched.
        assert_eq!(
            tracker.plan(true, &desired),
            vec![NetworkOfferAction::Offer {
                key: k1,
                local_offer_period: LocalOfferPeriod(3),
            }]
        );
        tracker.commit_offer_accepted(k1, LocalOfferPeriod(3), s1.clone());

        // Relevant config change (port) on k1 triggers Withdraw + Offer; k2 untouched.
        desired.get_mut(&k1).unwrap().spec.udp_port = Some(30599);
        let actions = tracker.plan(true, &desired);
        assert_eq!(
            actions,
            vec![
                NetworkOfferAction::Withdraw(k1),
                NetworkOfferAction::Offer {
                    key: k1,
                    local_offer_period: LocalOfferPeriod(3),
                }
            ]
        );
    }

    #[test]
    fn failed_withdraw_retains_obligation_and_domain_pause_withdraws_all() {
        let mut tracker = NetworkOfferTracker::new();
        let k = svc(0x1234);
        let s = spec(None, Some(30600), false);
        let desired = BTreeMap::from([(
            k,
            DesiredNetworkOffer {
                local_offer_period: LocalOfferPeriod(5),
                spec: s.clone(),
                udp_ready: false, // TCP-only events do not require udp_ready!
            },
        )]);
        assert_eq!(
            tracker.plan(true, &desired),
            vec![NetworkOfferAction::Offer {
                key: k,
                local_offer_period: LocalOfferPeriod(5),
            }]
        );
        tracker.commit_offer_accepted(k, LocalOfferPeriod(5), s.clone());

        // Domain paused/offline -> Withdraw emitted.
        assert_eq!(
            tracker.plan(false, &desired),
            vec![NetworkOfferAction::Withdraw(k)]
        );
        // Driver withdraw failed -> not committed -> still offered -> retried next pass!
        assert!(tracker.is_offered(&k));
        assert_eq!(
            tracker.plan(false, &desired),
            vec![NetworkOfferAction::Withdraw(k)]
        );
        // Withdraw succeeds -> reclaimed.
        assert!(tracker.commit_withdraw_accepted(k));
        assert!(tracker.is_empty());

        // Domain resumes -> re-offered.
        assert_eq!(
            tracker.plan(true, &desired),
            vec![NetworkOfferAction::Offer {
                key: k,
                local_offer_period: LocalOfferPeriod(5),
            }]
        );
    }
}
