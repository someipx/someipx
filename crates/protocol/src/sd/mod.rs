//! Deterministic SOME/IP-SD state machine (AUTOSAR Foundation R24-11).
//!
//! All peers, unicast/multicast Session IDs, Offers, Finds, subscriptions,
//! leases, retries, outbound coalescing, ACK revalidation, and shutdown
//! obligations live here with explicit [`MonoTime`] and [`DelaySampler`] inputs.
//! Network sockets, readiness polling, OS clock/RNG, and logging stay in drivers.

pub mod options;
pub mod timing;

mod inbound;
mod inbound_subscribe;
mod inspect;
mod lifecycle;
mod timers;
mod transmit;
mod types;

pub use options::{client_delivery, entry_options, resolve_sender, scope_endpoint};
pub use timing::{
    DelaySampler, FindTiming, FixedDelaySampler, Lease, MAX_DELAY_MS, OfferConfig, OfferScheduler,
    OfferTiming, OfferTrigger, validate_delay_range,
};
pub use types::{
    DATAGRAM_REPLY_BYTES, DATAGRAM_REPLY_ENTRIES, DecodedSdMessage, MAX_ACK_REPLY_BYTES,
    OfferRequirements, OfferedGroupSpec, ProviderRegistrationInfo, ProviderSubscriptionDeps,
    REPLY_BYTES_CAPACITY, REPLY_ENTRIES_CAPACITY, RemoteLoss, RemoteService, ReplyUsage,
    SdDatagram, SdDiagnostic, SdError, SdEvent, SdInspection, SdStatus, SdSubscriptionAttemptState,
    SubscribeNackReason, SubscriptionRejection, SubscriptionState, TransmitAttempt, TransmitCommit,
    TransmitErrorKind, TransmitOutcome,
};

use crate::id::{AssociationGeneration, AssociationKey, ProviderRegistration, ServiceKey};
use crate::time::{MonoDuration, MonoTime};
use someipx_wire::Error as WireError;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
#[cfg(test)]
pub(in crate::sd) use types::{Delayed, PendingPacket, SentTimer, SubscriptionClose};
use types::{
    FindIdentity, FindSchedule, MAX_DIAGNOSTICS, Offered, ProviderSubscription, SendSession,
    StaticSubscriberBinding, WantedSubscription,
};

/// Pure deterministic SOME/IP-SD state machine.
///
/// One instance corresponds to one network domain/VLAN binding. All collections
/// affecting packet emission or event order use deterministic ordering (`BTreeMap`,
/// `BTreeSet`, `VecDeque`).
pub struct SdMachine {
    local: SocketAddr,
    target: SocketAddr,
    interface_index: u32,
    outbound: VecDeque<types::PendingPacket>,
    peers: BTreeMap<SocketAddr, types::Peer>,
    multicast_session: SendSession,
    peer_capacity_drops: u64,
    send_errors: u64,
    offered: BTreeMap<ServiceKey, Offered>,
    next_offer_generation: u64,
    remote: BTreeMap<ServiceKey, RemoteService>,
    remote_losses: BTreeMap<ServiceKey, RemoteLoss>,
    wanted: BTreeMap<(ServiceKey, u16), WantedSubscription>,
    next_wanted_generation: u64,
    provided: BTreeMap<(ServiceKey, u16, SocketAddr, u8), ProviderSubscription>,
    provider_subscription_revision: u64,
    next_provider_registration: Option<u64>,
    static_subscribers: BTreeMap<(ServiceKey, u16, SocketAddr), StaticSubscriberBinding>,
    finds: Vec<FindIdentity>,
    find_schedule: BTreeMap<FindIdentity, FindSchedule>,
    active_find_generation: BTreeMap<FindIdentity, u64>,
    next_find_generation: u64,
    find_timing: Option<FindTiming>,
    events: VecDeque<SdEvent>,
    diagnostics: VecDeque<SdDiagnostic>,
    max_objects: usize,
    retry_delay_ms: u64,
    retry_max: u32,
    subscription_response_range: (u64, u64),
    allowed_subscriber_addresses: BTreeSet<IpAddr>,
    reply_to_find_without_unicast_flag: bool,
    delayed: VecDeque<(MonoTime, types::Delayed)>,
    next_transmit_id: u64,
    offer_requirements: BTreeMap<ServiceKey, OfferRequirements>,
    offered_group_specs: BTreeMap<(ServiceKey, u16), OfferedGroupSpec>,
    service_udp_ready: BTreeMap<ServiceKey, bool>,
    active_associations: BTreeMap<AssociationKey, AssociationGeneration>,
}

impl SdMachine {
    pub fn new(
        local: SocketAddr,
        target: SocketAddr,
        interface_index: u32,
        max_objects: usize,
    ) -> Result<Self, SdError> {
        if max_objects == 0
            || local.ip().is_unspecified()
            || local.ip().is_multicast()
            || local.port() == 0
            || local.is_ipv4() != target.is_ipv4()
        {
            return Err(WireError::Configuration.into());
        }
        Ok(Self {
            local,
            target,
            interface_index,
            outbound: VecDeque::new(),
            peers: BTreeMap::new(),
            multicast_session: SendSession::default(),
            peer_capacity_drops: 0,
            send_errors: 0,
            offered: BTreeMap::new(),
            next_offer_generation: 1,
            remote: BTreeMap::new(),
            remote_losses: BTreeMap::new(),
            wanted: BTreeMap::new(),
            next_wanted_generation: 1,
            provided: BTreeMap::new(),
            provider_subscription_revision: 0,
            next_provider_registration: Some(1),
            static_subscribers: BTreeMap::new(),
            finds: Vec::new(),
            find_schedule: BTreeMap::new(),
            active_find_generation: BTreeMap::new(),
            next_find_generation: 1,
            find_timing: None,
            events: VecDeque::new(),
            diagnostics: VecDeque::new(),
            max_objects,
            retry_delay_ms: 500,
            retry_max: 3,
            subscription_response_range: (0, 0),
            allowed_subscriber_addresses: BTreeSet::new(),
            reply_to_find_without_unicast_flag: true,
            delayed: VecDeque::new(),
            next_transmit_id: 1,
            offer_requirements: BTreeMap::new(),
            offered_group_specs: BTreeMap::new(),
            service_udp_ready: BTreeMap::new(),
            active_associations: BTreeMap::new(),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn target_addr(&self) -> SocketAddr {
        self.target
    }

    pub fn interface_index(&self) -> u32 {
        self.interface_index
    }

    fn record_diagnostic(&mut self, diagnostic: SdDiagnostic) {
        if self.diagnostics.len() >= MAX_DIAGNOSTICS {
            self.diagnostics.pop_front();
        }
        self.diagnostics.push_back(diagnostic);
    }

    pub fn drain_diagnostics(&mut self) -> Vec<SdDiagnostic> {
        self.diagnostics.drain(..).collect()
    }

    /// Trusted deployment alternatives to the IP source of a Subscribe datagram.
    pub fn set_allowed_subscriber_addresses(&mut self, addresses: BTreeSet<IpAddr>) {
        self.allowed_subscriber_addresses = addresses;
    }

    /// Explicit interoperability behavior for Find only; other U=0 Entries
    /// retain R24-11 rejection, including subscriptions and Offers.
    pub fn set_find_without_unicast_flag_reply(&mut self, enabled: bool) {
        self.reply_to_find_without_unicast_flag = enabled;
    }

    pub fn configure_retry(&mut self, delay_ms: u64, max: u32) -> Result<(), SdError> {
        if delay_ms == 0 {
            return Err(WireError::Configuration.into());
        }
        self.retry_delay_ms = delay_ms;
        self.retry_max = max;
        Ok(())
    }

    pub fn configure_subscription_response_delay(
        &mut self,
        min_ms: u64,
        max_ms: u64,
    ) -> Result<(), SdError> {
        validate_delay_range(min_ms, max_ms)?;
        self.subscription_response_range = (min_ms, max_ms);
        Ok(())
    }

    /// Declare or clear explicit Offer endpoint transport requirements for `key`.
    pub fn set_offer_requirements(&mut self, key: ServiceKey, req: Option<OfferRequirements>) {
        match req {
            Some(req) => {
                self.offer_requirements.insert(key, req);
            }
            None => {
                self.offer_requirements.remove(&key);
            }
        }
    }

    pub fn sync_offer_requirements(
        &mut self,
        requirements: BTreeMap<ServiceKey, OfferRequirements>,
    ) {
        self.offer_requirements = requirements;
    }

    /// Declare per-group required provider transports for an offered service.
    pub fn set_offered_group_specs(
        &mut self,
        key: ServiceKey,
        specs: BTreeMap<u16, OfferedGroupSpec>,
    ) {
        self.offered_group_specs.retain(|(svc, _), _| *svc != key);
        for (group, spec) in specs {
            self.offered_group_specs.insert((key, group), spec);
        }
    }

    /// Replace the full per-group provider transport specification snapshot for
    /// all configured offered services in this domain, pruning detached entries.
    pub fn sync_offered_group_specs(
        &mut self,
        specs: BTreeMap<(ServiceKey, u16), OfferedGroupSpec>,
    ) {
        self.offered_group_specs = specs;
    }

    /// Explicitly update whether `key`'s provider UDP notification sender is ready.
    pub fn set_service_udp_ready(&mut self, key: ServiceKey, ready: bool) {
        let was_ready = self.service_udp_ready.get(&key).copied().unwrap_or(false);
        if ready || self.offered.contains_key(&key) {
            self.service_udp_ready.insert(key, ready);
        } else {
            self.service_udp_ready.remove(&key);
        }
        if was_ready && !ready {
            let mut revoked = false;
            for sub in self.provided.values_mut() {
                if sub.registration.key == key && sub.requires_udp_ready && sub.live {
                    sub.live = false;
                    revoked = true;
                }
            }
            if revoked {
                self.provider_subscription_revision =
                    self.provider_subscription_revision.wrapping_add(1);
            }
        }
    }

    /// Replace the full UDP sender readiness snapshot for currently offered
    /// services, pruning withdrawn services and revoking affected subscriptions.
    pub fn sync_service_udp_ready(&mut self, ready: BTreeMap<ServiceKey, bool>) {
        self.service_udp_ready = ready;
        let mut revoked = false;
        for sub in self.provided.values_mut() {
            if sub.live
                && sub.requires_udp_ready
                && !self
                    .service_udp_ready
                    .get(&sub.registration.key)
                    .copied()
                    .unwrap_or(false)
            {
                sub.live = false;
                revoked = true;
            }
        }
        if revoked {
            self.provider_subscription_revision =
                self.provider_subscription_revision.wrapping_add(1);
        }
    }

    /// Explicitly update one connection-oriented provider transport association's generation.
    pub fn set_provider_association(
        &mut self,
        key: AssociationKey,
        generation: Option<AssociationGeneration>,
    ) {
        let prev = match generation {
            Some(assoc_gen) => self.active_associations.insert(key, assoc_gen),
            None => self.active_associations.remove(&key),
        };
        if prev != generation {
            let mut revoked = false;
            for sub in self.provided.values_mut() {
                if sub.live
                    && sub
                        .required_associations
                        .iter()
                        .any(|(k, expected)| *k == key && Some(*expected) != generation)
                {
                    sub.live = false;
                    revoked = true;
                }
            }
            if revoked {
                self.provider_subscription_revision =
                    self.provider_subscription_revision.wrapping_add(1);
            }
        }
    }

    /// Replace the full set of currently ready provider transport associations.
    pub fn sync_provider_associations(
        &mut self,
        active: BTreeMap<AssociationKey, AssociationGeneration>,
    ) {
        if self.active_associations == active {
            return;
        }
        self.active_associations = active;
        let mut revoked = false;
        for sub in self.provided.values_mut() {
            if sub.live
                && !sub
                    .required_associations
                    .iter()
                    .all(|(k, expected)| self.active_associations.get(k) == Some(expected))
            {
                sub.live = false;
                revoked = true;
            }
        }
        if revoked {
            self.provider_subscription_revision =
                self.provider_subscription_revision.wrapping_add(1);
        }
    }

    /// Explicitly update whether a consumer-side wanted subscription's local
    /// transport associations and interest period are currently ready to accept ACKs.
    pub fn set_wanted_readiness(&mut self, key: ServiceKey, group: u16, ready: bool) {
        if let Some(wanted) = self.wanted.get_mut(&(key, group)) {
            wanted.local_ready = ready;
        }
    }

    /// Report an asynchronous target write failure for exactly this provider registration.
    ///
    /// Returns `true` if the registration matched and was transitioned to inactive.
    pub fn fail_provider_registration(&mut self, registration: ProviderRegistration) -> bool {
        if let Some(sub) = self.provided.get_mut(&registration.identity())
            && sub.registration == registration
            && sub.live
        {
            sub.live = false;
            self.provider_subscription_revision =
                self.provider_subscription_revision.wrapping_add(1);
            true
        } else {
            false
        }
    }

    fn deferred_events(&self) -> usize {
        self.outbound
            .iter()
            .map(|packet| packet.after_send.len())
            .sum()
    }

    fn emit(&mut self, event: SdEvent) -> Result<(), SdError> {
        if self.events.len() + self.deferred_events() >= self.max_objects {
            return Err(SdError::ResourceExhausted);
        }
        self.events.push_back(event);
        Ok(())
    }

    // PRS_SOMEIPSD_00464: publish initial-value work only after its ACK's
    // actual datagram send completes. Events and deferred work share one cap.
    fn emit_after_send(&mut self, target: SocketAddr, event: SdEvent) -> Result<(), SdError> {
        if self.events.len() + self.deferred_events() >= self.max_objects {
            return Err(SdError::ResourceExhausted);
        }
        if let Some(packet) = self
            .outbound
            .iter_mut()
            .rev()
            .find(|packet| packet.target == target)
        {
            packet.after_send.push(event);
            Ok(())
        } else {
            self.emit(event)
        }
    }

    fn check_multicast_policy(&self) -> Result<(), SdError> {
        if !self.target.ip().is_multicast()
            || self.target.is_ipv4() != self.local.is_ipv4()
            || self.target.port() == 0
        {
            return Err(WireError::Configuration.into());
        }
        Ok(())
    }

    fn defer(
        &mut self,
        now: MonoTime,
        action: types::Delayed,
        sampler: &mut impl DelaySampler,
    ) -> Result<MonoDuration, SdError> {
        if self.delayed.len() >= self.max_objects {
            return Err(SdError::ResourceExhausted);
        }
        let range = match &action {
            types::Delayed::Offer(key, _, _, _) => {
                self.offered
                    .get(key)
                    .ok_or(WireError::Configuration)?
                    .response_range
            }
            types::Delayed::Subscribe(..) => self.subscription_response_range,
        };
        let delay = timing::sample_delay(range.0, range.1, sampler)?;
        self.delayed.push_back((now.saturating_add(delay), action));
        Ok(delay)
    }
}

#[cfg(test)]
#[path = "../internal_tests/sd_conformance/mod.rs"]
mod conformance_tests;
#[cfg(test)]
#[path = "../internal_tests/sd_tests/mod.rs"]
mod tests;
