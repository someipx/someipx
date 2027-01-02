//! Real-socket SOME/IP-SD driver wrapping [`someipx_protocol::sd::SdMachine`].
//!
//! Owns the UDP socket(s), OS monotonic clock mapping, OS random delay sampler,
//! `tokio::io::unix::AsyncFd` readiness waiting, driver-side provider
//! notification validity handles, and rate-limited structured logging.
//! All SOME/IP-SD protocol state lives in `someipx-protocol`.

mod diagnostics;
mod poll;

use crate::Error;
use crate::datagram::{Datagram, DatagramSocket};
use someipx_protocol::id::{
    AssociationGeneration, AssociationKey, ProviderRegistration, ServiceKey,
};
use someipx_protocol::sd::{
    DecodedSdMessage, DelaySampler, FindTiming, Lease, OfferConfig, OfferRequirements,
    OfferedGroupSpec, RemoteService, SdError, SdEvent, SdMachine, SdStatus, validate_delay_range,
};
use someipx_protocol::time::{MonoDuration, MonoTime};
use someipx_wire::sd::OptionValue;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::io;
#[cfg(any(unix, test))]
use std::net::UdpSocket;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// OS random delay sampler for SOME/IP-SD timers (`getrandom`).
///
/// Separate from identity/security CSPRNGs; used only for SD timing jitter.
#[derive(Default)]
pub struct OsDelaySampler;

impl DelaySampler for OsDelaySampler {
    fn sample_delay_ms(&mut self, min_ms: u64, max_ms: u64) -> Result<u64, SdError> {
        validate_delay_range(min_ms, max_ms)?;
        let span = max_ms - min_ms;
        if span == 0 {
            return Ok(min_ms);
        }
        let width = span + 1;
        let limit = u64::MAX - (u64::MAX % width);
        let mut bytes = [0u8; 8];
        loop {
            getrandom::fill(&mut bytes).map_err(|_| SdError::SamplerFailed)?;
            let value = u64::from_ne_bytes(bytes);
            if value < limit {
                return Ok(min_ms + (value % width));
            }
        }
    }
}

/// Sample one uniform delay in `[min_ms, max_ms]` using OS randomness.
pub fn random_delay(min_ms: u64, max_ms: u64) -> Result<u64, Error> {
    let mut sampler = OsDelaySampler;
    sampler.sample_delay_ms(min_ms, max_ms).map_err(Error::from)
}

/// Low-level UDP socket abstraction used by [`DiscoveryDriver`].
///
/// Implemented by [`DatagramSocket`] in production and wrapped by test-only
/// fault-injecting sockets in driver unit tests.
pub trait SdSocket {
    fn local_addr(&self) -> SocketAddr;
    fn interface_index(&self) -> u32;
    fn send_to(&self, bytes: &[u8], target: SocketAddr) -> Result<(), Error>;
    fn recv(&self, timeout: Duration) -> Result<Datagram, Error>;
    fn try_recv(&self) -> Result<Datagram, Error>;
    #[cfg(any(unix, test))]
    fn nonblocking_descriptors(&self) -> Result<(UdpSocket, Option<UdpSocket>), Error>;
}

impl SdSocket for DatagramSocket {
    fn local_addr(&self) -> SocketAddr {
        DatagramSocket::local_addr(self)
    }

    fn interface_index(&self) -> u32 {
        DatagramSocket::interface_index(self)
    }

    fn send_to(&self, bytes: &[u8], target: SocketAddr) -> Result<(), Error> {
        DatagramSocket::send_to(self, bytes, target)
    }

    fn recv(&self, timeout: Duration) -> Result<Datagram, Error> {
        DatagramSocket::recv(self, timeout)
    }

    fn try_recv(&self) -> Result<Datagram, Error> {
        DatagramSocket::try_recv(self)
    }

    #[cfg(any(unix, test))]
    fn nonblocking_descriptors(&self) -> Result<(UdpSocket, Option<UdpSocket>), Error> {
        DatagramSocket::nonblocking_descriptors(self)
    }
}

/// Synchronous state-sync hooks invoked by [`DiscoveryDriver`] at exact
/// protocol boundaries (before preparing outbound transmits and before applying
/// decoded inbound messages), keeping [`SdMachine`] closure-free.
pub trait DriverSync {
    fn sync_before_transmit(&mut self, _machine: &mut SdMachine) {}
    fn sync_before_apply(&mut self, _machine: &mut SdMachine, _message: &DecodedSdMessage) {}
}

/// Default no-op [`DriverSync`] for standalone callers.
pub struct NoopSync;
impl DriverSync for NoopSync {}

/// Driver-side live validity handle for one accepted provider subscription.
///
/// Shared by queued notification sends on the single-threaded domain worker.
/// Follows TTL renewals in place and immediately becomes invalid on StopSubscribe,
/// TTL expiry, peer reboot, association loss, provider withdrawal, send failure,
/// or [`DiscoveryDriver`] drop.
#[derive(Clone)]
pub struct SubscriptionValidity(Rc<RegistrationValidity>);

struct RegistrationValidity {
    registration: ProviderRegistration,
    origin: Instant,
    lease: Cell<Lease>,
    live: Cell<bool>,
    failed_queue: Rc<RefCell<Vec<ProviderRegistration>>>,
}

impl SubscriptionValidity {
    pub fn is_valid(&self) -> bool {
        self.0.live.get() && self.0.lease.get().valid(mono_since(self.0.origin))
    }

    /// Revoke only this exact registration after an asynchronous notification
    /// delivery failure without affecting any later replacement or peer.
    pub fn fail(&self) {
        if self.0.live.replace(false) {
            self.0.failed_queue.borrow_mut().push(self.0.registration);
        }
    }
}

#[cfg(unix)]
pub(super) struct AsyncReadiness {
    pub(super) unicast: tokio::io::unix::AsyncFd<UdpSocket>,
    pub(super) multicast: Option<tokio::io::unix::AsyncFd<UdpSocket>>,
}

/// Real-socket SOME/IP-SD driver.
pub struct DiscoveryDriver<S: SdSocket = DatagramSocket> {
    pub(super) socket: S,
    pub(super) machine: SdMachine,
    origin: Instant,
    pub(super) sampler: OsDelaySampler,
    pub(super) domain: String,
    pub(super) nonblocking: bool,
    pub(super) has_more_inbound: bool,
    #[cfg(unix)]
    pub(super) readiness: Option<AsyncReadiness>,
    live_handles: RefCell<BTreeMap<ProviderRegistration, Rc<RegistrationValidity>>>,
    failed_queue: Rc<RefCell<Vec<ProviderRegistration>>>,
    synced_revision: u64,
}

impl<S: SdSocket> Drop for DiscoveryDriver<S> {
    fn drop(&mut self) {
        for handle in self.live_handles.borrow().values() {
            handle.live.set(false);
        }
    }
}

pub(super) fn mono_since(origin: Instant) -> MonoTime {
    let micros = origin.elapsed().as_micros().min(u64::MAX as u128) as u64;
    MonoTime::from_micros(micros)
}

pub(super) fn duration_to_mono(duration: Duration) -> MonoDuration {
    let micros = duration.as_micros().min(u64::MAX as u128) as u64;
    MonoDuration::from_micros(micros)
}

pub(super) fn mono_to_duration(duration: MonoDuration) -> Duration {
    Duration::from_micros(duration.as_micros())
}

impl DiscoveryDriver<DatagramSocket> {
    pub fn bind(local: SocketAddr, target: SocketAddr, max_objects: usize) -> Result<Self, Error> {
        let group = target.ip().is_multicast().then_some(target.ip());
        let socket = DatagramSocket::bind(local, group)?;
        Self::with_datagram(socket, target, max_objects)
    }

    pub fn with_datagram(
        socket: DatagramSocket,
        target: SocketAddr,
        max_objects: usize,
    ) -> Result<Self, Error> {
        Self::with_socket(socket, target, max_objects)
    }
}

impl<S: SdSocket> DiscoveryDriver<S> {
    pub fn with_socket(socket: S, target: SocketAddr, max_objects: usize) -> Result<Self, Error> {
        let local = socket.local_addr();
        let interface_index = socket.interface_index();
        let machine = SdMachine::new(local, target, interface_index, max_objects)?;
        Ok(Self {
            socket,
            machine,
            origin: Instant::now(),
            sampler: OsDelaySampler,
            domain: String::new(),
            nonblocking: false,
            has_more_inbound: false,
            #[cfg(unix)]
            readiness: None,
            live_handles: RefCell::new(BTreeMap::new()),
            failed_queue: Rc::new(RefCell::new(Vec::new())),
            synced_revision: 0,
        })
    }

    pub(super) fn now(&self) -> MonoTime {
        mono_since(self.origin)
    }

    pub fn set_domain(&mut self, domain: String) {
        self.domain = domain;
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr()
    }

    pub fn machine(&self) -> &SdMachine {
        &self.machine
    }

    pub fn machine_mut(&mut self) -> &mut SdMachine {
        self.drain_failed_handles();
        &mut self.machine
    }

    pub fn status(&self) -> SdStatus {
        self.machine.status()
    }

    pub fn set_allowed_subscriber_addresses(&mut self, addresses: BTreeSet<IpAddr>) {
        self.machine.set_allowed_subscriber_addresses(addresses);
    }

    pub fn set_find_without_unicast_flag_reply(&mut self, enabled: bool) {
        self.machine.set_find_without_unicast_flag_reply(enabled);
    }

    pub fn configure_retry(&mut self, delay_ms: u64, max: u32) -> Result<(), Error> {
        self.machine.configure_retry(delay_ms, max)?;
        Ok(())
    }

    pub fn configure_subscription_response_delay(
        &mut self,
        min_ms: u64,
        max_ms: u64,
    ) -> Result<(), Error> {
        self.machine
            .configure_subscription_response_delay(min_ms, max_ms)?;
        Ok(())
    }

    pub fn configure_find(&mut self, timing: Option<FindTiming>) -> Result<(), Error> {
        let now = self.now();
        self.machine
            .configure_find(timing, now, &mut self.sampler)?;
        Ok(())
    }

    pub fn sync_offer_requirements(
        &mut self,
        requirements: BTreeMap<ServiceKey, OfferRequirements>,
    ) {
        self.machine.sync_offer_requirements(requirements);
    }

    pub fn set_offered_group_specs(
        &mut self,
        key: ServiceKey,
        specs: BTreeMap<u16, OfferedGroupSpec>,
    ) {
        self.machine.set_offered_group_specs(key, specs);
    }

    pub fn sync_offered_group_specs(
        &mut self,
        specs: BTreeMap<(ServiceKey, u16), OfferedGroupSpec>,
    ) {
        self.machine.sync_offered_group_specs(specs);
    }

    pub fn set_service_udp_ready(&mut self, key: ServiceKey, ready: bool) {
        self.drain_failed_handles();
        self.machine.set_service_udp_ready(key, ready);
        self.sync_handles();
    }

    pub fn sync_service_udp_ready(&mut self, ready: BTreeMap<ServiceKey, bool>) {
        self.drain_failed_handles();
        self.machine.sync_service_udp_ready(ready);
        self.sync_handles();
    }

    pub fn provider_subscription_deps(
        &self,
        registration: ProviderRegistration,
    ) -> Option<someipx_protocol::sd::ProviderSubscriptionDeps> {
        self.machine
            .provider_subscription_deps(self.now(), registration)
    }

    pub fn sync_provider_associations(
        &mut self,
        associations: BTreeMap<AssociationKey, AssociationGeneration>,
    ) {
        self.drain_failed_handles();
        self.machine.sync_provider_associations(associations);
        self.sync_handles();
    }

    pub fn set_wanted_readiness(&mut self, key: ServiceKey, group: u16, ready: bool) {
        self.machine.set_wanted_readiness(key, group, ready);
    }

    pub fn enable_async(&mut self) -> Result<(), Error> {
        self.nonblocking = true;
        #[cfg(unix)]
        if self.readiness.is_none() {
            let (unicast, multicast) = self.socket.nonblocking_descriptors()?;
            let unicast = tokio::io::unix::AsyncFd::new(unicast)?;
            let multicast = multicast.map(tokio::io::unix::AsyncFd::new).transpose()?;
            self.readiness = Some(AsyncReadiness { unicast, multicast });
        }
        Ok(())
    }

    pub(super) fn drain_failed_handles(&mut self) {
        let failed: Vec<_> = self.failed_queue.borrow_mut().drain(..).collect();
        for reg in failed {
            self.machine.fail_provider_registration(reg);
        }
    }

    pub(super) fn sync_handles(&mut self) {
        self.drain_failed_handles();
        let rev = self.machine.provider_subscription_revision();
        if rev == self.synced_revision {
            return;
        }
        let now = self.now();
        let mut handles = self.live_handles.borrow_mut();
        handles.retain(|reg, handle| {
            if !handle.live.get() {
                return false;
            }
            if let Some(info) = self.machine.provider_subscription_info(now, *reg) {
                handle.lease.set(info.lease);
                true
            } else {
                handle.live.set(false);
                false
            }
        });
        self.synced_revision = rev;
    }

    fn is_locally_failed(&self, registration: ProviderRegistration) -> bool {
        self.live_handles
            .borrow()
            .get(&registration)
            .is_some_and(|handle| !handle.live.get())
            || self.failed_queue.borrow().contains(&registration)
    }

    pub fn provider_subscription_active(&self, registration: ProviderRegistration) -> bool {
        !self.is_locally_failed(registration)
            && self
                .machine
                .provider_subscription_active(self.now(), registration)
    }

    pub fn provider_subscription_validity(
        &self,
        registration: ProviderRegistration,
    ) -> Option<SubscriptionValidity> {
        if self.is_locally_failed(registration) {
            return None;
        }
        let now = self.now();
        let info = self.machine.provider_subscription_info(now, registration)?;
        let mut handles = self.live_handles.borrow_mut();
        let handle = handles
            .entry(registration)
            .and_modify(|existing| existing.lease.set(info.lease))
            .or_insert_with(|| {
                Rc::new(RegistrationValidity {
                    registration,
                    origin: self.origin,
                    lease: Cell::new(info.lease),
                    live: Cell::new(true),
                    failed_queue: Rc::clone(&self.failed_queue),
                })
            });
        Some(SubscriptionValidity(Rc::clone(handle)))
    }

    pub fn retry_initial_value(&mut self, registration: ProviderRegistration) {
        self.drain_failed_handles();
        self.machine.retry_initial_value(self.now(), registration);
    }

    pub fn has_multicast_group(&self, key: ServiceKey) -> bool {
        self.machine.has_multicast_group(key)
    }

    pub fn subscribers(
        &self,
        key: ServiceKey,
        group: u16,
    ) -> Vec<(ProviderRegistration, Vec<OptionValue>)> {
        self.machine
            .subscribers(self.now(), key, group)
            .into_iter()
            .filter(|(reg, _)| !self.is_locally_failed(*reg))
            .collect()
    }

    pub fn configure_static_subscribers(
        &mut self,
        bindings: impl IntoIterator<Item = (ServiceKey, u16, SocketAddr, u64)>,
    ) {
        self.drain_failed_handles();
        self.machine
            .configure_static_subscribers(self.now(), bindings);
    }

    pub fn static_subscriber_active(&self, key: ServiceKey, group: u16, peer: SocketAddr) -> bool {
        self.machine.static_subscriber_active(key, group, peer)
    }

    pub fn remote_service(&self, key: ServiceKey) -> Option<&RemoteService> {
        self.machine.remote_service(self.now(), key)
    }

    pub fn has_subscription(&self, key: ServiceKey, group: u16) -> bool {
        self.machine.has_subscription(key, group)
    }

    pub fn is_unsubscribing(&self, key: ServiceKey, group: u16) -> bool {
        self.machine.is_unsubscribing(key, group)
    }

    pub fn subscription_attempt_state(
        &self,
        key: ServiceKey,
        group: u16,
        generation: someipx_protocol::id::SdSubscriptionGeneration,
    ) -> Option<someipx_protocol::sd::SdSubscriptionAttemptState> {
        self.machine
            .subscription_attempt_state(key, group, generation)
    }

    pub fn next_event(&mut self) -> Option<SdEvent> {
        self.machine.next_event()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn provide(
        &mut self,
        key: ServiceKey,
        minor: u32,
        ttl: u32,
        endpoints: Vec<OptionValue>,
        groups: Vec<u16>,
        config: OfferConfig,
    ) -> Result<(), Error> {
        self.drain_failed_handles();
        let now = self.now();
        self.machine
            .provide(now, key, minor, ttl, endpoints, groups, config)?;
        self.sync_handles();
        Ok(())
    }

    pub fn set_multicast(
        &mut self,
        key: ServiceKey,
        group: u16,
        endpoint: SocketAddr,
        threshold: u32,
    ) -> Result<(), Error> {
        self.machine
            .set_multicast(key, group, endpoint, threshold)?;
        Ok(())
    }

    pub fn update_groups(&mut self, key: ServiceKey, groups: Vec<u16>) {
        self.machine.update_groups(key, groups);
    }

    pub fn withdraw(&mut self, key: ServiceKey) -> Result<(), Error> {
        self.drain_failed_handles();
        let res = self.machine.withdraw(key).map_err(Error::from);
        self.sync_handles();
        res?;
        if !self.nonblocking {
            self.flush_outbound_with(&mut NoopSync)?;
        }
        self.emit_diagnostics();
        Ok(())
    }

    pub fn find(
        &mut self,
        service: u16,
        instance: u16,
        major: u8,
        minor: u32,
    ) -> Result<(), Error> {
        let now = self.now();
        self.machine
            .find(now, service, instance, major, minor, &mut self.sampler)?;
        Ok(())
    }

    pub fn forget_query(&mut self, query: (u16, u16, u8, u32)) {
        self.machine.forget_query(query);
    }

    pub fn release_service(&mut self, key: ServiceKey) -> Result<(), Error> {
        let now = self.now();
        self.machine.release_service(now, key, &mut self.sampler)?;
        if !self.nonblocking {
            self.flush_outbound_with(&mut NoopSync)?;
        }
        self.emit_diagnostics();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn subscribe(
        &mut self,
        key: ServiceKey,
        group: u16,
        counter: u8,
        ttl: u32,
        endpoints: Vec<OptionValue>,
        allow_multicast: bool,
    ) -> Result<someipx_protocol::id::SdSubscriptionGeneration, Error> {
        let now = self.now();
        let generation = self.machine.subscribe(
            now,
            key,
            group,
            counter,
            ttl,
            endpoints,
            allow_multicast,
            &mut self.sampler,
        )?;
        if !self.nonblocking {
            self.flush_outbound_with(&mut NoopSync)?;
        }
        self.emit_diagnostics();
        Ok(generation)
    }

    pub fn request_initial_value(&mut self, key: ServiceKey, group: u16) -> Result<(), Error> {
        let now = self.now();
        self.machine.request_initial_value(now, key, group)?;
        if !self.nonblocking {
            self.flush_outbound_with(&mut NoopSync)?;
        }
        self.emit_diagnostics();
        Ok(())
    }

    pub fn unsubscribe(&mut self, key: ServiceKey, group: u16) -> Result<(), Error> {
        let now = self.now();
        self.machine.unsubscribe(now, key, group)?;
        if !self.nonblocking {
            self.flush_outbound_with(&mut NoopSync)?;
        }
        self.emit_diagnostics();
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/support/sd_peer.rs"]
mod test_peer;

#[cfg(test)]
#[path = "../internal_tests/discovery_driver_tests/mod.rs"]
mod driver_tests;

#[cfg(all(test, unix))]
#[path = "../internal_tests/discovery_dual_descriptor_tests.rs"]
mod dual_descriptor_tests;
