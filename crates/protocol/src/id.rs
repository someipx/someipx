//! Protocol identities, operation identifiers, and monotonic generations.

use std::net::SocketAddr;

/// Network-level SOME/IP service instance identity within a single domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceKey {
    pub service: u16,
    pub instance: u16,
    pub major: u8,
}

/// Domain-scoped SOME/IP service instance identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DomainServiceKey {
    pub domain: String,
    pub service: ServiceKey,
}

impl DomainServiceKey {
    #[inline]
    pub fn new(domain: impl Into<String>, service: u16, instance: u16, major: u8) -> Self {
        Self {
            domain: domain.into(),
            service: ServiceKey {
                service,
                instance,
                major,
            },
        }
    }
}

/// Application or internal proxy session identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

impl SessionId {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Control-plane registration or token handle identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HandleId(pub u64);

impl HandleId {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// One provider session's continuous Provide cycle for a service instance.
///
/// Ends when that provider withdraws its last active Provide declaration for
/// the service or disconnects. Distinct from [`LocalOfferPeriod`] and
/// [`ServiceIncarnation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProvidePeriod(pub u64);

impl ProvidePeriod {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// One continuous complete local Offer cycle for a service instance.
///
/// Begins when all declared required methods, fields, and initial values are
/// present on alive local providers; ends when any required capability is lost.
/// Unaffected by remote proxy membership, subsequent value updates of already
/// initialized fields, or temporary domain offline/pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalOfferPeriod(pub u64);

impl LocalOfferPeriod {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Service-instance incarnation bound into consumer service access tokens.
///
/// Survives cooperative member changes while at least one provider remains and
/// survives temporary domain offline/pause; ends on last provider withdrawal
/// while online or on remote discovery loss while online and not locally offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceIncarnation(pub u64);

impl ServiceIncarnation {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// One continuous domain-local usage cycle for a remote service instance.
///
/// Covers live local `Use` / `Subscribe` registrations as well as still-live
/// in-flight remote proxy calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RemoteInterestPeriod(pub u64);

impl RemoteInterestPeriod {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// One continuous local subscription lifecycle for a remote service.
///
/// Ends immediately when the last local subscriber leaves, even when `Use`
/// references or remote calls keep [`RemoteInterestPeriod`] alive, so an
/// immediate resubscription never inherits a retired SD registration, stale
/// ACK, or stale Field cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SubscriptionPeriod(pub u64);

impl SubscriptionPeriod {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// One continuous local demand period for a shared physical Eventgroup on a
/// remote service instance.
///
/// Created strictly when local demand for `(service, group)` transitions
/// `0 -> >0` across all consumers and transports, and ended strictly when that
/// demand reaches `0`. Adding or removing events/consumers while demand stays
/// non-zero NEVER changes this period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EventgroupDemandPeriod(pub u64);

impl EventgroupDemandPeriod {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Monotonic generation of one consumer-side SD `WantedSubscription` slot.
///
/// Correlates [`crate::sd::SdEvent::Subscription`] and
/// [`crate::sd::SdEvent::MulticastEndpoint`] completions with the exact SD
/// subscription slot that produced them so late `Closed`/ACK/NACK events
/// from a retired demand period never affect a replacement subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SdSubscriptionGeneration(pub u64);

impl SdSubscriptionGeneration {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Monotonic attempt counter within one [`SdSubscriptionGeneration`].
///
/// Advances strictly whenever `SdMachine` starts a replacement subscription
/// attempt (Offer replacement, Field initial-value re-subscription, NACK,
/// InvalidAck, TTL expiry, remote loss, or unsubscribe) while keeping the same
/// physical [`SdSubscriptionGeneration`], isolating pre-ACK samples across
/// superseded attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SdSubscriptionAttempt(pub u64);

impl SdSubscriptionAttempt {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn next(self) -> Self {
        let next = self.0.wrapping_add(1);
        Self(if next == 0 { 1 } else { next })
    }
}

/// Monotonic binding generation for one daemon control-session attachment on a
/// provider SDK.
///
/// Strictly advances on every disconnect and reconnect so reusing an identical
/// numeric daemon [`HandleId`] across restarts never re-validates stale queued
/// publications or Field commit tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionBindingId(pub u64);

impl SessionBindingId {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Origin tuple binding a queued publication or Field initial value to the
/// registration, provider Provide cycle, and complete local Offer cycle that
/// produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicationOrigin {
    pub registration: HandleId,
    pub provide_period: ProvidePeriod,
    pub local_offer_period: LocalOfferPeriod,
}

/// One continuous provider-side eventgroup registration.
///
/// A StopSubscribe, TTL expiry, association loss, send failure, or provider
/// withdrawal ends this generation even if the peer later reuses every wire
/// field identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProviderRegistration {
    pub key: ServiceKey,
    pub group: u16,
    pub peer: SocketAddr,
    pub counter: u8,
    generation: u64,
}

impl ProviderRegistration {
    #[inline]
    pub const fn with_generation(
        key: ServiceKey,
        group: u16,
        peer: SocketAddr,
        counter: u8,
        generation: u64,
    ) -> Self {
        Self {
            key,
            group,
            peer,
            counter,
            generation,
        }
    }

    #[inline]
    pub const fn identity(self) -> (ServiceKey, u16, SocketAddr, u8) {
        (self.key, self.group, self.peer, self.counter)
    }

    #[inline]
    pub const fn generation(self) -> u64 {
        self.generation
    }
}

/// Unique monotonic identifier for one prepared outbound SD transmit attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransmitId(u64);

impl TransmitId {
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Transport kind required for a provider-side eventgroup member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProviderTransport {
    Udp,
    Tcp,
    Tls,
    Dtls,
}

/// Identity of an accepted connection-oriented provider transport association.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AssociationKey {
    pub service: ServiceKey,
    pub peer: SocketAddr,
    pub transport: ProviderTransport,
}

/// Monotonic incarnation of one accepted provider transport association.
///
/// A replacement connection from the same peer address receives a strictly
/// distinct generation so previously admitted registrations cannot silently
/// transfer to the replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AssociationGeneration(pub u64);

impl AssociationGeneration {
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// General monotonic operation identifier for correlating actions and completions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OperationId(pub u64);

/// General monotonic generation counter for distinguishing incarnations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Generation(pub u64);
