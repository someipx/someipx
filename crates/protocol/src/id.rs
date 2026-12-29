//! Protocol identities, operation identifiers, and monotonic generations.

use std::net::SocketAddr;

/// Network-level SOME/IP service instance identity within a single domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceKey {
    pub service: u16,
    pub instance: u16,
    pub major: u8,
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
