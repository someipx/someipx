//! Pure offline deterministic simulation for Stage 3 protocol state machines:
//! - [`someipx_protocol::service::ServiceRegistry`]
//! - [`someipx_protocol::subscription::ConsumerGroupLedger`] & [`ProviderInitialTracker`]
//! - [`someipx_protocol::field::ProviderFieldTracker`]
//!
//! Zero OS sockets, zero Tokio, zero sleeps, zero wall-clock reads, and zero OS randomness.
//! Supports single-seed deterministic replay via `SOMEIPX_SIM_REPLAY_SEED=<u64>`.

mod lifecycle_and_field_tests;
mod seeded_simulation;

use someipx_protocol::field::{FieldCommitToken, ProviderFieldKey, ProviderFieldTracker};
use someipx_protocol::id::{
    DomainServiceKey, HandleId, LocalOfferPeriod, ProvidePeriod, ProviderRegistration,
    ProviderTransport, PublicationOrigin, RemoteInterestPeriod, SdSubscriptionGeneration,
    ServiceKey, SessionId, SubscriptionPeriod,
};
use someipx_protocol::offer::{
    DesiredNetworkOffer, NetworkOfferAction, NetworkOfferSpec, NetworkOfferTimingSpec,
    NetworkOfferTracker,
};
use someipx_protocol::sd::{SubscriptionRejection, SubscriptionState as SdSubState};
use someipx_protocol::service::{
    DeclaredServiceContract, FieldSetterCommit, FieldSpec, RegistrationKind, ServiceAction,
    ServiceError, ServiceRegistry, SessionRole, SubscriptionStatus,
};
use someipx_protocol::subscription::{
    ConsumerAction, ConsumerGroupLedger, EventMemberSpec, MAX_PENDING_SAMPLES,
    ProviderInitialTracker, STATIC_FIELD_CACHE_BYTES, STATIC_FIELD_CACHE_ENTRY_BYTES,
    select_transport_events, selected_groups_and_transports,
};
use someipx_protocol::time::{MonoDuration, MonoTime};
use someipx_sim::{Prng, SimConfig, VirtualClock};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn svc(domain: &str, service_id: u16, instance_id: u16) -> DomainServiceKey {
    DomainServiceKey {
        domain: domain.to_owned(),
        service: ServiceKey {
            service: service_id,
            instance: instance_id,
            major: 1,
        },
    }
}

fn wire_key(service_id: u16, instance_id: u16) -> ServiceKey {
    ServiceKey {
        service: service_id,
        instance: instance_id,
        major: 1,
    }
}
