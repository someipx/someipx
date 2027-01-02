//! Deterministic, transactional SDK configuration (PR-004..007).
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol and SOME/IP Service Discovery Protocol.

mod compile;
mod document;
mod io;
mod service;
mod socket;
mod store;
mod timing;
mod validate;

pub use document::{
    ConfigDocument, ConfigError, DEFAULT_CENTRALIZED_MEMORY_BYTES,
    DEFAULT_MAX_SESSION_MEMORY_BYTES, DEFAULT_MAX_SESSION_PENDING_CALLS, DEFAULT_MAX_SESSIONS,
    EffectiveConfig, EffectiveRuntimeLimits, LoggingConfig, MAX_CENTRALIZED_MEMORY_BYTES,
    MAX_CONFIGURABLE_SESSION_PENDING_CALLS, MAX_CONFIGURABLE_SESSIONS,
    MIN_CENTRALIZED_MEMORY_BYTES, MIN_SESSION_MEMORY_BYTES, RuntimeLimitsConfig, domain_worker,
};
pub use io::{
    MAX_DOCUMENT_BYTES, MAX_OWNER_DOCUMENTS, read_bounded_regular_file, read_config_file,
    safe_parse_reason,
};
pub use service::{
    ClientIdPrefix, ConsumedServiceConfig, DEFAULT_SERVICE_TTL_SECONDS, Domain, E2eConfig,
    E2eErrorPolicy, EffectiveProvidedService, Event, Field, FindWithoutUnicastFlag, Method,
    MulticastGroup, ProtocolOptions, ProvidedServiceConfig, ReceiveReturnCode, SecurityProfile,
    ServiceContract, ServiceKey, StaticSubscriber, StaticSubscription, Transport, valid_event_id,
    valid_method_id, valid_service_id,
};
pub use socket::{
    DomainQos, SocketBufferSizes, SocketBuffers, SocketQos, SocketTuning, TcpKeepalive,
    UDP_DATAGRAM_BUDGET, UDP_SOCKET_BUFFER_DEFAULT_BYTES,
};
pub use store::{AttachedDocument, ConfigAttachError, ConfigOwner, ConfigStore};
pub use timing::{Discovery, FindTiming, OfferTiming, OfferTimingOverride, SubscriptionTiming};

#[cfg(test)]
#[path = "internal_tests/config_tests/mod.rs"]
mod tests;

#[cfg(test)]
#[path = "internal_tests/config_timing_review_tests.rs"]
mod timing_review_tests;

#[cfg(test)]
#[path = "internal_tests/config_discovery_role_tests.rs"]
mod discovery_role_tests;
