//! Deterministic shared eventgroup subscription mapping, consumer-side initial
//! value / recovery state machine, and provider-side initial value obligations.
//!
//! Pure protocol state and computation: zero OS APIs, sockets, Tokio types,
//! clocks, or closures.

mod consumer;
mod consumer_events;
mod provider;
mod types;

pub use consumer::ConsumerGroupLedger;
pub use provider::ProviderInitialTracker;
pub use types::{
    ConsumerAction, EventMemberSpec, GroupSubscriptionBinding, INITIAL_RETRY_DELAY,
    MAX_PENDING_SAMPLES, STATIC_FIELD_CACHE_BYTES, STATIC_FIELD_CACHE_ENTRY_BYTES,
    select_transport_events, selected_groups_and_transports,
};

#[cfg(test)]
#[path = "../internal_tests/subscription_tests/mod.rs"]
mod tests;
