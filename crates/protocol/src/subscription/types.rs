use crate::id::{
    EventgroupDemandPeriod, HandleId, ProviderTransport, SdSubscriptionAttempt,
    SdSubscriptionGeneration,
};
use crate::service::SubscriptionStatus;
use crate::time::MonoDuration;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum number of pre-ACK or pending initial notification samples retained per receiver.
pub const MAX_PENDING_SAMPLES: usize = 32;

/// Default static field replay cache capacity (2 MiB).
pub const STATIC_FIELD_CACHE_BYTES: usize = 2 * 1024 * 1024;

/// Fixed per-entry metadata overhead charged in the static field replay cache.
pub const STATIC_FIELD_CACHE_ENTRY_BYTES: usize = 128;

/// Retry interval for failed dynamic Field initial-value requests or pending-buffer overflows.
pub const INITIAL_RETRY_DELAY: MonoDuration = MonoDuration::from_micros(1_000_000);

/// Normalized event member specification for one service contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventMemberSpec {
    pub id: u16,
    pub transport: ProviderTransport,
    pub groups: BTreeSet<u16>,
    pub is_field_notifier: bool,
}

/// Derive the supported event IDs and required eventgroups for a single transport
/// from explicitly selected event IDs.
///
/// Protocol invariant (PRS_SOMEIPSD_00130 / PR-020 / PR-023):
/// - Target eventgroups come ONLY from explicitly selected events; sibling
///   events in those groups never recursively expand subscriptions to other groups.
/// - Within a selected mixed-transport group, every required transport endpoint
///   remains active until the last local consumer of that group leaves.
pub fn select_transport_events(
    members: &[EventMemberSpec],
    selected_events: &BTreeSet<u16>,
    transport: ProviderTransport,
) -> (BTreeSet<u16>, BTreeSet<u16>) {
    let selected_groups: BTreeSet<u16> = members
        .iter()
        .filter(|m| selected_events.contains(&m.id))
        .flat_map(|m| m.groups.iter().copied())
        .collect();
    let groups: BTreeSet<u16> = members
        .iter()
        .filter(|m| m.transport == transport)
        .flat_map(|m| m.groups.iter().copied())
        .filter(|g| selected_groups.contains(g))
        .collect();
    let supported: BTreeSet<u16> = members
        .iter()
        .filter(|m| m.transport == transport && m.groups.iter().any(|g| groups.contains(g)))
        .map(|m| m.id)
        .collect();
    (supported, groups)
}

/// Derive every target eventgroup and the complete set of transports required
/// by that eventgroup from explicitly selected event IDs.
pub fn selected_groups_and_transports(
    members: &[EventMemberSpec],
    selected_events: &BTreeSet<u16>,
) -> BTreeMap<u16, BTreeSet<ProviderTransport>> {
    let selected_groups: BTreeSet<u16> = members
        .iter()
        .filter(|m| selected_events.contains(&m.id))
        .flat_map(|m| m.groups.iter().copied())
        .collect();
    let mut plan: BTreeMap<u16, BTreeSet<ProviderTransport>> = BTreeMap::new();
    for group in selected_groups {
        let transports: BTreeSet<ProviderTransport> = members
            .iter()
            .filter(|m| m.groups.contains(&group))
            .map(|m| m.transport)
            .collect();
        if !transports.is_empty() {
            plan.insert(group, transports);
        }
    }
    plan
}

/// Authoritative binding of one dynamic consumer eventgroup to its continuous
/// [`EventgroupDemandPeriod`], active [`SdSubscriptionGeneration`], current
/// protocol [`SdSubscriptionAttempt`], and whether that attempt is eligible to
/// buffer pre-ACK samples (`SdMachine::subscription_attempt_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupSubscriptionBinding {
    pub demand_period: EventgroupDemandPeriod,
    pub sd_generation: SdSubscriptionGeneration,
    pub attempt: SdSubscriptionAttempt,
    pub pre_ack_eligible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingSampleMeta {
    /// Exact consumer handles that were eligible when this pre-ACK sample was
    /// admitted. Never empty while retained; intersected with live consumers on
    /// sync and flush so later consumers can never inherit pre-existing samples.
    pub(super) recipients: BTreeSet<HandleId>,
    /// Exact `(group -> (sd_generation, attempt))` pairs whose `Subscribe`
    /// attempt had completed wire transmission and was actively awaiting ACK
    /// when this sample was admitted.
    pub(super) admitted_groups: BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)>,
}

/// Deterministic actions emitted by [`super::ConsumerGroupLedger`] for the driver to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumerAction {
    /// Update subscription status in Runtime for matching local handles.
    SetStatus {
        events: Vec<u16>,
        state: SubscriptionStatus,
        recipients: Option<BTreeSet<HandleId>>,
    },
    /// Deliver a cached Field payload to specific local handles.
    DeliverCachedField {
        event_id: u16,
        recipients: BTreeSet<HandleId>,
    },
    /// Deliver the just-received live notification to active local subscribers.
    DeliverLive { event_id: u16 },
    /// Store the just-received payload into the driver's Field cache.
    StoreCachedField { event_id: u16 },
    /// Drop these Field IDs from the driver's Field cache.
    EvictCachedFields { event_ids: Vec<u16> },
    /// Field cache capacity was exceeded for `event_id` (first transition into uncached).
    FieldCacheExhausted { event_id: u16 },
    /// Store the just-received sample in the driver's pending buffer (up to `MAX_PENDING_SAMPLES`).
    StorePendingSample { event_id: u16 },
    /// Pending sample buffer reached capacity for `event_id`.
    PendingBufferExhausted { event_id: u16 },
    /// Flush and deliver the buffered pending sample for `event_id` (optionally caching it)
    /// strictly to the non-empty eligible `recipients` that were alive at admission and remain alive.
    FlushPendingSample {
        event_id: u16,
        recipients: BTreeSet<HandleId>,
        cache_field: bool,
    },
    /// Drop buffered pending samples for these event IDs without delivering.
    DropPendingSamples { event_ids: Vec<u16> },
    /// Abandon multicast receiver socket for `group`.
    DropMulticast { group: u16 },
}
