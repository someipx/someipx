//! Deterministic SOME/IP-SD state machine (AUTOSAR Foundation R24-11).
//!
//! All peers, unicast/multicast Session IDs, Offers, Finds, subscriptions,
//! leases, retries, outbound coalescing, ACK revalidation, and shutdown
//! obligations live here with explicit [`MonoTime`] and [`DelaySampler`] inputs.
//! Network sockets, readiness polling, OS clock/RNG, and logging stay in drivers.

pub mod options;
pub mod timing;

pub use options::{client_delivery, entry_options, resolve_sender, scope_endpoint};
pub use timing::{
    DelaySampler, FindTiming, FixedDelaySampler, Lease, MAX_DELAY_MS, OfferConfig, OfferScheduler,
    OfferTiming, OfferTrigger, validate_delay_range,
};

use crate::id::{
    AssociationGeneration, AssociationKey, ProviderRegistration, ProviderTransport,
    SdSubscriptionAttempt, SdSubscriptionGeneration, ServiceKey, TransmitId,
};
use crate::time::{MonoDuration, MonoTime};
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::{
    DecodeError, Entry, MAX_PAYLOAD_BYTES, MAX_TTL, OptionValue, Packet, RebootTracker, entry_type,
    option_type,
};
use someipx_wire::{Error as WireError, decode_datagram};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// An input UDP datagram contains at most this many 16-byte SD Entries.
/// Each accepted Subscribe produces one ACK/NACK, optionally referencing one
/// Multicast Option (maximum 24 encoded bytes for IPv6). Charging a complete
/// SOME/IP/SD header for every Entry also covers one reply per output packet.
pub const DATAGRAM_REPLY_ENTRIES: usize = 65535 / someipx_wire::sd::ENTRY_BYTES;
pub const MAX_ACK_REPLY_BYTES: usize =
    someipx_wire::protocol::HEADER_BYTES + 12 + someipx_wire::sd::ENTRY_BYTES + 24;
pub const DATAGRAM_REPLY_BYTES: usize = DATAGRAM_REPLY_ENTRIES * MAX_ACK_REPLY_BYTES;
pub const REPLY_ENTRIES_CAPACITY: usize = 2 * DATAGRAM_REPLY_ENTRIES;
pub const REPLY_BYTES_CAPACITY: usize = 2 * DATAGRAM_REPLY_BYTES;

const SEND_RETRY_BACKOFF: MonoDuration = MonoDuration::from_micros(50_000);
const MAX_DIAGNOSTICS: usize = 64;

/// Pure protocol error returned by [`SdMachine`] transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdError {
    Wire(WireError),
    ResourceExhausted,
    SamplerFailed,
}

impl From<WireError> for SdError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl fmt::Display for SdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SdError {}

/// Reason a discovered remote service became unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteLoss {
    Expired,
    Withdrawn,
    Rebooted,
    Released,
}

/// Discovered remote service instance and its active lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteService {
    pub key: ServiceKey,
    pub minor: u32,
    pub peer: SocketAddr,
    pub endpoints: Vec<OptionValue>,
    pub lease: Lease,
    pub multicast_offer: bool,
}

/// Reason a consumer-side eventgroup subscription was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionRejection {
    PeerNack,
    InvalidAck,
    LocalEventCapacity,
}

/// Consumer-side subscription lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionState {
    Pending,
    Active,
    Rejected(SubscriptionRejection),
    Expired,
    Recovering,
    Closed,
}

/// Observable protocol events emitted by [`SdMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdEvent {
    Available(RemoteService),
    Unavailable {
        key: ServiceKey,
        peer: SocketAddr,
        cause: RemoteLoss,
    },
    PeerRestarted(SocketAddr),
    MulticastEndpoint {
        key: ServiceKey,
        group: u16,
        generation: SdSubscriptionGeneration,
        endpoint: Option<SocketAddr>,
    },
    Subscription {
        key: ServiceKey,
        group: u16,
        generation: SdSubscriptionGeneration,
        attempt: SdSubscriptionAttempt,
        state: SubscriptionState,
    },
    Subscribed {
        registration: ProviderRegistration,
        endpoints: Vec<OptionValue>,
        initial: bool,
    },
    InitialValueRetry {
        registration: ProviderRegistration,
        endpoints: Vec<OptionValue>,
    },
    Unsubscribed {
        key: ServiceKey,
        group: u16,
        peer: SocketAddr,
    },
}

/// Snapshot of a live consumer-side SD subscription's current protocol attempt
/// and whether that attempt has completed wire transmission while awaiting ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdSubscriptionAttemptState {
    pub attempt: SdSubscriptionAttempt,
    pub pre_ack_eligible: bool,
}

/// Explicit transport requirements for admitting a remote Offer for a service.
///
/// Replaces external offer-validator closures with replayable protocol state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferRequirements {
    pub udp_required: bool,
    pub tcp_required: bool,
}

/// Explicit per-eventgroup provider transport specification.
///
/// Replaces external subscription-validator closures with replayable protocol state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedGroupSpec {
    pub transports: BTreeSet<ProviderTransport>,
    pub has_udp_field: bool,
}

/// Snapshot of one active provider registration's lease and captured associations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRegistrationInfo {
    pub registration: ProviderRegistration,
    pub lease: Lease,
    pub requires_udp_ready: bool,
    pub required_associations: Vec<(AssociationKey, AssociationGeneration)>,
}

/// Pure transport-readiness dependencies captured when a provider subscription
/// was admitted.
///
/// The daemon uses this read-only snapshot to bind queued notification checks
/// directly to the exact underlying transport writer generations without
/// injecting external closures into [`SdMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSubscriptionDeps {
    pub requires_udp_ready: bool,
    pub required_associations: Vec<(AssociationKey, AssociationGeneration)>,
}

/// Raw UDP datagram metadata delivered into [`SdMachine::parse_datagram`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdDatagram {
    pub bytes: Vec<u8>,
    pub source: SocketAddr,
    pub destination: IpAddr,
    pub interface: u32,
}

/// One decoded SD message ready for [`SdMachine::apply_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSdMessage {
    kind: DecodedMessageKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DecodedMessageKind {
    Packet {
        packet: Packet,
        source: SocketAddr,
        session: u16,
        multicast: bool,
    },
    RejectSubscriptions {
        source: SocketAddr,
        multicast: bool,
        replies: Vec<Entry>,
    },
}

impl DecodedSdMessage {
    /// Construct a decoded packet message directly (useful for protocol unit tests).
    pub fn from_packet(packet: Packet, source: SocketAddr, session: u16, multicast: bool) -> Self {
        Self {
            kind: DecodedMessageKind::Packet {
                packet,
                source,
                session,
                multicast,
            },
        }
    }

    /// PRS_SOMEIPSD_00462/00463: a new Offer can cause a second Stop/Subscribe
    /// while the previous ACK is still queued. Drivers should flush writable
    /// replies before applying a unicast StopSubscribe so healthy links do not
    /// unnecessarily downgrade queued ACKs into NACKs.
    pub fn prefers_outbound_flush_before_apply(&self) -> bool {
        match &self.kind {
            DecodedMessageKind::Packet {
                packet, multicast, ..
            } => {
                !*multicast
                    && packet.unicast
                    && packet.entries.iter().any(|entry| {
                        entry.kind == entry_type::SUBSCRIBE_EVENTGROUP && entry.ttl == 0
                    })
            }
            DecodedMessageKind::RejectSubscriptions { .. } => false,
        }
    }

    /// Services referenced by positive `SubscribeEventgroup` entries in this message.
    ///
    /// Drivers can use this to drain pending TCP `accept()` completions and sync
    /// active provider associations before calling [`SdMachine::apply_message`].
    pub fn subscribe_services(&self) -> BTreeSet<ServiceKey> {
        let mut services = BTreeSet::new();
        if let DecodedMessageKind::Packet {
            packet, multicast, ..
        } = &self.kind
            && !*multicast
            && packet.unicast
        {
            for entry in &packet.entries {
                if entry.kind == entry_type::SUBSCRIBE_EVENTGROUP && entry.ttl != 0 {
                    services.insert(ServiceKey {
                        service: entry.service,
                        instance: entry.instance,
                        major: entry.major,
                    });
                }
            }
        }
        services
    }

    /// Whether this message carries any unicast `SubscribeEventgroupAck` entries.
    pub fn has_ack_entries(&self) -> bool {
        matches!(
            &self.kind,
            DecodedMessageKind::Packet {
                packet,
                multicast: false,
                ..
            } if packet.unicast
                && packet
                    .entries
                    .iter()
                    .any(|entry| entry.kind == entry_type::SUBSCRIBE_EVENTGROUP_ACK)
        )
    }
}

/// Prepared outbound SD wire datagram awaiting actual write outcome confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransmitAttempt {
    pub id: TransmitId,
    pub target: SocketAddr,
    pub reply: bool,
    pub session_id: u16,
    pub reboot: bool,
    pub bytes: Vec<u8>,
}

/// Driver-reported write error category for [`TransmitOutcome::Failed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransmitErrorKind {
    NetworkUnreachable,
    HostUnreachable,
    PermissionDenied,
    Other,
}

/// Outcome of attempting to write a [`TransmitAttempt`] to the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransmitOutcome {
    Sent,
    WouldBlock,
    Failed(TransmitErrorKind),
}

/// Result of committing a [`TransmitOutcome`] to [`SdMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransmitCommit {
    Sent,
    Deferred,
    ReplyBackedOff,
    Dropped,
    IgnoredStale,
}

/// Reason a provider-side Subscribe was rejected with NACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscribeNackReason {
    InvalidOptions,
    UntrustedPeer,
    ServiceOrGroupUnavailable,
    MissingEndpoint,
    TransportOrAssociationNotReady,
    CapacityExhausted,
}

impl SubscribeNackReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidOptions => "invalid_options",
            Self::UntrustedPeer => "untrusted_peer",
            Self::ServiceOrGroupUnavailable => "service_or_group_unavailable",
            Self::MissingEndpoint => "missing_endpoint",
            Self::TransportOrAssociationNotReady => "validator_rejected",
            Self::CapacityExhausted => "capacity_exhausted",
        }
    }
}

/// Structured protocol diagnostic events for driver-side logging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdDiagnostic {
    AckDowngradedToNack {
        peer: SocketAddr,
        key: ServiceKey,
        group: u16,
        counter: u8,
    },
    TransmitFailed {
        target: SocketAddr,
        reply: bool,
        kind: TransmitErrorKind,
    },
    DatagramFilteredInterface {
        peer: SocketAddr,
        expected_if: u32,
        actual_if: u32,
    },
    DatagramFilteredDestination {
        peer: SocketAddr,
        destination: IpAddr,
    },
    DecodeDiscardHeader {
        peer: SocketAddr,
        error: WireError,
    },
    DecodeDiscardPacket {
        peer: SocketAddr,
        session: u16,
        error: WireError,
    },
    MalformedSubscribeNack {
        peer: SocketAddr,
        count: usize,
    },
    PeerCapacityDrop {
        peer: SocketAddr,
        multicast: bool,
        peers: usize,
        limit: usize,
    },
    PacketIgnoredUnicastFlagZero {
        peer: SocketAddr,
        multicast: bool,
    },
    PeerRebooted {
        peer: SocketAddr,
        multicast: bool,
        session: u16,
        lost_offers: usize,
        revoked_subs: usize,
    },
    EntryIgnoredMulticastSubscription {
        peer: SocketAddr,
        kind: u8,
        key: ServiceKey,
        group: u16,
    },
    FindIgnoredInvalidOptions {
        peer: SocketAddr,
        key: ServiceKey,
        error: WireError,
    },
    OfferIgnoredInvalidOptions {
        peer: SocketAddr,
        key: ServiceKey,
        ttl: u32,
        error: WireError,
    },
    OfferRejectedUnusableEndpoint {
        key: ServiceKey,
        options: usize,
    },
    OfferRejectedCapacity {
        peer: SocketAddr,
        key: ServiceKey,
        limit: usize,
    },
    OfferRejectedPeerConflict {
        peer: SocketAddr,
        existing_peer: SocketAddr,
        key: ServiceKey,
    },
    StopSubscribeIgnoredInvalidOptions {
        peer: SocketAddr,
        key: ServiceKey,
        group: u16,
        counter: u8,
    },
    SubscribeNack {
        reason: SubscribeNackReason,
        peer: SocketAddr,
        key: ServiceKey,
        group: u16,
        counter: u8,
    },
    SubscribeAckIgnoredUnknownOrExpiredRemote {
        peer: SocketAddr,
        key: ServiceKey,
        group: u16,
        counter: u8,
    },
    SubscribeAckIgnoredMismatch {
        peer: SocketAddr,
        expected_peer: SocketAddr,
        key: ServiceKey,
        group: u16,
        counter: u8,
        expected_counter: u8,
        awaiting_ack: bool,
        sent_once: bool,
    },
    SubscribeRejected {
        reason: SubscriptionRejection,
        peer: SocketAddr,
        key: ServiceKey,
        group: u16,
        counter: u8,
    },
    SubscribeRetriesExhausted {
        peer: SocketAddr,
        key: ServiceKey,
        group: u16,
        retries: u32,
    },
}

/// Per-domain SD control resource status.
///
/// A peer is the logical SD IP/port endpoint, including an applicable SD
/// Endpoint Option, not a business-data endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdStatus {
    pub peer_capacity: usize,
    pub peers: usize,
    pub pending_replies: usize,
    pub queued_packets: usize,
    pub peer_capacity_drops: u64,
    pub receive_paused: bool,
    pub send_errors: u64,
}

/// Reply-queue quota usage across all queued and in-flight reply packets.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyUsage {
    pub packets: usize,
    pub entries: usize,
    pub bytes: usize,
}

/// Read-only structural and lease snapshot of [`SdMachine`] at an explicit [`MonoTime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdInspection {
    pub now: MonoTime,
    pub peer_capacity: usize,
    pub peers: usize,
    pub peer_capacity_drops: u64,
    pub multicast_next_session: u16,
    pub multicast_reboot: bool,
    pub active_offers: usize,
    pub withdrawing_offers: usize,
    pub active_remotes: usize,
    pub expired_unreported_remotes: usize,
    pub wanted_subscriptions: usize,
    pub active_wanted_subscriptions: usize,
    pub expired_active_wanted_subscriptions: usize,
    pub provided_subscriptions: usize,
    pub expired_provided_subscriptions: usize,
    pub delayed_actions: usize,
    pub scheduled_finds: usize,
    pub queued_events: usize,
    pub outbound_packets: usize,
    pub in_flight_transmits: usize,
    pub reply_usage: ReplyUsage,
}

struct Offered {
    generation: u64,
    withdrawing: bool,
    minor: u32,
    ttl: u32,
    endpoints: Vec<OptionValue>,
    groups: Vec<u16>,
    multicast: BTreeMap<u16, MulticastDelivery>,
    schedule: OfferScheduler,
    response_range: (u64, u64),
}

#[derive(Clone, Copy)]
struct MulticastDelivery {
    endpoint: SocketAddr,
    threshold: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubscriptionClose {
    Pending,
    Queued,
    Sent,
}

struct WantedSubscription {
    generation: SdSubscriptionGeneration,
    attempt: SdSubscriptionAttempt,
    peer: SocketAddr,
    group: u16,
    counter: u8,
    ttl: u32,
    endpoints: Vec<OptionValue>,
    allow_multicast: bool,
    local_ready: bool,
    state: SubscriptionState,
    lease: Lease,
    next_retry: Option<MonoTime>,
    sent_once: bool,
    pre_ack_eligible: bool,
    retries: u32,
    retry_exhausted_logged: bool,
    awaiting_ack: bool,
    monitor_ack: bool,
    initial_requested: bool,
    closing: Option<SubscriptionClose>,
    closing_notify: bool,
    multicast_endpoint: Option<SocketAddr>,
}

struct StaticSubscriberBinding {
    generation: u64,
    overridden: bool,
}

struct ProviderSubscription {
    registration: ProviderRegistration,
    live: bool,
    lease: Lease,
    requires_udp_ready: bool,
    required_associations: Vec<(AssociationKey, AssociationGeneration)>,
    initial_retry_at: Option<MonoTime>,
    endpoints: Vec<OptionValue>,
}

impl ProviderSubscription {
    fn valid_at(
        &self,
        now: MonoTime,
        service_udp_ready: &BTreeMap<ServiceKey, bool>,
        active_associations: &BTreeMap<AssociationKey, AssociationGeneration>,
    ) -> bool {
        self.live
            && self.lease.valid(now)
            && (!self.requires_udp_ready
                || service_udp_ready
                    .get(&self.registration.key)
                    .copied()
                    .unwrap_or(false))
            && self
                .required_associations
                .iter()
                .all(|(assoc_key, expected_gen)| {
                    active_associations.get(assoc_key) == Some(expected_gen)
                })
    }
}

type FindIdentity = (u16, u16, u8, u32);
type FindSchedule = (MonoTime, u32, u64, u32);

enum Delayed {
    Offer(ServiceKey, u64, SocketAddr, bool),
    Subscribe(ServiceKey, u16, u8, SdSubscriptionGeneration, bool),
}

#[derive(Clone, Copy)]
enum SentTimer {
    Offer(ServiceKey, u64, OfferTrigger),
    StopOffer(ServiceKey, u64),
    Find(FindIdentity, u64, FindSchedule),
    Subscribe(
        ServiceKey,
        u16,
        u8,
        SdSubscriptionGeneration,
        SdSubscriptionAttempt,
        bool,
    ),
    StopSubscribe(ServiceKey, u16, u8, SdSubscriptionGeneration),
}

struct PendingPacket {
    target: SocketAddr,
    reply: bool,
    in_flight: Option<TransmitId>,
    packet: Packet,
    after_send: Vec<SdEvent>,
    timers: Vec<(usize, SentTimer)>,
    registrations: Vec<(usize, ProviderRegistration)>,
}

impl PendingPacket {
    fn retain_entries(&mut self, mut keep: impl FnMut(usize, &Entry) -> bool) {
        let mut positions = vec![None; self.packet.entries.len()];
        let mut old = 0;
        let mut new = 0;
        self.packet.entries.retain(|entry| {
            let retained = keep(old, entry);
            if retained {
                positions[old] = Some(new);
                new += 1;
            }
            old += 1;
            retained
        });
        self.timers.retain_mut(|(index, _)| {
            if let Some(position) = positions[*index] {
                *index = position;
                true
            } else {
                false
            }
        });
        self.registrations.retain_mut(|(index, _)| {
            if let Some(position) = positions[*index] {
                *index = position;
                true
            } else {
                false
            }
        });
    }
}

#[derive(Debug, Clone, Copy)]
struct SendSession {
    next: u16,
    reboot: bool,
    sent: bool,
    retry_at: Option<MonoTime>,
    in_flight: Option<TransmitId>,
}

impl Default for SendSession {
    fn default() -> Self {
        Self {
            next: 1,
            reboot: true,
            sent: false,
            retry_at: None,
            in_flight: None,
        }
    }
}

impl SendSession {
    fn sent(&mut self) {
        self.sent = true;
        self.retry_at = None;
        if self.next == u16::MAX {
            self.next = 1;
            self.reboot = false;
        } else {
            self.next += 1;
        }
    }
}

#[derive(Default)]
struct Peer {
    send: SendSession,
    history: [RebootTracker; 2],
    received: bool,
}

#[derive(Clone, Copy)]
struct Sender {
    datagram_ip: IpAddr,
    sd: SocketAddr,
}

/// Pure deterministic SOME/IP-SD state machine.
///
/// One instance corresponds to one network domain/VLAN binding. All collections
/// affecting packet emission or event order use deterministic ordering (`BTreeMap`,
/// `BTreeSet`, `VecDeque`).
pub struct SdMachine {
    local: SocketAddr,
    target: SocketAddr,
    interface_index: u32,
    outbound: VecDeque<PendingPacket>,
    peers: BTreeMap<SocketAddr, Peer>,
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
    delayed: VecDeque<(MonoTime, Delayed)>,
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
        action: Delayed,
        sampler: &mut impl DelaySampler,
    ) -> Result<MonoDuration, SdError> {
        if self.delayed.len() >= self.max_objects {
            return Err(SdError::ResourceExhausted);
        }
        let range = match &action {
            Delayed::Offer(key, _, _, _) => {
                self.offered
                    .get(key)
                    .ok_or(WireError::Configuration)?
                    .response_range
            }
            Delayed::Subscribe(..) => self.subscription_response_range,
        };
        let delay = timing::sample_delay(range.0, range.1, sampler)?;
        self.delayed.push_back((now.saturating_add(delay), action));
        Ok(delay)
    }

    fn multicast_delivery(&self, now: MonoTime, key: ServiceKey, group: u16) -> Option<SocketAddr> {
        let policy = self.offered.get(&key)?.multicast.get(&group)?;
        match policy.threshold {
            0 => None,
            1 => Some(policy.endpoint),
            threshold => {
                // PRS_SOMEIPSD_00851: renewals and parallel Counters with the
                // same UDP destination do not count as different clients.
                let endpoints: BTreeSet<_> = self
                    .provided
                    .iter()
                    .filter(|((service, eventgroup, _, _), subscription)| {
                        *service == key
                            && *eventgroup == group
                            && subscription.valid_at(
                                now,
                                &self.service_udp_ready,
                                &self.active_associations,
                            )
                    })
                    .flat_map(|(_, subscription)| client_delivery(&subscription.endpoints))
                    .filter_map(|option| option.endpoint().ok())
                    .filter(|(_, _, protocol)| *protocol == ip_protocol::UDP)
                    .collect();
                (endpoints.len() >= threshold as usize).then_some(policy.endpoint)
            }
        }
    }

    pub fn provider_subscription_revision(&self) -> u64 {
        self.provider_subscription_revision
    }

    pub fn has_multicast_group(&self, key: ServiceKey) -> bool {
        self.offered
            .get(&key)
            .is_some_and(|offer| !offer.multicast.is_empty())
    }

    pub fn subscribers(
        &self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
    ) -> Vec<(ProviderRegistration, Vec<OptionValue>)> {
        let multicast = self.multicast_delivery(now, key, group);
        self.provided
            .iter()
            .filter(|((service, eventgroup, _, _), subscription)| {
                *service == key
                    && *eventgroup == group
                    && subscription.valid_at(
                        now,
                        &self.service_udp_ready,
                        &self.active_associations,
                    )
            })
            .map(|(_, subscription)| {
                let options = if let Some(address) = multicast {
                    let mut endpoints: Vec<_> = subscription
                        .endpoints
                        .iter()
                        .filter(|option| {
                            option
                                .endpoint()
                                .is_ok_and(|(_, _, protocol)| protocol == ip_protocol::TCP)
                        })
                        .cloned()
                        .collect();
                    endpoints.push(OptionValue::ip(address.ip(), address.port(), false, true));
                    endpoints
                } else {
                    client_delivery(&subscription.endpoints)
                };
                (subscription.registration, options)
            })
            .collect()
    }

    /// Declare the exact implicit relationships eligible for SD replacement.
    /// Unknown peers never allocate a slot. Provider stop/reoffer and remote
    /// Stop/expiry do not reset a relationship that SD has already superseded.
    pub fn configure_static_subscribers(
        &mut self,
        now: MonoTime,
        bindings: impl IntoIterator<Item = (ServiceKey, u16, SocketAddr, u64)>,
    ) {
        let previous = std::mem::take(&mut self.static_subscribers);
        let active: BTreeSet<_> = self
            .provided
            .iter()
            .filter(|(_, subscription)| {
                subscription.valid_at(now, &self.service_udp_ready, &self.active_associations)
            })
            .map(|((key, group, peer, _), _)| (*key, *group, *peer))
            .collect();
        self.static_subscribers = bindings
            .into_iter()
            .map(|(key, group, peer, generation)| {
                let identity = (key, group, peer);
                let overridden = previous
                    .get(&identity)
                    .is_some_and(|old| old.generation == generation && old.overridden)
                    || active.contains(&identity);
                (
                    identity,
                    StaticSubscriberBinding {
                        generation,
                        overridden,
                    },
                )
            })
            .collect();
    }

    pub fn static_subscriber_active(&self, key: ServiceKey, group: u16, peer: SocketAddr) -> bool {
        self.static_subscribers
            .get(&(key, group, peer))
            .is_some_and(|binding| !binding.overridden)
    }

    pub fn provider_subscription_active(
        &self,
        now: MonoTime,
        registration: ProviderRegistration,
    ) -> bool {
        self.provided
            .get(&registration.identity())
            .is_some_and(|subscription| {
                subscription.registration == registration
                    && subscription.valid_at(
                        now,
                        &self.service_udp_ready,
                        &self.active_associations,
                    )
            })
    }

    pub fn provider_subscription_info(
        &self,
        now: MonoTime,
        registration: ProviderRegistration,
    ) -> Option<ProviderRegistrationInfo> {
        self.provided
            .get(&registration.identity())
            .filter(|subscription| {
                subscription.registration == registration
                    && subscription.valid_at(
                        now,
                        &self.service_udp_ready,
                        &self.active_associations,
                    )
            })
            .map(|subscription| ProviderRegistrationInfo {
                registration: subscription.registration,
                lease: subscription.lease,
                requires_udp_ready: subscription.requires_udp_ready,
                required_associations: subscription.required_associations.clone(),
            })
    }

    /// Return the pure transport-readiness dependencies recorded when
    /// `registration` was admitted, if it is still valid at `now`.
    pub fn provider_subscription_deps(
        &self,
        now: MonoTime,
        registration: ProviderRegistration,
    ) -> Option<ProviderSubscriptionDeps> {
        self.provided
            .get(&registration.identity())
            .filter(|subscription| {
                subscription.registration == registration
                    && subscription.valid_at(
                        now,
                        &self.service_udp_ready,
                        &self.active_associations,
                    )
            })
            .map(|subscription| ProviderSubscriptionDeps {
                requires_udp_ready: subscription.requires_udp_ready,
                required_associations: subscription.required_associations.clone(),
            })
    }

    /// Report failed Field initial delivery for exactly this still-live
    /// registration. Late failures cannot schedule work for its replacement.
    pub fn retry_initial_value(&mut self, now: MonoTime, registration: ProviderRegistration) {
        if let Some(subscription) = self.provided.get_mut(&registration.identity())
            && subscription.registration == registration
            && subscription.valid_at(now, &self.service_udp_ready, &self.active_associations)
        {
            let delay = MonoDuration::saturating_from_millis(self.retry_delay_ms);
            let deadline = now.saturating_add(delay);
            subscription.initial_retry_at = Some(
                subscription
                    .initial_retry_at
                    .map_or(deadline, |at| at.min(deadline)),
            );
        }
    }

    /// The current accepted Offer, excluding expired or withdrawn instances
    /// whose loss notification may still be waiting for event queue capacity.
    pub fn remote_service(&self, now: MonoTime, key: ServiceKey) -> Option<&RemoteService> {
        self.remote
            .get(&key)
            .filter(|remote| remote.lease.valid(now))
    }

    pub fn next_event(&mut self) -> Option<SdEvent> {
        self.events.pop_front()
    }

    pub fn reply_usage(&self) -> ReplyUsage {
        let mut usage = ReplyUsage::default();
        for pending in self.outbound.iter().filter(|packet| packet.reply) {
            usage.packets += 1;
            usage.entries += pending.packet.entries.len();
            usage.bytes += someipx_wire::protocol::HEADER_BYTES
                + 12
                + pending.packet.entries.len() * someipx_wire::sd::ENTRY_BYTES
                + pending
                    .packet
                    .options
                    .iter()
                    .map(|option| 3 + option.data.len())
                    .sum::<usize>();
        }
        usage
    }

    pub fn status(&self) -> SdStatus {
        let replies = self.reply_usage();
        SdStatus {
            peer_capacity: self.max_objects,
            peers: self.peers.len(),
            pending_replies: replies.packets,
            queued_packets: self.outbound.len(),
            peer_capacity_drops: self.peer_capacity_drops,
            receive_paused: replies.entries > REPLY_ENTRIES_CAPACITY - DATAGRAM_REPLY_ENTRIES
                || replies.bytes > REPLY_BYTES_CAPACITY - DATAGRAM_REPLY_BYTES,
            send_errors: self.send_errors,
        }
    }

    pub fn has_peer(&self, peer: SocketAddr) -> bool {
        self.peers.contains_key(&peer)
    }

    pub fn outbound_session(&self, target: SocketAddr) -> Option<(u16, bool)> {
        if target == self.target || target.ip().is_multicast() {
            Some((self.multicast_session.next, self.multicast_session.reboot))
        } else {
            self.peers
                .get(&target)
                .map(|peer| (peer.send.next, peer.send.reboot))
        }
    }

    pub fn inspect(&self, now: MonoTime) -> SdInspection {
        let active_offers = self.offered.values().filter(|o| !o.withdrawing).count();
        let withdrawing_offers = self.offered.values().filter(|o| o.withdrawing).count();
        let active_remotes = self.remote.values().filter(|r| r.lease.valid(now)).count();
        let expired_unreported_remotes =
            self.remote.values().filter(|r| !r.lease.valid(now)).count();
        let wanted_subscriptions = self.wanted.len();
        let active_wanted_subscriptions = self
            .wanted
            .values()
            .filter(|s| s.state == SubscriptionState::Active && s.lease.valid(now))
            .count();
        let expired_active_wanted_subscriptions = self
            .wanted
            .values()
            .filter(|s| s.state == SubscriptionState::Active && !s.lease.valid(now))
            .count();
        let provided_subscriptions = self.provided.len();
        let expired_provided_subscriptions = self
            .provided
            .values()
            .filter(|s| !s.valid_at(now, &self.service_udp_ready, &self.active_associations))
            .count();
        let in_flight_transmits = self
            .outbound
            .iter()
            .filter(|p| p.in_flight.is_some())
            .count();
        SdInspection {
            now,
            peer_capacity: self.max_objects,
            peers: self.peers.len(),
            peer_capacity_drops: self.peer_capacity_drops,
            multicast_next_session: self.multicast_session.next,
            multicast_reboot: self.multicast_session.reboot,
            active_offers,
            withdrawing_offers,
            active_remotes,
            expired_unreported_remotes,
            wanted_subscriptions,
            active_wanted_subscriptions,
            expired_active_wanted_subscriptions,
            provided_subscriptions,
            expired_provided_subscriptions,
            delayed_actions: self.delayed.len(),
            scheduled_finds: self.find_schedule.len(),
            queued_events: self.events.len() + self.deferred_events(),
            outbound_packets: self.outbound.len(),
            in_flight_transmits,
            reply_usage: self.reply_usage(),
        }
    }

    fn admit_peer(&mut self, target: SocketAddr) -> bool {
        if self.peers.contains_key(&target) {
            return true;
        }
        if self.peers.len() >= self.max_objects {
            return false;
        }
        self.peers.insert(target, Peer::default());
        true
    }

    fn queue_normal(
        &mut self,
        entries: Vec<Entry>,
        options: Vec<OptionValue>,
        target: SocketAddr,
    ) -> Result<(), SdError> {
        self.queue_packet(entries, options, target, false)
    }

    fn queue_packet(
        &mut self,
        entries: Vec<Entry>,
        options: Vec<OptionValue>,
        target: SocketAddr,
        reply: bool,
    ) -> Result<(), SdError> {
        if reply {
            let usage = self.reply_usage();
            if entries.len() > REPLY_ENTRIES_CAPACITY.saturating_sub(usage.entries)
                || entries.len() * MAX_ACK_REPLY_BYTES
                    > REPLY_BYTES_CAPACITY.saturating_sub(usage.bytes)
            {
                return Err(SdError::ResourceExhausted);
            }
        }
        // Only the newest non-in-flight packet for this peer can absorb work,
        // preserving FIFO and avoiding mutating an already-encoded wire attempt.
        // Normal and reply packets have independent bounds.
        if let Some(pending) = self.outbound.iter_mut().rev().find(|p| p.target == target)
            && pending.in_flight.is_none()
            && pending.reply == reply
            && pending
                .packet
                .try_append(&entries, &options, MAX_PAYLOAD_BYTES)?
        {
            return Ok(());
        }
        let normal_packets = self.outbound.iter().filter(|packet| !packet.reply).count();
        if !reply && normal_packets >= self.max_objects {
            return Err(SdError::ResourceExhausted);
        }
        let mut packet = Packet {
            reboot: true,
            unicast: true,
            entries: Vec::new(),
            options: Vec::new(),
        };
        if !packet.try_append(&entries, &options, MAX_PAYLOAD_BYTES)? {
            return Err(WireError::TooLarge.into());
        }
        if !target.ip().is_multicast() && !self.admit_peer(target) {
            return Err(SdError::ResourceExhausted);
        }
        self.outbound.push_back(PendingPacket {
            target,
            reply,
            in_flight: None,
            packet,
            after_send: Vec::new(),
            timers: Vec::new(),
            registrations: Vec::new(),
        });
        Ok(())
    }

    fn track_send(&mut self, target: SocketAddr, action: SentTimer) {
        let pending = self
            .outbound
            .iter_mut()
            .rev()
            .find(|packet| packet.target == target && packet.in_flight.is_none())
            .expect("queued timer entry exists on non-in-flight packet");
        pending
            .timers
            .push((pending.packet.entries.len() - 1, action));
    }

    fn send_find_offer(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        peer: SocketAddr,
        force_multicast: bool,
    ) -> Result<(), SdError> {
        let multicast = force_multicast
            || self
                .offered
                .get(&key)
                .is_some_and(|offer| offer.schedule.multicast_find_response(now));
        self.queue_offer(
            key,
            if multicast {
                OfferTrigger::MulticastFindResponse
            } else {
                OfferTrigger::UnicastFindResponse
            },
            if multicast { self.target } else { peer },
        )
    }

    fn queue_offer(
        &mut self,
        key: ServiceKey,
        trigger: OfferTrigger,
        target: SocketAddr,
    ) -> Result<(), SdError> {
        let Some(offer) = self.offered.get(&key).filter(|offer| !offer.withdrawing) else {
            return Ok(());
        };
        let mut entry = Entry::service(
            entry_type::OFFER_SERVICE,
            key.service,
            key.instance,
            key.major,
            offer.minor,
            offer.ttl,
        );
        let endpoints = offer.endpoints.clone();
        let generation = offer.generation;
        entry.first_count = endpoints.len() as u8;
        self.queue_normal(vec![entry], endpoints, target)?;
        self.track_send(target, SentTimer::Offer(key, generation, trigger));
        if trigger == OfferTrigger::Scheduled {
            self.offered.get_mut(&key).unwrap().schedule.queued();
        }
        Ok(())
    }

    fn cancel_scheduled_offer(&mut self, key: ServiceKey, generation: u64) {
        for pending in &mut self.outbound {
            if pending.in_flight.is_some() {
                continue;
            }
            let cancelled: Vec<_> = pending
                .timers
                .iter()
                .filter_map(|(index, timer)| {
                    matches!(
                        timer,
                        SentTimer::Offer(service, offer_gen, OfferTrigger::Scheduled)
                            if *service == key && *offer_gen == generation
                    )
                    .then_some(*index)
                })
                .collect();
            if !cancelled.is_empty() {
                pending.retain_entries(|index, _| !cancelled.contains(&index));
            }
        }
        let events = &mut self.events;
        self.outbound.retain_mut(|pending| {
            if pending.in_flight.is_none() && pending.packet.entries.is_empty() {
                events.extend(pending.after_send.drain(..));
                false
            } else {
                true
            }
        });
    }

    fn timer_sent(&mut self, timer: SentTimer, now: MonoTime) {
        match timer {
            SentTimer::Offer(key, generation, trigger) => {
                let matches_live_offer = self
                    .offered
                    .get(&key)
                    .is_some_and(|offer| !offer.withdrawing && offer.generation == generation);
                if !matches_live_offer {
                    return;
                }
                if trigger == OfferTrigger::MulticastFindResponse {
                    self.cancel_scheduled_offer(key, generation);
                }
                if let Some(offer) = self.offered.get_mut(&key)
                    && !offer.withdrawing
                    && offer.generation == generation
                {
                    offer.schedule.sent(now, trigger);
                }
            }
            SentTimer::StopOffer(key, generation) => {
                if let Some(offer) = self.offered.get(&key)
                    && offer.withdrawing
                    && offer.generation == generation
                {
                    self.offered.remove(&key);
                    self.offered_group_specs.retain(|(svc, _), _| *svc != key);
                    self.service_udp_ready.remove(&key);
                    self.provider_subscription_revision =
                        self.provider_subscription_revision.wrapping_add(1);
                }
            }
            SentTimer::StopSubscribe(key, group, counter, generation) => {
                let finalize = self.wanted.get_mut(&(key, group)).and_then(|wanted| {
                    if wanted.generation == generation
                        && wanted.counter == counter
                        && wanted.closing == Some(SubscriptionClose::Queued)
                    {
                        wanted.closing = Some(SubscriptionClose::Sent);
                        Some((wanted.closing_notify, wanted.attempt))
                    } else {
                        None
                    }
                });
                if let Some((notify, attempt)) = finalize
                    && (!notify
                        || self
                            .emit(SdEvent::Subscription {
                                key,
                                group,
                                generation,
                                attempt,
                                state: SubscriptionState::Closed,
                            })
                            .is_ok())
                {
                    self.wanted.remove(&(key, group));
                }
            }
            SentTimer::Subscribe(key, group, counter, generation, attempt, retry) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
                    && wanted.generation == generation
                    && wanted.attempt == attempt
                    && wanted.counter == counter
                    && wanted.awaiting_ack
                    && wanted.closing.is_none()
                {
                    wanted.sent_once = true;
                    wanted.pre_ack_eligible = true;
                    if retry {
                        wanted.retries = wanted.retries.saturating_add(1);
                    }
                    let delay = MonoDuration::saturating_from_millis(self.retry_delay_ms);
                    wanted.next_retry = Some(now.saturating_add(delay));
                }
            }
            SentTimer::Find(query, find_gen, (_, sent, base_ms, repetitions)) => {
                if self.find_timing.is_some()
                    && self.finds.contains(&query)
                    && self.active_find_generation.get(&query) == Some(&find_gen)
                {
                    if sent < repetitions {
                        let delay_ms = base_ms.saturating_mul(1u64 << sent);
                        let delay = MonoDuration::saturating_from_millis(delay_ms);
                        self.find_schedule.insert(
                            query,
                            (now.saturating_add(delay), sent + 1, base_ms, repetitions),
                        );
                    } else {
                        self.active_find_generation.remove(&query);
                    }
                }
            }
        }
    }

    fn timer_failed(&mut self, timer: SentTimer, now: MonoTime) {
        // Retry local write failures without consuming a protocol repetition
        // or busy-looping on a permanently unavailable destination.
        let retry_at = now.saturating_add(SEND_RETRY_BACKOFF);
        match timer {
            SentTimer::Offer(key, generation, OfferTrigger::Scheduled) => {
                if let Some(offer) = self.offered.get_mut(&key)
                    && !offer.withdrawing
                    && offer.generation == generation
                {
                    offer.schedule.send_failed(retry_at);
                }
            }
            SentTimer::StopSubscribe(key, group, counter, generation) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
                    && wanted.generation == generation
                    && wanted.counter == counter
                    && wanted.closing == Some(SubscriptionClose::Queued)
                {
                    wanted.closing = Some(SubscriptionClose::Pending);
                    wanted.next_retry = Some(retry_at);
                }
            }
            SentTimer::Subscribe(key, group, counter, generation, attempt, _) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
                    && wanted.generation == generation
                    && wanted.attempt == attempt
                    && wanted.counter == counter
                    && wanted.awaiting_ack
                    && wanted.closing.is_none()
                {
                    wanted.next_retry = Some(retry_at);
                }
            }
            SentTimer::Find(query, find_gen, (_, sent, base_ms, repetitions))
                if self.find_timing.is_some()
                    && self.finds.contains(&query)
                    && self.active_find_generation.get(&query) == Some(&find_gen) =>
            {
                self.find_schedule
                    .insert(query, (retry_at, sent, base_ms, repetitions));
            }
            _ => {}
        }
    }

    fn next_send_index(&self, now: MonoTime) -> Option<usize> {
        let mut seen_multicast = false;
        let mut seen_unicast = BTreeSet::new();
        self.outbound.iter().position(|packet| {
            if packet.target.ip().is_multicast() {
                if seen_multicast {
                    return false;
                }
                seen_multicast = true;
                self.multicast_session.in_flight.is_none()
                    && self.multicast_session.retry_at.is_none_or(|at| now >= at)
            } else {
                if !seen_unicast.insert(packet.target) {
                    return false;
                }
                let session = &self.peers[&packet.target].send;
                session.in_flight.is_none() && session.retry_at.is_none_or(|at| now >= at)
            }
        })
    }

    pub fn has_ready_transmit(&self, now: MonoTime) -> bool {
        self.next_send_index(now).is_some()
    }

    fn strip_cancelled_entries(&self, pending: &mut PendingPacket) {
        if pending.reply {
            return;
        }
        let offered = &self.offered;
        let finds = &self.finds;
        let active_find_generation = &self.active_find_generation;
        let find_enabled = self.find_timing.is_some();
        let wanted = &self.wanted;
        // Identify paired StopSubscribe entries belonging to cancelled Subscribe timers.
        let mut cancelled_indices = BTreeSet::new();
        for (idx, timer) in &pending.timers {
            match timer {
                SentTimer::Offer(key, generation, _) => {
                    if offered
                        .get(key)
                        .is_none_or(|o| o.withdrawing || o.generation != *generation)
                    {
                        cancelled_indices.insert(*idx);
                    }
                }
                SentTimer::Find(query, find_gen, _) => {
                    if !find_enabled
                        || !finds.contains(query)
                        || active_find_generation.get(query) != Some(find_gen)
                    {
                        cancelled_indices.insert(*idx);
                    }
                }
                SentTimer::Subscribe(key, group, counter, generation, attempt, _) => {
                    let active = wanted.get(&(*key, *group)).is_some_and(|w| {
                        w.generation == *generation
                            && w.attempt == *attempt
                            && w.counter == *counter
                            && w.awaiting_ack
                            && w.closing.is_none()
                    });
                    if !active {
                        cancelled_indices.insert(*idx);
                        if *idx > 0 {
                            let prev = &pending.packet.entries[*idx - 1];
                            if prev.kind == entry_type::SUBSCRIBE_EVENTGROUP
                                && prev.ttl == 0
                                && prev.service == key.service
                                && prev.instance == key.instance
                                && prev.major == key.major
                                && prev.group() == *group
                                && prev.counter() == *counter
                            {
                                cancelled_indices.insert(*idx - 1);
                            }
                        }
                    }
                }
                SentTimer::StopOffer(..) | SentTimer::StopSubscribe(..) => {}
            }
        }
        if !cancelled_indices.is_empty() {
            pending.retain_entries(|index, _| !cancelled_indices.contains(&index));
        }
    }

    /// Prepare the next eligible outbound datagram for immediate nonblocking transmission.
    ///
    /// At most one unconfirmed transmit attempt is permitted per Session sequence
    /// (multicast or per unicast peer). Reply ACKs are revalidated against exact
    /// registration generation, lease at `now`, UDP readiness, and captured
    /// transport association generations immediately before encoding.
    pub fn prepare_transmit(&mut self, now: MonoTime) -> Result<Option<TransmitAttempt>, SdError> {
        loop {
            let Some(index) = self.next_send_index(now) else {
                return Ok(None);
            };
            // Coalesced multicast Find and periodic Offers carry one Entry per
            // instance. The reply timer resets the interval only after a write.
            if let Some(pending) = self.outbound.get_mut(index) {
                let replies: BTreeSet<_> = pending
                    .timers
                    .iter()
                    .filter_map(|(_, timer)| {
                        if let SentTimer::Offer(
                            key,
                            offer_gen,
                            OfferTrigger::MulticastFindResponse,
                        ) = timer
                        {
                            Some((*key, *offer_gen))
                        } else {
                            None
                        }
                    })
                    .collect();
                let superseded: BTreeSet<_> = pending
                    .timers
                    .iter()
                    .filter_map(|(entry, timer)| match timer {
                        SentTimer::Offer(key, offer_gen, OfferTrigger::Scheduled)
                            if replies.contains(&(*key, *offer_gen)) =>
                        {
                            Some(*entry)
                        }
                        _ => None,
                    })
                    .collect();
                if !superseded.is_empty() {
                    pending.retain_entries(|entry, _| !superseded.contains(&entry));
                }
            }
            // Strip any entries invalidated while previously blocked/in-flight.
            {
                let mut pending = self.outbound.remove(index).unwrap();
                self.strip_cancelled_entries(&mut pending);
                if pending.packet.entries.is_empty() {
                    self.events.extend(pending.after_send.drain(..));
                    continue;
                }
                self.outbound.insert(index, pending);
            }
            // An ACK delayed by transport backpressure must not announce a
            // registration that expired, lost its association, or was withdrawn
            // while it was queued.
            let mut downgraded_diags = Vec::new();
            if let Some(pending) = self.outbound.get_mut(index)
                && pending.reply
            {
                let mut cancelled = Vec::new();
                for (entry_idx, entry) in pending.packet.entries.iter_mut().enumerate() {
                    if entry.kind != entry_type::SUBSCRIBE_EVENTGROUP_ACK || entry.ttl == 0 {
                        continue;
                    }
                    let key = ServiceKey {
                        service: entry.service,
                        instance: entry.instance,
                        major: entry.major,
                    };
                    let identity = (key, entry.group(), pending.target, entry.counter());
                    let expected = pending
                        .registrations
                        .iter()
                        .find_map(|(idx, reg)| (*idx == entry_idx).then_some(*reg));
                    let valid = self.provided.get(&identity).is_some_and(|registration| {
                        Some(registration.registration) == expected
                            && registration.valid_at(
                                now,
                                &self.service_udp_ready,
                                &self.active_associations,
                            )
                    });
                    if !valid {
                        downgraded_diags.push(SdDiagnostic::AckDowngradedToNack {
                            peer: pending.target,
                            key,
                            group: entry.group(),
                            counter: entry.counter(),
                        });
                        if let Some(registration) = self.provided.get_mut(&identity)
                            && Some(registration.registration) == expected
                            && registration.live
                        {
                            registration.live = false;
                            self.provider_subscription_revision =
                                self.provider_subscription_revision.wrapping_add(1);
                        }
                        entry.ttl = 0;
                        entry.first_count = 0;
                        entry.second_count = 0;
                        if let Some(registration) = expected {
                            cancelled.push(registration);
                        }
                    }
                }
                pending.after_send.retain(|event| match event {
                    SdEvent::Subscribed { registration, .. } => !cancelled.contains(registration),
                    _ => true,
                });
            }
            for diag in downgraded_diags {
                self.record_diagnostic(diag);
            }

            let pending = self.outbound.get_mut(index).unwrap();
            let target = pending.target;
            let reply = pending.reply;
            let session = if target.ip().is_multicast() {
                self.multicast_session
            } else {
                self.peers[&target].send
            };
            let mut packet = pending.packet.clone();
            packet.reboot = session.reboot;
            let bytes = packet.encode(session.next)?.encode()?;
            let id = TransmitId::new(self.next_transmit_id);
            self.next_transmit_id = self
                .next_transmit_id
                .checked_add(1)
                .expect("TransmitId overflow");
            pending.in_flight = Some(id);
            if target.ip().is_multicast() {
                self.multicast_session.in_flight = Some(id);
            } else {
                self.peers.get_mut(&target).unwrap().send.in_flight = Some(id);
            }
            return Ok(Some(TransmitAttempt {
                id,
                target,
                reply,
                session_id: session.next,
                reboot: session.reboot,
                bytes,
            }));
        }
    }

    /// Commit the actual transport write result for a prepared [`TransmitAttempt`].
    ///
    /// Duplicate or obsolete [`TransmitId`] completions are safely ignored without
    /// advancing Session IDs, mutating timers, or re-emitting events.
    pub fn complete_transmit(
        &mut self,
        id: TransmitId,
        outcome: TransmitOutcome,
        now: MonoTime,
    ) -> Result<TransmitCommit, SdError> {
        let Some(index) = self
            .outbound
            .iter()
            .position(|pending| pending.in_flight == Some(id))
        else {
            return Ok(TransmitCommit::IgnoredStale);
        };
        let target = self.outbound[index].target;
        let is_reply = self.outbound[index].reply;
        self.outbound[index].in_flight = None;
        if target.ip().is_multicast() {
            debug_assert_eq!(self.multicast_session.in_flight, Some(id));
            self.multicast_session.in_flight = None;
        } else {
            let send = &mut self.peers.get_mut(&target).unwrap().send;
            debug_assert_eq!(send.in_flight, Some(id));
            send.in_flight = None;
        }

        match outcome {
            TransmitOutcome::WouldBlock => Ok(TransmitCommit::Deferred),
            TransmitOutcome::Sent => {
                // PRS_SOMEIPSD_00157/00158/00255: advance only for an actually
                // sent message. Failed or blocked writes never consume IDs.
                if target.ip().is_multicast() {
                    self.multicast_session.sent();
                } else {
                    self.peers.get_mut(&target).unwrap().send.sent();
                }
                let sent = self.outbound.remove(index).unwrap();
                for (_, timer) in sent.timers {
                    self.timer_sent(timer, now);
                }
                for mut event in sent.after_send {
                    if let SdEvent::Subscribed {
                        registration,
                        endpoints,
                        initial,
                    } = &mut event
                    {
                        let Some(subscription) = self
                            .provided
                            .get_mut(&registration.identity())
                            .filter(|subscription| {
                                subscription.registration == *registration
                                    && subscription.valid_at(
                                        now,
                                        &self.service_udp_ready,
                                        &self.active_associations,
                                    )
                            })
                        else {
                            // Registration ended while the ACK was in-flight;
                            // never revive it or trigger stale initial values.
                            continue;
                        };
                        // A valid renewal can replace endpoints while the first
                        // ACK is blocked; use the current destination, not its snapshot.
                        *endpoints = subscription.endpoints.clone();
                        if *initial {
                            subscription.initial_retry_at = None;
                        }
                    }
                    self.emit(event)?;
                }
                Ok(TransmitCommit::Sent)
            }
            TransmitOutcome::Failed(kind) => {
                self.send_errors = self.send_errors.saturating_add(1);
                self.record_diagnostic(SdDiagnostic::TransmitFailed {
                    target,
                    reply: is_reply,
                    kind,
                });
                // A reply is an obligation of an already admitted request.
                // Keep its content, order, and Session ID across IO failure.
                if is_reply {
                    let retry_at = now.saturating_add(SEND_RETRY_BACKOFF);
                    self.peers.get_mut(&target).unwrap().send.retry_at = Some(retry_at);
                    return Ok(TransmitCommit::ReplyBackedOff);
                }
                let failed = self.outbound.remove(index).unwrap();
                for event in failed.after_send {
                    if !matches!(event, SdEvent::Subscribed { .. }) {
                        self.events.push_back(event);
                    }
                }
                for (_, timer) in failed.timers {
                    self.timer_failed(timer, now);
                }
                if !target.ip().is_multicast()
                    && self
                        .peers
                        .get(&target)
                        .is_some_and(|peer| !peer.received && !peer.send.sent)
                    && !self.outbound.iter().any(|packet| packet.target == target)
                {
                    self.peers.remove(&target);
                }
                Ok(TransmitCommit::Dropped)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn provide(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        minor: u32,
        ttl: u32,
        endpoints: Vec<OptionValue>,
        groups: Vec<u16>,
        config: OfferConfig,
    ) -> Result<(), SdError> {
        // SD 00500/00600/00601: active announcements use the configured
        // multicast group. Deployments use its port for the source by default.
        self.check_multicast_policy()?;
        // PRS_SOMEIPSD_00356 / PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422:
        // finite Offer TTL covers the cyclic interval; when cyclic_ms == 0
        // (silent Main Phase), TTL must be MAX_TTL (0xFFFFFF) so consumers do
        // not silently expire leases without periodic Offers.
        if ttl == 0
            || ttl > MAX_TTL
            || (config.schedule.cyclic_ms == 0 && ttl != MAX_TTL)
            || (config.schedule.cyclic_ms > 0
                && ttl != MAX_TTL
                && u64::from(ttl) * 1000 < config.schedule.cyclic_ms)
            || endpoints.len() > 15
        {
            return Err(WireError::Configuration.into());
        }
        // PRS_SOMEIPSD_00357: formal sender admission must not generate an
        // endpoint-less or otherwise invalid Offer, even for direct callers.
        let mut entry = Entry::service(
            entry_type::OFFER_SERVICE,
            key.service,
            key.instance,
            key.major,
            minor,
            ttl,
        );
        entry.first_count = endpoints.len() as u8;
        let endpoints = entry_options(
            &Packet {
                reboot: true,
                unicast: true,
                entries: Vec::new(),
                options: endpoints,
            },
            &entry,
        )?;
        if self.offered.contains_key(&key) {
            return Err(WireError::Configuration.into());
        }
        if self.offered.len() >= self.max_objects {
            return Err(SdError::ResourceExhausted);
        }
        validate_delay_range(config.response_min_ms, config.response_max_ms)?;
        let mut schedule = OfferScheduler::new(config.schedule)?;
        schedule.start(now);
        let generation = self.next_offer_generation;
        self.next_offer_generation = self.next_offer_generation.wrapping_add(1);
        self.offered.insert(
            key,
            Offered {
                generation,
                withdrawing: false,
                minor,
                ttl,
                endpoints,
                groups,
                multicast: BTreeMap::new(),
                schedule,
                response_range: (config.response_min_ms, config.response_max_ms),
            },
        );
        self.provider_subscription_revision = self.provider_subscription_revision.wrapping_add(1);
        Ok(())
    }

    /// Update capabilities without restarting Offer scheduling.
    pub fn set_multicast(
        &mut self,
        key: ServiceKey,
        group: u16,
        endpoint: SocketAddr,
        threshold: u32,
    ) -> Result<(), SdError> {
        if endpoint.is_ipv4() != self.local.is_ipv4()
            || !endpoint.ip().is_multicast()
            || endpoint.port() == 0
        {
            return Err(WireError::Configuration.into());
        }
        if let Some(o) = self.offered.get_mut(&key) {
            o.multicast.insert(
                group,
                MulticastDelivery {
                    endpoint,
                    threshold,
                },
            );
        }
        Ok(())
    }

    pub fn update_groups(&mut self, key: ServiceKey, groups: Vec<u16>) {
        if let Some(offered) = self.offered.get_mut(&key) {
            offered.groups = groups;
        }
    }

    pub fn withdraw(&mut self, key: ServiceKey) -> Result<(), SdError> {
        // PRS_SOMEIPSD_00434: service-down leaves Ready and sends only
        // StopOffer. An unsent scheduled Offer or queued Find response must
        // not advertise availability after this transition. Keep unrelated
        // coalesced Entries and their timer/registration positions intact.
        for pending in &mut self.outbound {
            if pending.in_flight.is_some() {
                continue;
            }
            pending.retain_entries(|_, entry| {
                !(entry.kind == entry_type::OFFER_SERVICE
                    && entry.ttl != 0
                    && (entry.service, entry.instance, entry.major)
                        == (key.service, key.instance, key.major))
            });
        }
        let events = &mut self.events;
        self.outbound.retain_mut(|pending| {
            if pending.in_flight.is_none() && pending.packet.entries.is_empty() {
                // Cleanup may have been deferred behind this peer's Offer.
                // Its event position was already reserved; transfer it rather
                // than lose it with the cancelled packet (no new capacity).
                events.extend(pending.after_send.drain(..));
                false
            } else {
                true
            }
        });
        self.delayed
            .retain(|(_, a)| !matches!(a, Delayed::Offer(k, _, _, _) if *k == key));
        self.offered_group_specs.retain(|(svc, _), _| *svc != key);
        self.service_udp_ready.remove(&key);
        if let Some(o) = self.offered.get_mut(&key) {
            // Withdrawal takes effect locally even if StopOffer cannot yet be
            // queued or transmitted. Retain the original Offer only to retry
            // that Stop, and release its bounded position after actual send.
            o.withdrawing = true;
            o.schedule.stop();
        }
        self.provided.retain(|(s, _, _, _), subscription| {
            if *s == key {
                subscription.live = false;
                false
            } else {
                true
            }
        });
        self.provider_subscription_revision = self.provider_subscription_revision.wrapping_add(1);
        if self.outbound.iter().any(|pending| {
            pending.target == self.target
                && pending.packet.entries.iter().any(|entry| {
                    entry.kind == entry_type::OFFER_SERVICE
                        && entry.ttl == 0
                        && (entry.service, entry.instance, entry.major)
                            == (key.service, key.instance, key.major)
                })
        }) {
            return Ok(());
        }
        if let Some(o) = self.offered.get(&key) {
            // PRS_SOMEIPSD_00364, PRS_SOMEIPSD_00840: StopOffer preserves
            // the offered identity and Options, changing only TTL to zero.
            let mut e = Entry::service(
                entry_type::OFFER_SERVICE,
                key.service,
                key.instance,
                key.major,
                o.minor,
                0,
            );
            let endpoints = o.endpoints.clone();
            let generation = o.generation;
            e.first_count = endpoints.len() as u8;
            self.queue_normal(vec![e], endpoints, self.target)?;
            self.track_send(self.target, SentTimer::StopOffer(key, generation));
        }
        Ok(())
    }

    /// `None` retains passive query intent without transmitting Find. Changing
    /// the policy cancels old queued Finds before starting the new Initial Wait.
    pub fn configure_find(
        &mut self,
        timing: Option<FindTiming>,
        now: MonoTime,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        if timing.is_some() {
            // SD 00501: active Find is multicast, not a configured unicast peer.
            self.check_multicast_policy()?;
        }
        if let Some(t) = timing
            && (t.initial_min_ms > t.initial_max_ms
                || t.initial_max_ms > MAX_DELAY_MS
                || t.repetition_base_ms == 0
                || t.repetitions > 16)
        {
            return Err(WireError::Configuration.into());
        }
        self.find_timing = timing;
        for query in self.finds.clone() {
            self.cancel_find(query);
            if !self.remote.iter().any(|(key, remote)| {
                remote.lease.valid(now) && Self::offer_identity_matches(query, *key)
            }) {
                self.start_find(now, query, sampler)?;
            }
        }
        Ok(())
    }

    fn start_find(
        &mut self,
        now: MonoTime,
        query: FindIdentity,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        if let Some(t) = self.find_timing {
            let delay = timing::sample_delay(t.initial_min_ms, t.initial_max_ms, sampler)?;
            let find_gen = self.next_find_generation;
            self.next_find_generation = self.next_find_generation.wrapping_add(1);
            self.active_find_generation.insert(query, find_gen);
            self.find_schedule.insert(
                query,
                (
                    now.saturating_add(delay),
                    0,
                    t.repetition_base_ms,
                    t.repetitions,
                ),
            );
        } else {
            self.active_find_generation.remove(&query);
            self.find_schedule.remove(&query);
        }
        Ok(())
    }

    pub fn find(
        &mut self,
        now: MonoTime,
        service: u16,
        instance: u16,
        major: u8,
        minor: u32,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        let query = (service, instance, major, minor);
        if !self.finds.contains(&query) && self.finds.len() >= self.max_objects {
            return Err(SdError::ResourceExhausted);
        }
        if !self.finds.contains(&query) {
            self.finds.push(query);
            self.start_find(now, query, sampler)?;
        }
        let known: Vec<_> = self
            .remote
            .iter()
            .filter(|(k, r)| r.lease.valid(now) && Self::offer_identity_matches(query, **k))
            .map(|(_, r)| r.clone())
            .collect();
        for remote in known {
            self.emit(SdEvent::Available(remote))?;
        }
        Ok(())
    }

    pub fn forget_query(&mut self, query: (u16, u16, u8, u32)) {
        self.finds.retain(|q| *q != query);
        self.cancel_find(query);
    }

    fn cancel_find(&mut self, query: FindIdentity) {
        self.find_schedule.remove(&query);
        self.active_find_generation.remove(&query);
        // A Find queued before Offer/StopOffer must not escape after the client
        // has left Searching. Other Entries retain their order and options.
        for pending in &mut self.outbound {
            if pending.in_flight.is_some() {
                continue;
            }
            pending.retain_entries(|_, entry| {
                entry.kind != entry_type::FIND_SERVICE
                    || (
                        entry.service,
                        entry.instance,
                        entry.major,
                        u32::from_be_bytes(entry.tail),
                    ) != query
            });
        }
        let events = &mut self.events;
        self.outbound.retain_mut(|pending| {
            if pending.in_flight.is_none() && pending.packet.entries.is_empty() {
                events.extend(pending.after_send.drain(..));
                false
            } else {
                true
            }
        });
    }

    fn stop_finding(&mut self, key: ServiceKey) {
        let queries: Vec<_> = self
            .finds
            .iter()
            .copied()
            .filter(|query| Self::offer_identity_matches(*query, key))
            .collect();
        for query in queries {
            self.cancel_find(query);
        }
    }

    pub fn release_service(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        let groups: Vec<_> = self
            .wanted
            .keys()
            .filter(|(k, _)| *k == key)
            .map(|(_, g)| *g)
            .collect();
        for group in groups {
            self.unsubscribe(now, key, group)?;
        }
        if !self
            .finds
            .iter()
            .any(|query| Self::offer_identity_matches(*query, key))
            && self.remote.contains_key(&key)
        {
            self.lose_remote(now, key, RemoteLoss::Released, sampler)?;
        }
        Ok(())
    }

    pub fn has_subscription(&self, key: ServiceKey, group: u16) -> bool {
        self.wanted
            .get(&(key, group))
            .is_some_and(|subscription| subscription.closing.is_none())
    }

    /// Whether `(key, group)` currently holds a closing `StopSubscribe` slot
    /// that has not yet completed wire transmission and closure notification.
    pub fn is_unsubscribing(&self, key: ServiceKey, group: u16) -> bool {
        self.wanted
            .get(&(key, group))
            .is_some_and(|subscription| subscription.closing.is_some())
    }

    /// Return the current protocol attempt and pre-ACK sample admission
    /// eligibility for `(key, group, generation)`, or `None` if no live
    /// non-closing subscription matches `generation`.
    ///
    /// `pre_ack_eligible` is `true` only after the current `(generation,
    /// attempt)` has completed wire transmission and while it is actively
    /// awaiting its ACK. It is `false` before send completion, after NACK /
    /// InvalidAck / TTL expiry / remote loss / closing, and after confirmation.
    pub fn subscription_attempt_state(
        &self,
        key: ServiceKey,
        group: u16,
        generation: SdSubscriptionGeneration,
    ) -> Option<SdSubscriptionAttemptState> {
        self.wanted.get(&(key, group)).and_then(|subscription| {
            (subscription.closing.is_none() && subscription.generation == generation).then_some(
                SdSubscriptionAttemptState {
                    attempt: subscription.attempt,
                    pre_ack_eligible: subscription.awaiting_ack && subscription.pre_ack_eligible,
                },
            )
        })
    }

    /// Bind an eventgroup to local receive endpoints for this remote boot.
    /// After a reboot, wait for Available and verify the new receive endpoints
    /// before binding again, even if the service still advertises the same IP.
    #[allow(clippy::too_many_arguments)]
    pub fn subscribe(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
        counter: u8,
        ttl: u32,
        endpoints: Vec<OptionValue>,
        allow_multicast: bool,
        sampler: &mut impl DelaySampler,
    ) -> Result<SdSubscriptionGeneration, SdError> {
        if ttl == 0 || ttl > MAX_TTL || counter > 15 || endpoints.len() > 15 {
            return Err(WireError::Configuration.into());
        }
        let remote = self
            .remote
            .get(&key)
            .filter(|remote| remote.lease.valid(now))
            .ok_or(WireError::Configuration)?;
        let peer = remote.peer;
        let monitor_ack = remote.multicast_offer;
        // Each caller supplies the complete eventgroup endpoint set. Transport
        // readiness is coordinated before this call, never by incrementally
        // merging partially ready receivers into a live subscription.
        if self.wanted.contains_key(&(key, group)) {
            return Err(WireError::Configuration.into());
        }
        let mut entry = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP,
            key.service,
            key.instance,
            key.major,
            group,
            counter,
            ttl,
        )?;
        entry.first_count = endpoints.len() as u8;
        let endpoints = entry_options(
            &Packet {
                reboot: true,
                unicast: true,
                entries: Vec::new(),
                options: endpoints,
            },
            &entry,
        )?;
        if self.wanted.len() >= self.max_objects
            || self.events.len() + self.deferred_events() >= self.max_objects
        {
            return Err(SdError::ResourceExhausted);
        }
        let wanted_generation = SdSubscriptionGeneration(self.next_wanted_generation);
        self.next_wanted_generation = self.next_wanted_generation.wrapping_add(1).max(1);
        let initial_attempt = SdSubscriptionAttempt(1);
        self.wanted.insert(
            (key, group),
            WantedSubscription {
                generation: wanted_generation,
                attempt: initial_attempt,
                peer,
                group,
                counter,
                ttl,
                endpoints,
                allow_multicast,
                local_ready: true,
                state: SubscriptionState::Pending,
                lease: Lease::Expired,
                next_retry: Some(now),
                sent_once: false,
                pre_ack_eligible: false,
                retries: 0,
                retry_exhausted_logged: false,
                awaiting_ack: true,
                monitor_ack,
                initial_requested: false,
                closing: None,
                closing_notify: true,
                multicast_endpoint: None,
            },
        );
        if let Err(error) = self.trigger_subscription(now, key, group, false, monitor_ack, sampler)
        {
            self.wanted.remove(&(key, group));
            self.delayed.retain(|(_, action)| {
                !matches!(action, Delayed::Subscribe(k, g, _, _, _) if *k == key && *g == group)
            });
            return Err(error);
        }
        self.emit(SdEvent::Subscription {
            key,
            group,
            generation: wanted_generation,
            attempt: initial_attempt,
            state: SubscriptionState::Pending,
        })?;
        Ok(wanted_generation)
    }

    fn trigger_subscription(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
        initial: bool,
        multicast: bool,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        self.wanted
            .get_mut(&(key, group))
            .ok_or(WireError::Configuration)?
            .initial_requested = initial;
        if multicast && self.subscription_response_range != (0, 0) {
            let (counter, generation) = {
                let s = self
                    .wanted
                    .get(&(key, group))
                    .ok_or(WireError::Configuration)?;
                (s.counter, s.generation)
            };
            if let Some((_, Delayed::Subscribe(_, _, _, _, pending_initial))) =
                self.delayed.iter_mut().find(|(_, a)| {
                    matches!(a, Delayed::Subscribe(k, g, c, wanted_gen, _) if *k == key && *g == group && *c == counter && *wanted_gen == generation)
                })
            {
                *pending_initial |= initial;
                self.wanted.get_mut(&(key, group)).unwrap().next_retry = None;
                return Ok(());
            }
            self.delayed.retain(
                |(_, a)| !matches!(a, Delayed::Subscribe(k, g, _, _, _) if *k == key && *g == group),
            );
            self.defer(
                now,
                Delayed::Subscribe(key, group, counter, generation, initial),
                sampler,
            )?;
            self.wanted.get_mut(&(key, group)).unwrap().next_retry = None;
            Ok(())
        } else {
            self.queue_subscription(now, key, group, initial, false)
        }
    }

    fn queue_subscription(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
        initial: bool,
        retry: bool,
    ) -> Result<(), SdError> {
        if self
            .remote
            .get(&key)
            .is_none_or(|remote| !remote.lease.valid(now))
        {
            return Err(WireError::Configuration.into());
        }
        let s = self
            .wanted
            .get(&(key, group))
            .ok_or(WireError::Configuration)?;
        let peer = s.peer;
        let opts = s.endpoints.clone();
        let mut entry = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP,
            key.service,
            key.instance,
            key.major,
            s.group,
            s.counter,
            s.ttl,
        )?;
        entry.first_count = opts.len() as u8;
        // PRS_SOMEIPSD_00463: recovery uses one ordered Stop/Subscribe pair.
        let entries = if initial {
            let mut stop = entry.clone();
            stop.ttl = 0;
            vec![stop, entry]
        } else {
            vec![entry]
        };
        let (counter, generation, attempt) = (s.counter, s.generation, s.attempt);
        self.queue_normal(entries, opts, peer)?;
        self.track_send(
            peer,
            SentTimer::Subscribe(key, group, counter, generation, attempt, retry),
        );
        self.wanted.get_mut(&(key, group)).unwrap().next_retry = None;
        Ok(())
    }

    pub fn request_initial_value(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
    ) -> Result<(), SdError> {
        // PRS_SOMEIPSD_00122/00463: a tracked Stop/Subscribe exchange.
        let s = self
            .wanted
            .get_mut(&(key, group))
            .filter(|wanted| wanted.closing.is_none())
            .ok_or(WireError::Configuration)?;
        let previous = (
            s.awaiting_ack,
            s.retries,
            s.next_retry,
            s.sent_once,
            s.pre_ack_eligible,
            s.attempt,
            s.initial_requested,
        );
        let (counter, peer) = (s.counter, s.peer);
        s.attempt = s.attempt.next();
        s.awaiting_ack = true;
        s.retries = 0;
        s.retry_exhausted_logged = false;
        s.sent_once = false;
        s.pre_ack_eligible = false;
        s.initial_requested = true;
        s.next_retry = Some(now);
        self.cancel_queued_subscription(key, group, counter, peer);
        self.delayed.retain(|(_, action)| {
            !matches!(action, Delayed::Subscribe(k, g, _, _, _) if *k == key && *g == group)
        });
        if let Err(error) = self.queue_subscription(now, key, group, true, false) {
            let s = self.wanted.get_mut(&(key, group)).unwrap();
            (
                s.awaiting_ack,
                s.retries,
                s.next_retry,
                s.sent_once,
                s.pre_ack_eligible,
                s.attempt,
                s.initial_requested,
            ) = previous;
            if s.awaiting_ack && s.next_retry.is_none() {
                s.next_retry = Some(now.saturating_add(SEND_RETRY_BACKOFF));
            }
            return Err(error);
        }
        Ok(())
    }

    fn cancel_queued_subscription(
        &mut self,
        key: ServiceKey,
        group: u16,
        counter: u8,
        peer: SocketAddr,
    ) {
        for pending in &mut self.outbound {
            if pending.target != peer || pending.in_flight.is_some() {
                continue;
            }
            let paired_stops: Vec<_> = pending
                .timers
                .iter()
                .filter_map(|(index, timer)| {
                    if matches!(
                        timer,
                        SentTimer::Subscribe(k, g, c, _, _, _)
                            if *k == key && *g == group && *c == counter
                    ) && *index > 0
                    {
                        let previous = &pending.packet.entries[index - 1];
                        if previous.kind == entry_type::SUBSCRIBE_EVENTGROUP
                            && previous.ttl == 0
                            && previous.service == key.service
                            && previous.instance == key.instance
                            && previous.major == key.major
                            && previous.group() == group
                            && previous.counter() == counter
                        {
                            return Some(index - 1);
                        }
                    }
                    None
                })
                .collect();
            pending.retain_entries(|index, entry| {
                !paired_stops.contains(&index)
                    && !(entry.kind == entry_type::SUBSCRIBE_EVENTGROUP
                        && entry.ttl != 0
                        && entry.service == key.service
                        && entry.instance == key.instance
                        && entry.major == key.major
                        && entry.group() == group
                        && entry.counter() == counter)
            });
        }
        let events = &mut self.events;
        self.outbound.retain_mut(|pending| {
            if pending.in_flight.is_none() && pending.packet.entries.is_empty() {
                events.extend(pending.after_send.drain(..));
                false
            } else {
                true
            }
        });
    }

    fn begin_unsubscribe(&mut self, key: ServiceKey, group: u16) {
        let Some(wanted) = self.wanted.get_mut(&(key, group)) else {
            return;
        };
        if wanted.closing.is_some() {
            return;
        }
        wanted.closing = Some(SubscriptionClose::Pending);
        wanted.awaiting_ack = false;
        wanted.pre_ack_eligible = false;
        wanted.attempt = wanted.attempt.next();
        wanted.next_retry = None;
        wanted.lease = Lease::Expired;
        wanted.multicast_endpoint = None;
        wanted.state = SubscriptionState::Closed;
        let (counter, peer) = (wanted.counter, wanted.peer);
        self.delayed.retain(|(_, action)| {
            !matches!(action, Delayed::Subscribe(k, g, _, _, _) if *k == key && *g == group)
        });
        self.cancel_queued_subscription(key, group, counter, peer);
    }

    fn finish_unsubscribe(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
        notify: bool,
    ) -> Result<(), SdError> {
        let Some(wanted) = self.wanted.get(&(key, group)) else {
            return Ok(());
        };
        if wanted.closing == Some(SubscriptionClose::Pending)
            && wanted.next_retry.is_none_or(|at| now >= at)
        {
            let (peer, counter, generation, endpoints) = (
                wanted.peer,
                wanted.counter,
                wanted.generation,
                wanted.endpoints.clone(),
            );
            let mut entry = Entry::eventgroup(
                entry_type::SUBSCRIBE_EVENTGROUP,
                key.service,
                key.instance,
                key.major,
                group,
                counter,
                0,
            )?;
            entry.first_count = endpoints.len() as u8;
            self.queue_normal(vec![entry], endpoints, peer)?;
            self.track_send(
                peer,
                SentTimer::StopSubscribe(key, group, counter, generation),
            );
            let wanted = self.wanted.get_mut(&(key, group)).unwrap();
            wanted.closing = Some(SubscriptionClose::Queued);
            wanted.next_retry = None;
        }
        if let Some((generation, attempt)) = self
            .wanted
            .get(&(key, group))
            .filter(|wanted| wanted.closing == Some(SubscriptionClose::Sent))
            .map(|wanted| (wanted.generation, wanted.attempt))
        {
            if notify {
                self.emit(SdEvent::Subscription {
                    key,
                    group,
                    generation,
                    attempt,
                    state: SubscriptionState::Closed,
                })?;
            }
            self.wanted.remove(&(key, group));
        }
        Ok(())
    }

    pub fn unsubscribe(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
    ) -> Result<(), SdError> {
        // End reception immediately, but retain this bounded slot until the
        // Stop actually leaves the socket and its local status can be queued.
        // Queue admission or write failure must not erase a protocol obligation.
        self.begin_unsubscribe(key, group);
        self.finish_unsubscribe(now, key, group, true)
    }

    /// Initiate graceful shutdown obligations (unsubscribe all wanted groups and
    /// withdraw all offered services).
    pub fn begin_shutdown(&mut self) {
        let subscriptions: Vec<_> = self.wanted.keys().copied().collect();
        for (key, group) in subscriptions {
            if let Some(wanted) = self.wanted.get_mut(&(key, group)) {
                wanted.closing_notify = false;
            }
            self.begin_unsubscribe(key, group);
        }
        let offered: Vec<_> = self.offered.keys().copied().collect();
        for key in offered {
            let _ = self.withdraw(key);
        }
    }

    /// Re-attempt queueing any remaining shutdown StopSubscribe/StopOffer obligations.
    pub fn step_shutdown(&mut self, now: MonoTime) {
        let closing: Vec<_> = self.wanted.keys().copied().collect();
        for (key, group) in closing {
            if let Some(wanted) = self.wanted.get_mut(&(key, group)) {
                wanted.closing_notify = false;
            }
            // The domain worker has stopped consuming engine events; only wire
            // obligations must complete during this final flush.
            let _ = self.finish_unsubscribe(now, key, group, false);
        }
        let offered: Vec<_> = self.offered.keys().copied().collect();
        for key in offered {
            let _ = self.withdraw(key);
        }
    }

    pub fn shutdown_complete(&self) -> bool {
        self.outbound.is_empty() && self.wanted.is_empty() && self.offered.is_empty()
    }

    /// Parse and filter one raw UDP datagram into ordered SD messages without mutating protocol state.
    pub fn parse_datagram(&mut self, d: &SdDatagram) -> Vec<Result<DecodedSdMessage, SdError>> {
        // A local loopback route may use an OS alias interface rather than the
        // interface owning 127.0.0.1. Loopback source and destination identify
        // this local-only scope.
        let local_loopback = self.local.ip().is_loopback()
            && d.source.ip().is_loopback()
            && d.destination.is_loopback();
        if !local_loopback
            && d.interface != 0
            && self.interface_index != 0
            && d.interface != self.interface_index
        {
            self.record_diagnostic(SdDiagnostic::DatagramFilteredInterface {
                peer: d.source,
                expected_if: self.interface_index,
                actual_if: d.interface,
            });
            return Vec::new();
        }
        if d.destination != self.local.ip() && d.destination != self.target.ip() {
            self.record_diagnostic(SdDiagnostic::DatagramFilteredDestination {
                peer: d.source,
                destination: d.destination,
            });
            return Vec::new();
        }
        // SD arrays may exceed the ordinary 1400-byte business payload policy.
        // The received UDP datagram bounds temporary parsing. Persistent
        // service/peer/subscription limits must not reject an entire legal SD
        // message before each positive Subscribe can receive its ACK/NACK.
        let mut out = Vec::new();
        let multicast = d.destination.is_multicast();
        for message in decode_datagram(&d.bytes, d.bytes.len(), Default::default()) {
            match message {
                Err(error) => {
                    self.record_diagnostic(SdDiagnostic::DecodeDiscardHeader {
                        peer: d.source,
                        error: error.clone(),
                    });
                    out.push(Err(SdError::from(error)));
                }
                Ok(m) => {
                    let array_bytes = m.payload.len().saturating_sub(12);
                    match Packet::decode(
                        &m,
                        array_bytes / someipx_wire::sd::ENTRY_BYTES,
                        array_bytes / 3,
                    ) {
                        Err(DecodeError::Discard(error)) => {
                            self.record_diagnostic(SdDiagnostic::DecodeDiscardPacket {
                                peer: d.source,
                                session: m.session_id,
                                error: error.clone(),
                            });
                            out.push(Err(SdError::from(error)));
                        }
                        Ok(packet) => {
                            out.push(Ok(DecodedSdMessage {
                                kind: DecodedMessageKind::Packet {
                                    packet,
                                    source: d.source,
                                    session: m.session_id,
                                    multicast,
                                },
                            }));
                        }
                        Err(DecodeError::RejectSubscriptions(replies)) => {
                            out.push(Ok(DecodedSdMessage {
                                kind: DecodedMessageKind::RejectSubscriptions {
                                    source: d.source,
                                    multicast,
                                    replies,
                                },
                            }));
                        }
                    }
                }
            }
        }
        out
    }

    /// Apply one decoded SD message to the protocol state machine at explicit `now`.
    pub fn apply_message(
        &mut self,
        now: MonoTime,
        message: DecodedSdMessage,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        match message.kind {
            DecodedMessageKind::Packet {
                packet,
                source,
                session,
                multicast,
            } => self.receive_packet(now, packet, source, session, multicast, sampler),
            DecodedMessageKind::RejectSubscriptions {
                source,
                multicast,
                replies,
            } => {
                if multicast || source == self.local {
                    return Ok(());
                }
                self.reserve_subscribe_replies(replies.len())?;
                if !self.admit_peer(source) {
                    self.peer_capacity_drops = self.peer_capacity_drops.saturating_add(1);
                    self.record_diagnostic(SdDiagnostic::PeerCapacityDrop {
                        peer: source,
                        multicast: false,
                        peers: self.peers.len(),
                        limit: self.max_objects,
                    });
                    return Ok(());
                }
                self.record_diagnostic(SdDiagnostic::MalformedSubscribeNack {
                    peer: source,
                    count: replies.len(),
                });
                for nack in replies {
                    self.queue_packet(vec![nack], Vec::new(), source, true)?;
                }
                Ok(())
            }
        }
    }

    /// Return the earliest monotonic protocol deadline across timers, leases,
    /// retries, and transmit backoffs.
    pub fn next_deadline(&self, now: MonoTime) -> Option<MonoTime> {
        let mut earliest: Option<MonoTime> = None;
        let mut consider = |at: MonoTime| {
            earliest = Some(match earliest {
                Some(current) => current.min(at),
                None => at,
            });
        };
        if let Some(at) = self.multicast_session.retry_at {
            consider(at);
        }
        for peer in self.peers.values() {
            if let Some(at) = peer.send.retry_at {
                consider(at);
            }
        }
        // A full ordinary queue can only make progress through socket writes.
        // Its overdue scheduling work is retained, but must not turn a blocked
        // socket into a zero-delay timer loop. Writable/readable readiness can
        // still wake the reactor; scheduling resumes as soon as space returns.
        let send_capacity =
            self.outbound.iter().filter(|packet| !packet.reply).count() < self.max_objects;
        for (key, offered) in &self.offered {
            if offered.withdrawing {
                let stop_already_queued = self.outbound.iter().any(|pending| {
                    pending.target == self.target
                        && pending.packet.entries.iter().any(|entry| {
                            entry.kind == entry_type::OFFER_SERVICE
                                && entry.ttl == 0
                                && (entry.service, entry.instance, entry.major)
                                    == (key.service, key.instance, key.major)
                        })
                });
                if !stop_already_queued {
                    return Some(now);
                }
            }
            if send_capacity && let Some(at) = offered.schedule.deadline() {
                consider(at);
            }
        }
        if send_capacity {
            for (at, _) in &self.delayed {
                consider(*at);
            }
            for (at, _, _, _) in self.find_schedule.values() {
                consider(*at);
            }
        }
        for remote in self.remote.values() {
            if let Some(at) = remote.lease.deadline() {
                consider(at);
            }
        }
        for subscription in self.provided.values() {
            if let Some(at) = subscription.initial_retry_at {
                consider(at);
            }
            if let Some(at) = subscription.lease.deadline() {
                consider(at);
            }
        }
        for (key, wanted) in &self.wanted {
            if send_capacity
                && wanted.closing == Some(SubscriptionClose::Pending)
                && let Some(at) = wanted.next_retry
            {
                consider(at);
            }
            if send_capacity
                && wanted.awaiting_ack
                && (!wanted.sent_once || wanted.retries < self.retry_max)
                && self.remote.contains_key(&key.0)
                && let Some(at) = wanted.next_retry
            {
                consider(at);
            }
        }
        earliest
    }

    pub fn send_retry_delay(&self, now: MonoTime, maximum: MonoDuration) -> MonoDuration {
        let mut delay = maximum;
        if let Some(at) = self.multicast_session.retry_at {
            delay = delay.min(at.saturating_duration_since(now));
        }
        for peer in self.peers.values() {
            if let Some(at) = peer.send.retry_at {
                delay = delay.min(at.saturating_duration_since(now));
            }
        }
        delay
    }

    pub fn next_delay(&self, now: MonoTime, maximum: MonoDuration) -> MonoDuration {
        match self.next_deadline(now) {
            Some(at) => maximum.min(at.saturating_duration_since(now)),
            None => maximum,
        }
    }

    /// Compute the exact wait timeout for an async readiness reactor.
    pub fn wait_timeout(&self, now: MonoTime, maximum: MonoDuration) -> MonoDuration {
        let send_ready = self.has_ready_transmit(now);
        if !self.outbound.is_empty() && !send_ready {
            self.send_retry_delay(now, maximum)
        } else if self.status().receive_paused {
            maximum
        } else {
            self.next_delay(now, maximum)
        }
    }

    fn lose_remote(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        cause: RemoteLoss,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        let Some(remote) = self.remote.get_mut(&key) else {
            return Ok(());
        };
        let peer = remote.peer;
        let first_loss = !self.remote_losses.contains_key(&key);
        let recorded = self.remote_losses.entry(key).or_insert(cause);
        if cause != RemoteLoss::Expired {
            *recorded = cause;
        }
        let cause = *recorded;
        // Keep an unusable record until every required notification has been
        // queued. Otherwise a full event queue would permanently lose the
        // only record from which runtime's stale route can be invalidated.
        remote.lease = Lease::Expired;
        // AUTOSAR R24-11 SD 00430/00435: withdrawal and reboot enter
        // Stopped; only TTL expiry starts Searching again. Record this before
        // notifications, whose bounded queue may require another timer pass.
        if cause != RemoteLoss::Expired {
            self.stop_finding(key);
        } else if first_loss {
            self.restart_find(now, key, sampler)?;
        }
        let groups: Vec<_> = self
            .wanted
            .keys()
            .filter(|(k, group)| *k == key && self.wanted[&(*k, *group)].closing.is_none())
            .map(|(_, group)| *group)
            .collect();
        self.delayed.retain(
            |(_, action)| !matches!(action, Delayed::Subscribe(k, _, _, _, _) if *k == key),
        );
        for group in &groups {
            let previous = &self.wanted[&(key, *group)];
            let (counter, peer) = (previous.counter, previous.peer);
            self.cancel_queued_subscription(key, *group, counter, peer);
            if let Some(s) = self.wanted.get_mut(&(key, *group)) {
                s.lease = Lease::Expired;
                s.multicast_endpoint = None;
                s.awaiting_ack = false;
                s.sent_once = false;
                s.pre_ack_eligible = false;
                s.attempt = s.attempt.next();
            }
        }
        for group in groups {
            let (state_now, generation, attempt) = {
                let wanted = &self.wanted[&(key, group)];
                (wanted.state.clone(), wanted.generation, wanted.attempt)
            };
            if state_now == SubscriptionState::Recovering {
                continue;
            }
            self.emit(SdEvent::Subscription {
                key,
                group,
                generation,
                attempt,
                state: SubscriptionState::Recovering,
            })?;
            self.wanted.get_mut(&(key, group)).unwrap().state = SubscriptionState::Recovering;
        }
        self.emit(SdEvent::Unavailable { key, peer, cause })?;
        if cause == RemoteLoss::Rebooted {
            // A new boot may advertise a different endpoint in this very datagram.
            // Runtime still owns the application's interest. It must select a
            // receiver for the new Offer before we advertise its local port.
            self.wanted
                .retain(|(service, _), binding| *service != key || binding.closing.is_some());
        }
        self.remote.remove(&key);
        self.remote_losses.remove(&key);
        Ok(())
    }

    fn restart_find(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        let queries: Vec<_> = self
            .finds
            .iter()
            .copied()
            .filter(|query| Self::offer_identity_matches(*query, key))
            .collect();
        for query in queries {
            self.start_find(now, query, sampler)?;
        }
        Ok(())
    }

    /// Process all protocol timers, leases, delayed responses, and retries due at `now`.
    pub fn tick(&mut self, now: MonoTime, sampler: &mut impl DelaySampler) -> Result<(), SdError> {
        let closing: Vec<_> = self
            .wanted
            .iter()
            .filter(|(_, wanted)| wanted.closing.is_some())
            .map(|(identity, _)| *identity)
            .collect();
        for (key, group) in closing {
            self.finish_unsubscribe(now, key, group, true)?;
        }
        let gone: Vec<_> = self
            .remote
            .iter()
            .filter(|(_, r)| !r.lease.valid(now))
            .map(|(k, _)| *k)
            .collect();
        for key in gone {
            self.lose_remote(now, key, RemoteLoss::Expired, sampler)?;
        }
        self.remove_inactive_provider_subscriptions(now)?;
        let withdrawing: Vec<_> = self
            .offered
            .iter()
            .filter(|(_, offer)| offer.withdrawing)
            .map(|(key, _)| *key)
            .collect();
        for key in withdrawing {
            self.withdraw(key)?;
        }
        for _ in 0..self.delayed.len() {
            let (at, action) = self.delayed.pop_front().unwrap();
            if at > now {
                self.delayed.push_back((at, action));
                continue;
            }
            match action {
                Delayed::Offer(key, generation, peer, force_multicast) => {
                    if self
                        .offered
                        .get(&key)
                        .is_some_and(|o| !o.withdrawing && o.generation == generation)
                        && let Err(error) = self.send_find_offer(now, key, peer, force_multicast)
                    {
                        self.delayed.push_back((
                            at,
                            Delayed::Offer(key, generation, peer, force_multicast),
                        ));
                        return Err(error);
                    }
                }
                Delayed::Subscribe(key, group, counter, generation, initial) => {
                    if self.wanted.get(&(key, group)).is_some_and(|s| {
                        s.generation == generation
                            && s.counter == counter
                            && s.awaiting_ack
                            && s.closing.is_none()
                    }) && self.remote.get(&key).is_some_and(|r| r.lease.valid(now))
                        && let Err(error) = self.queue_subscription(now, key, group, initial, false)
                    {
                        self.delayed.push_back((
                            at,
                            Delayed::Subscribe(key, group, counter, generation, initial),
                        ));
                        return Err(error);
                    }
                }
            }
        }
        let due: Vec<_> = self
            .find_schedule
            .iter()
            .filter(|(_, (deadline, _, _, _))| *deadline <= now)
            .map(|(q, _)| *q)
            .collect();
        for q in due {
            if self.find_timing.is_none()
                || self
                    .remote
                    .iter()
                    .any(|(k, r)| r.lease.valid(now) && Self::offer_identity_matches(q, *k))
            {
                self.find_schedule.remove(&q);
                self.active_find_generation.remove(&q);
                continue;
            }
            let Some(&find_gen) = self.active_find_generation.get(&q) else {
                self.find_schedule.remove(&q);
                continue;
            };
            let schedule = self.find_schedule[&q];
            self.queue_normal(
                vec![Entry::service(
                    entry_type::FIND_SERVICE,
                    q.0,
                    q.1,
                    q.2,
                    q.3,
                    someipx_wire::sd::FIND_TTL_PLACEHOLDER,
                )],
                Vec::new(),
                self.target,
            )?;
            self.track_send(self.target, SentTimer::Find(q, find_gen, schedule));
            self.find_schedule.remove(&q);
        }
        let offers: Vec<_> = self
            .offered
            .iter()
            .filter(|(_, offer)| offer.schedule.due(now))
            .map(|(key, _)| *key)
            .collect();
        for key in offers {
            self.queue_offer(key, OfferTrigger::Scheduled, self.target)?;
        }
        let initials: Vec<_> = self
            .provided
            .values()
            .filter_map(|subscription| {
                subscription
                    .initial_retry_at
                    .filter(|at| *at <= now)
                    .map(|_| (subscription.registration, subscription.endpoints.clone()))
            })
            .collect();
        for (registration, endpoints) in initials {
            self.emit(SdEvent::InitialValueRetry {
                registration,
                endpoints,
            })?;
            if let Some(subscription) = self.provided.get_mut(&registration.identity()) {
                subscription.initial_retry_at = None;
            }
        }
        let mut retry = Vec::new();
        let mut expired_client = Vec::new();
        let mut exhausted_diags = Vec::new();
        for ((key, group), s) in &mut self.wanted {
            if s.state == SubscriptionState::Active && !s.lease.valid(now) {
                expired_client.push((*key, *group));
            }
            // PRS_SOMEIPSD_00808: the limit counts retransmissions, not the
            // initial send; exhaustion alone is not a NACK and accepts a late
            // matching ACK while the same Offer/intent remain valid.
            if self.remote.contains_key(key)
                && s.awaiting_ack
                && s.next_retry.is_some_and(|at| now >= at)
            {
                if !s.sent_once || s.retries < self.retry_max {
                    let initial = s.initial_requested || (s.sent_once && s.monitor_ack);
                    retry.push((*key, *group, initial, s.sent_once));
                } else if !s.retry_exhausted_logged {
                    s.retry_exhausted_logged = true;
                    exhausted_diags.push(SdDiagnostic::SubscribeRetriesExhausted {
                        peer: s.peer,
                        key: *key,
                        group: *group,
                        retries: s.retries,
                    });
                }
            }
        }
        for diag in exhausted_diags {
            self.record_diagnostic(diag);
        }
        for (key, group) in expired_client {
            let (generation, attempt) = {
                let s = &self.wanted[&(key, group)];
                (s.generation, s.attempt)
            };
            self.emit(SdEvent::Subscription {
                key,
                group,
                generation,
                attempt,
                state: SubscriptionState::Expired,
            })?;
            // The lease is already unusable. Record the reported state only
            // after queue admission, so resource pressure cannot lose expiry.
            let s = self.wanted.get_mut(&(key, group)).unwrap();
            s.state = SubscriptionState::Expired;
            s.pre_ack_eligible = false;
            if !s.awaiting_ack {
                s.sent_once = false;
                s.attempt = s.attempt.next();
            }
        }
        for (key, group, initial, repeated) in retry {
            self.queue_subscription(now, key, group, initial, repeated)?;
        }
        Ok(())
    }

    // PRS_SOMEIPSD_00454 and SD §5.1.6: an expired registration or a lost
    // required association cannot occupy capacity between timer ticks. Queue the
    // removal notification before deleting its record so bounded event pressure
    // cannot silently lose the event needed to remove runtime's forwarding state.
    pub fn remove_inactive_provider_subscriptions(&mut self, now: MonoTime) -> Result<(), SdError> {
        let expired: Vec<_> = self
            .provided
            .iter()
            .filter(|(_, s)| !s.valid_at(now, &self.service_udp_ready, &self.active_associations))
            .map(|(k, _)| *k)
            .collect();
        for (key, group, peer, counter) in expired {
            self.emit_after_send(peer, SdEvent::Unsubscribed { key, group, peer })?;
            if let Some(mut subscription) = self.provided.remove(&(key, group, peer, counter)) {
                subscription.live = false;
                self.provider_subscription_revision =
                    self.provider_subscription_revision.wrapping_add(1);
            }
        }
        Ok(())
    }

    pub fn initial_offer_matches(query: (u16, u16, u8, u32), key: ServiceKey, minor: u32) -> bool {
        let (s, i, major, min) = query;
        (s == key.service)
            && (i == 0xffff || i == key.instance)
            && (major == 0xff || major == key.major)
            && (min == 0xffff_ffff || minor == min)
    }

    // PRS_SOMEIPSD_00827: after initial admission the instance identity,
    // not its current Minor Version, owns subsequent Offers and StopOffers.
    pub fn offer_identity_matches(query: (u16, u16, u8, u32), key: ServiceKey) -> bool {
        query.0 == key.service
            && (query.1 == 0xffff || query.1 == key.instance)
            && (query.2 == 0xff || query.2 == key.major)
    }

    // PRS_SOMEIPSD_00825: a received Find is exact except for explicit wildcards.
    pub fn find_matches(query: (u16, u16, u8, u32), key: ServiceKey, minor: u32) -> bool {
        let (service, instance, major, requested_minor) = query;
        (service == 0xffff || service == key.service)
            && (instance == 0xffff || instance == key.instance)
            && (major == 0xff || major == key.major)
            && (requested_minor == u32::MAX || requested_minor == minor)
    }

    fn offer_endpoints_usable(&self, key: ServiceKey, options: &[OptionValue]) -> bool {
        let local_v4 = self.local.is_ipv4();
        let Some(req) = self.offer_requirements.get(&key) else {
            return options.iter().any(|option| {
                option
                    .endpoint()
                    .is_ok_and(|(ip, _, _)| ip.is_ipv4() == local_v4)
            });
        };
        let watch_only = !req.udp_required && !req.tcp_required;
        let mut has_udp = false;
        let mut has_tcp = false;
        for option in options {
            if !matches!(
                option.kind,
                option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
            ) {
                continue;
            }
            let Ok((ip, port, protocol)) = option.endpoint() else {
                return false;
            };
            if port == 0
                || ip.is_ipv4() != local_v4
                || (protocol == ip_protocol::UDP && !req.udp_required && !watch_only)
                || (protocol == ip_protocol::TCP && !req.tcp_required && !watch_only)
            {
                continue;
            }
            match protocol {
                ip_protocol::UDP => has_udp = true,
                ip_protocol::TCP => has_tcp = true,
                _ => return false,
            }
        }
        if (req.udp_required && !has_udp) || (req.tcp_required && !has_tcp) {
            return false;
        }
        has_udp || has_tcp
    }

    fn validate_provider_subscription(
        &self,
        key: ServiceKey,
        group: u16,
        opts: &[OptionValue],
        fixed_multicast: bool,
    ) -> Option<(bool, Vec<(AssociationKey, AssociationGeneration)>)> {
        let Some(spec) = self.offered_group_specs.get(&(key, group)) else {
            return Some((false, Vec::new()));
        };
        let local_v4 = self.local.is_ipv4();
        let udp_ready = self.service_udp_ready.get(&key).copied().unwrap_or(false);
        let mut requires_udp_ready = false;
        let mut associations = Vec::new();
        for transport in &spec.transports {
            if *transport == ProviderTransport::Dtls
                && opts.iter().any(|option| {
                    matches!(
                        option.kind,
                        option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
                    )
                })
            {
                return None;
            }
            // PRS_SOMEIPSD_00810: configured fixed server multicast for a plain
            // non-Field UDP event requires no client unicast destination.
            if *transport == ProviderTransport::Udp && !spec.has_udp_field && fixed_multicast {
                if !udp_ready {
                    return None;
                }
                requires_udp_ready = true;
                continue;
            }
            let mut matched = false;
            for option in opts.iter().filter(|option| {
                matches!(
                    option.kind,
                    option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
                )
            }) {
                let Ok((ip, port, protocol)) = option.endpoint() else {
                    continue;
                };
                if ip.is_ipv4() != local_v4 {
                    continue;
                }
                let expected_proto = match transport {
                    ProviderTransport::Udp | ProviderTransport::Dtls => ip_protocol::UDP,
                    ProviderTransport::Tcp | ProviderTransport::Tls => ip_protocol::TCP,
                };
                if protocol != expected_proto {
                    continue;
                }
                if *transport == ProviderTransport::Udp {
                    if udp_ready {
                        requires_udp_ready = true;
                        matched = true;
                        break;
                    }
                    continue;
                }
                let peer = scope_endpoint(ip, port, self.interface_index);
                let assoc_key = AssociationKey {
                    service: key,
                    peer,
                    transport: *transport,
                };
                if let Some(&assoc_gen) = self.active_associations.get(&assoc_key) {
                    associations.push((assoc_key, assoc_gen));
                    matched = true;
                    break;
                }
            }
            if !matched {
                return None;
            }
        }
        Some((requires_udp_ready, associations))
    }

    fn reserve_subscribe_replies(&self, replies: usize) -> Result<(), SdError> {
        let usage = self.reply_usage();
        if replies > REPLY_ENTRIES_CAPACITY.saturating_sub(usage.entries)
            || replies * MAX_ACK_REPLY_BYTES > REPLY_BYTES_CAPACITY.saturating_sub(usage.bytes)
        {
            return Err(SdError::ResourceExhausted);
        }
        Ok(())
    }

    fn receive_packet(
        &mut self,
        now: MonoTime,
        packet: Packet,
        source: SocketAddr,
        session: u16,
        multicast: bool,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        let sender = Sender {
            datagram_ip: source.ip(),
            sd: resolve_sender(&packet, source, self.interface_index),
        };
        let source = sender.sd;
        // SD 00549/00556: an applicable first SD Endpoint Option replaces the
        // physical source for sender identity, including loop suppression.
        if source == self.local {
            return Ok(());
        }
        // PRS_SOMEIPSD_00843: no Entry from a peer without unicast support may
        // trigger a unicast response. Header reboot detection remains valid for
        // an existing relation, but ignored Entries do not create new peers.
        let accept_flag_zero_find = self.reply_to_find_without_unicast_flag
            && packet
                .entries
                .iter()
                .any(|entry| entry.kind == entry_type::FIND_SERVICE);
        if !packet.unicast && !accept_flag_zero_find && !self.peers.contains_key(&source) {
            self.record_diagnostic(SdDiagnostic::PacketIgnoredUnicastFlagZero {
                peer: source,
                multicast,
            });
            return Ok(());
        }
        let replies = if multicast || !packet.unicast {
            0
        } else {
            packet
                .entries
                .iter()
                .filter(|entry| entry.kind == entry_type::SUBSCRIBE_EVENTGROUP && entry.ttl != 0)
                .count()
        };
        self.reserve_subscribe_replies(replies)?;
        // Reserve both receive histories and the outgoing counter together.
        // Capacity is a peer admission boundary, not a reason to lose a reply
        // after accepting a known peer's Subscribe (product PR-021/059).
        if !self.admit_peer(source) {
            self.peer_capacity_drops = self.peer_capacity_drops.saturating_add(1);
            self.record_diagnostic(SdDiagnostic::PeerCapacityDrop {
                peer: source,
                multicast,
                peers: self.peers.len(),
                limit: self.max_objects,
            });
            return Ok(());
        }
        let peer = self.peers.get_mut(&source).unwrap();
        peer.received = true;
        let mut first_error = None;
        if peer.history[usize::from(multicast)].observe(packet.reboot, session)? {
            self.delayed.retain(|(_, action)| match action {
                Delayed::Offer(_, _, peer, _) => *peer != source,
                Delayed::Subscribe(k, g, _, _, _) => {
                    self.wanted.get(&(*k, *g)).is_none_or(|s| s.peer != source)
                }
            });
            let gone: Vec<_> = self
                .remote
                .iter()
                .filter(|(_, r)| r.peer == source)
                .map(|(k, _)| *k)
                .collect();
            let gone_count = gone.len();
            // PRS_SOMEIPSD_00449: reboot has the same recovery effects as
            // StopOffer before any Entries from the new boot are processed.
            for key in gone {
                if let Err(error) = self.lose_remote(now, key, RemoteLoss::Rebooted, sampler) {
                    first_error.get_or_insert(error);
                }
            }
            let mut revoked_subs = 0usize;
            self.provided.retain(|(_, _, peer, _), subscription| {
                if *peer == source {
                    subscription.live = false;
                    revoked_subs += 1;
                    false
                } else {
                    true
                }
            });
            self.record_diagnostic(SdDiagnostic::PeerRebooted {
                peer: source,
                multicast,
                session,
                lost_offers: gone_count,
                revoked_subs,
            });
            if revoked_subs > 0 {
                self.provider_subscription_revision =
                    self.provider_subscription_revision.wrapping_add(1);
            }
            if let Err(error) = self.emit(SdEvent::PeerRestarted(source)) {
                first_error.get_or_insert(error);
            }
        }
        if !packet.unicast && !accept_flag_zero_find {
            return first_error.map_or(Ok(()), Err);
        }
        let mut stopped = Vec::new();
        for entry in &packet.entries {
            if !packet.unicast && entry.kind != entry_type::FIND_SERVICE {
                continue;
            }
            if let Err(error) = self.receive_entry(
                &packet,
                entry,
                sender,
                multicast,
                now,
                &mut stopped,
                sampler,
            ) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    #[allow(clippy::too_many_arguments)]
    fn receive_entry(
        &mut self,
        packet: &Packet,
        e: &Entry,
        sender: Sender,
        multicast: bool,
        now: MonoTime,
        stopped: &mut Vec<(ServiceKey, u16, SocketAddr, u8)>,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        let source = sender.sd;
        // PRS_SOMEIPSD_00472: subscription Entries received over multicast
        // have no subscription effect, including Stops, ACKs and NACKs.
        if multicast
            && matches!(
                e.kind,
                entry_type::SUBSCRIBE_EVENTGROUP | entry_type::SUBSCRIBE_EVENTGROUP_ACK
            )
        {
            self.record_diagnostic(SdDiagnostic::EntryIgnoredMulticastSubscription {
                peer: source,
                kind: e.kind,
                key: ServiceKey {
                    service: e.service,
                    instance: e.instance,
                    major: e.major,
                },
                group: e.group(),
            });
            return Ok(());
        }
        let options = entry_options(packet, e);
        let key = ServiceKey {
            service: e.service,
            instance: e.instance,
            major: e.major,
        };
        match e.kind {
            entry_type::FIND_SERVICE => {
                if let Err(err) = options {
                    self.record_diagnostic(SdDiagnostic::FindIgnoredInvalidOptions {
                        peer: source,
                        key,
                        error: err,
                    });
                    return Ok(());
                } // PRS_SOMEIPSD_00232
                let minor = u32::from_be_bytes(e.tail);
                let matches: Vec<_> = self
                    .offered
                    .iter()
                    .filter(|(k, o)| {
                        // PRS_SOMEIPSD_00839: ignore Find throughout Initial Wait.
                        !o.withdrawing
                            && !o.schedule.in_initial_wait()
                            && Self::find_matches(
                                (e.service, e.instance, e.major, minor),
                                **k,
                                o.minor,
                            )
                    })
                    .map(|(key, o)| (*key, o.generation))
                    .collect();
                for (key, generation) in matches {
                    if multicast {
                        self.defer(
                            now,
                            Delayed::Offer(key, generation, source, !packet.unicast),
                            sampler,
                        )?;
                    } else {
                        self.send_find_offer(now, key, source, !packet.unicast)?;
                    }
                }
            }
            entry_type::OFFER_SERVICE => {
                let options = match options {
                    Ok(options) => options,
                    Err(err) => {
                        self.record_diagnostic(SdDiagnostic::OfferIgnoredInvalidOptions {
                            peer: source,
                            key,
                            ttl: e.ttl,
                            error: err,
                        });
                        return Ok(());
                    }
                }; // PRS_SOMEIPSD_00233
                if e.ttl == 0 {
                    if self
                        .remote
                        .get(&key)
                        .is_none_or(|remote| remote.peer == source)
                    {
                        self.stop_finding(key);
                        self.lose_remote(now, key, RemoteLoss::Withdrawn, sampler)?;
                    }
                    return Ok(());
                }
                // PRS_SOMEIPSD_00130, PRS_SOMEIPSD_00233: a structurally valid
                // but unusable Offer must not replace cached endpoints, refresh
                // their TTL, or start subscriptions.
                if !self.offer_endpoints_usable(key, &options) {
                    self.record_diagnostic(SdDiagnostic::OfferRejectedUnusableEndpoint {
                        key,
                        options: options.len(),
                    });
                    return Ok(());
                }
                // A refreshed Offer must not overwrite a pending expiry or
                // withdrawal notification. Finish that loss first; if event
                // space is still full, the peer's next Offer can retry.
                if self
                    .remote
                    .get(&key)
                    .is_some_and(|remote| !remote.lease.valid(now))
                {
                    self.lose_remote(now, key, RemoteLoss::Expired, sampler)?;
                }
                let minor = u32::from_be_bytes(e.tail);
                if !self.remote.contains_key(&key)
                    && !self
                        .finds
                        .iter()
                        .any(|q| Self::initial_offer_matches(*q, key, minor))
                {
                    return Ok(());
                }
                if !self.remote.contains_key(&key) && self.remote.len() >= self.max_objects {
                    self.record_diagnostic(SdDiagnostic::OfferRejectedCapacity {
                        peer: source,
                        key,
                        limit: self.max_objects,
                    });
                    return Err(SdError::ResourceExhausted);
                }
                if let Some(existing) = self.remote.get(&key).filter(|r| r.peer != source) {
                    self.record_diagnostic(SdDiagnostic::OfferRejectedPeerConflict {
                        peer: source,
                        existing_peer: existing.peer,
                        key,
                    });
                    return Err(WireError::Configuration.into());
                }
                let r = RemoteService {
                    key,
                    minor,
                    peer: source,
                    endpoints: options,
                    lease: Lease::from_ttl(now, e.ttl)?,
                    multicast_offer: multicast,
                };
                let changed = self.remote.get(&key).is_none_or(|previous| {
                    previous.minor != r.minor || previous.endpoints != r.endpoints
                });
                // Do not commit endpoints/TTL when the corresponding
                // availability change cannot be delivered to runtime.
                if changed && self.events.len() + self.deferred_events() >= self.max_objects {
                    return Err(SdError::ResourceExhausted);
                }
                self.remote.insert(key, r.clone());
                self.stop_finding(key);
                if changed {
                    self.emit(SdEvent::Available(r))?;
                }
                let groups: Vec<_> = self
                    .wanted
                    .keys()
                    .filter(|(k, group)| *k == key && self.wanted[&(*k, *group)].closing.is_none())
                    .map(|(_, g)| *g)
                    .collect();
                for group in groups {
                    let previous = &self.wanted[&(key, group)];
                    let (counter, peer) = (previous.counter, previous.peer);
                    self.cancel_queued_subscription(key, group, counter, peer);
                    let s = self.wanted.get_mut(&(key, group)).unwrap();
                    // PRS_SOMEIPSD_00449: every Offer renews requested groups.
                    // PRS_SOMEIPSD_00577: a unicast-triggered attempt does not
                    // cause a Stop pair on the first following multicast Offer.
                    let initial = s.awaiting_ack
                        && (s.initial_requested || (s.sent_once && multicast && s.monitor_ack));
                    s.attempt = s.attempt.next();
                    s.monitor_ack = multicast;
                    s.peer = source;
                    s.awaiting_ack = true;
                    s.retries = 0;
                    s.retry_exhausted_logged = false;
                    s.sent_once = false;
                    s.pre_ack_eligible = false;
                    s.next_retry = Some(now);
                    self.trigger_subscription(now, key, group, initial, multicast, sampler)?;
                }
            }
            entry_type::SUBSCRIBE_EVENTGROUP => {
                let group = e.group();
                let counter = e.counter();
                let sk = (key, group, source, counter);
                let options_valid = options.is_ok();
                let mut opts = options.unwrap_or_default();
                if e.ttl == 0 {
                    if !options_valid {
                        self.record_diagnostic(SdDiagnostic::StopSubscribeIgnoredInvalidOptions {
                            peer: source,
                            key,
                            group,
                            counter,
                        });
                        return Ok(());
                    }
                    if let Some(subscription) = self.provided.get_mut(&sk) {
                        subscription.live = false;
                        self.provider_subscription_revision =
                            self.provider_subscription_revision.wrapping_add(1);
                    }
                    stopped.push(sk);
                    self.remove_inactive_provider_subscriptions(now)?;
                    return Ok(());
                }
                // PRS_SOMEIPSD_00234: bad referenced Options produce NACK.
                // PRS_SOMEIPSD_00126..00129: unknown service/instance/major/group
                // cannot acquire a subscription.
                // An SD Endpoint Option can select the ACK destination, but cannot
                // authorize forwarding events to a different business address.
                let fixed_multicast = self
                    .offered
                    .get(&key)
                    .and_then(|o| o.multicast.get(&group))
                    .is_some_and(|m| m.threshold == 1);
                let trusted = opts.iter().all(|option| {
                    option.endpoint().is_ok_and(|(ip, _, _)| {
                        (ip.is_multicast() && fixed_multicast)
                            || ip == sender.datagram_ip
                            || (ip != self.local.ip()
                                && self.allowed_subscriber_addresses.contains(&ip))
                    })
                });
                let offered = self
                    .offered
                    .get(&key)
                    .is_some_and(|o| !o.withdrawing && o.groups.contains(&group));
                let has_endpoint =
                    match self.offered.get(&key).and_then(|o| o.multicast.get(&group)) {
                        Some(policy) if policy.threshold == 1 => true,
                        Some(_) => opts.iter().any(|option| {
                            matches!(
                                option.kind,
                                option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
                            ) && option
                                .endpoint()
                                .is_ok_and(|(_, _, protocol)| protocol == ip_protocol::UDP)
                        }),
                        None => opts.iter().any(|option| {
                            matches!(
                                option.kind,
                                option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
                            )
                        }),
                    };
                let pre_valid = options_valid && trusted && offered && has_endpoint;
                let captured = pre_valid
                    .then(|| {
                        self.validate_provider_subscription(key, group, &opts, fixed_multicast)
                    })
                    .flatten();
                let valid = captured.is_some();
                // Reclaim expired registrations before checking acceptance.
                // If the bounded event queue is full, keep their records for
                // a later pass but still send the mandatory negative ACK.
                let _ = self.remove_inactive_provider_subscriptions(now);
                let previous_registration = self
                    .provided
                    .get(&sk)
                    .filter(|subscription| {
                        subscription.valid_at(
                            now,
                            &self.service_udp_ready,
                            &self.active_associations,
                        )
                    })
                    .map(|subscription| subscription.registration);
                let registration = previous_registration.or_else(|| {
                    self.next_provider_registration.map(|generation| {
                        ProviderRegistration::with_generation(
                            key, group, source, counter, generation,
                        )
                    })
                });
                let capacity = (self.provided.contains_key(&sk)
                    || self.provided.len() < self.max_objects)
                    && self.events.len() + self.deferred_events() < self.max_objects
                    && registration.is_some();
                if !(valid && capacity) {
                    let reason = if !options_valid {
                        SubscribeNackReason::InvalidOptions
                    } else if !trusted {
                        SubscribeNackReason::UntrustedPeer
                    } else if !offered {
                        SubscribeNackReason::ServiceOrGroupUnavailable
                    } else if !has_endpoint {
                        SubscribeNackReason::MissingEndpoint
                    } else if !valid {
                        SubscribeNackReason::TransportOrAssociationNotReady
                    } else {
                        SubscribeNackReason::CapacityExhausted
                    };
                    self.record_diagnostic(SdDiagnostic::SubscribeNack {
                        reason,
                        peer: source,
                        key,
                        group,
                        counter,
                    });
                }
                // PRS_SOMEIPSD_00462: one ACK/NACK for each positive Subscribe.
                let mut ack = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                    key.service,
                    key.instance,
                    key.major,
                    group,
                    counter,
                    if valid && capacity { e.ttl } else { 0 },
                )?;
                let mut ack_options = Vec::new();
                if valid
                    && capacity
                    && let Some(address) = self
                        .offered
                        .get(&key)
                        .and_then(|o| o.multicast.get(&group))
                        .filter(|policy| policy.threshold != 0)
                {
                    // Announce a potentially used server multicast endpoint
                    // before crossing the threshold, so existing clients are
                    // already listening when a later subscriber changes fanout.
                    ack_options.push(OptionValue::ip(
                        address.endpoint.ip(),
                        address.endpoint.port(),
                        false,
                        true,
                    ));
                }
                ack.first_count = ack_options.len() as u8;
                self.queue_packet(vec![ack], ack_options, source, true)?;
                // PRS_SOMEIPSD_00571: each group registration owns its initial.
                // PRS_SOMEIPSD_00572: optional cross-group deduplication is not selected.
                if valid && capacity {
                    // An ignored client multicast option must not become a destination
                    // later if the configured provider threshold changes.
                    if fixed_multicast {
                        opts.retain(|o| {
                            !matches!(
                                o.kind,
                                option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
                            )
                        });
                    }
                    let registration = registration.unwrap();
                    let lease = Lease::from_ttl(now, e.ttl)?;
                    let (requires_udp_ready, required_associations) = captured.unwrap();
                    if previous_registration.is_none() {
                        self.next_provider_registration = registration.generation().checked_add(1);
                    }
                    let pending = self
                        .outbound
                        .iter_mut()
                        .rev()
                        .find(|packet| packet.target == source && packet.in_flight.is_none())
                        .expect("accepted ACK is queued");
                    pending
                        .registrations
                        .push((pending.packet.entries.len() - 1, registration));
                    if let Some(binding) = self.static_subscribers.get_mut(&(key, group, source)) {
                        binding.overridden = true;
                    }
                    let initial = self.provided.get(&sk).is_none_or(|s| {
                        !s.valid_at(now, &self.service_udp_ready, &self.active_associations)
                    }) || stopped.contains(&sk);
                    // PRS_SOMEIPSD_00121, PRS_SOMEIPSD_00122: consume
                    // preceding Stops once. A further valid renewal in this
                    // message must not replay Field initial values again.
                    stopped.retain(|previous| previous != &sk);
                    let initial_retry_at = if initial {
                        None
                    } else {
                        self.provided.get(&sk).and_then(|s| s.initial_retry_at)
                    };
                    self.provided.insert(
                        sk,
                        ProviderSubscription {
                            registration,
                            live: true,
                            lease,
                            requires_udp_ready,
                            required_associations,
                            initial_retry_at,
                            endpoints: opts.clone(),
                        },
                    );
                    self.provider_subscription_revision =
                        self.provider_subscription_revision.wrapping_add(1);
                    self.emit_after_send(
                        source,
                        SdEvent::Subscribed {
                            registration,
                            endpoints: opts,
                            initial,
                        },
                    )?;
                }
            }
            entry_type::SUBSCRIBE_EVENTGROUP_ACK => {
                let group = e.group();
                // PRS_SOMEIPSD_00449: an expired/withdrawn Offer cannot
                // authorize a late ACK, even before the next expiry tick.
                if self
                    .remote
                    .get(&key)
                    .is_none_or(|remote| remote.peer != source || !remote.lease.valid(now))
                {
                    self.record_diagnostic(
                        SdDiagnostic::SubscribeAckIgnoredUnknownOrExpiredRemote {
                            peer: source,
                            key,
                            group,
                            counter: e.counter(),
                        },
                    );
                    return Ok(());
                }
                let Some(wanted) = self.wanted.get(&(key, group)) else {
                    return Ok(());
                };
                if wanted.peer != source
                    || wanted.counter != e.counter()
                    || !wanted.awaiting_ack
                    || !wanted.sent_once
                {
                    self.record_diagnostic(SdDiagnostic::SubscribeAckIgnoredMismatch {
                        peer: source,
                        expected_peer: wanted.peer,
                        key,
                        group,
                        counter: e.counter(),
                        expected_counter: wanted.counter,
                        awaiting_ack: wanted.awaiting_ack,
                        sent_once: wanted.sent_once,
                    });
                    return Ok(());
                }
                // Validate before changing any state or publishing an endpoint.
                // PRS_SOMEIPSD_00235: a bad ACK is processed as unsuccessful.
                let usable = options.as_ref().is_ok_and(|options| {
                    wanted.local_ready
                        && (options.is_empty() || wanted.allow_multicast)
                        && options.iter().all(|option| {
                            matches!(
                                option.kind,
                                option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
                            ) && option
                                .endpoint()
                                .is_ok_and(|(ip, _, _)| ip.is_ipv4() == self.local.is_ipv4())
                                && wanted.endpoints.iter().any(|e| {
                                    e.endpoint().is_ok_and(|(_, _, p)| p == ip_protocol::UDP)
                                })
                        })
                });
                // PRS_SOMEIPSD_00132, PRS_SOMEIPSD_00235: reserve room for the
                // entire ACK outcome before publishing an endpoint or marking
                // the subscription Active.
                let free_events = self
                    .max_objects
                    .saturating_sub(self.events.len() + self.deferred_events());
                if free_events == 0 {
                    return Err(SdError::ResourceExhausted);
                }
                let multicast_endpoint = options
                    .as_ref()
                    .ok()
                    .and_then(|options| options.first())
                    .and_then(|option| option.endpoint().ok())
                    .map(|(ip, port, _)| SocketAddr::new(ip, port));
                // A valid unicast ACK also withdraws a prior multicast address.
                let endpoint_event =
                    multicast_endpoint.is_some() || wanted.multicast_endpoint.is_some();
                let rejection = if e.ttl == 0 {
                    Some(SubscriptionRejection::PeerNack)
                } else if !usable {
                    Some(SubscriptionRejection::InvalidAck)
                } else if usize::from(endpoint_event) >= free_events {
                    Some(SubscriptionRejection::LocalEventCapacity)
                } else {
                    None
                };
                if let Some(reason) = rejection {
                    self.record_diagnostic(SdDiagnostic::SubscribeRejected {
                        reason,
                        peer: source,
                        key,
                        group,
                        counter: e.counter(),
                    });
                }
                let usable = rejection.is_none();
                self.cancel_queued_subscription(key, group, e.counter(), source);
                if let Some(s) = self.wanted.get_mut(&(key, group)) {
                    s.awaiting_ack = false;
                    s.pre_ack_eligible = false;
                    s.initial_requested = false;
                    s.next_retry = None;
                    if rejection.is_some() {
                        s.sent_once = false;
                        s.attempt = s.attempt.next();
                    }
                    s.lease = if usable {
                        Lease::from_ttl(now, e.ttl)?
                    } else {
                        Lease::Expired
                    };
                    s.state = if let Some(reason) = rejection {
                        SubscriptionState::Rejected(reason)
                    } else {
                        SubscriptionState::Active
                    };
                    let state = s.state.clone();
                    s.multicast_endpoint = if e.ttl > 0 && usable {
                        multicast_endpoint
                    } else {
                        None
                    };
                    let generation = s.generation;
                    let attempt = s.attempt;
                    if e.ttl > 0 && usable && endpoint_event {
                        self.emit(SdEvent::MulticastEndpoint {
                            key,
                            group,
                            generation,
                            endpoint: multicast_endpoint,
                        })?;
                    }
                    self.emit(SdEvent::Subscription {
                        key,
                        group,
                        generation,
                        attempt,
                        state,
                    })?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod conformance_tests;
#[cfg(test)]
mod tests;
