use super::timing::{Lease, OfferScheduler, OfferTrigger};
use crate::id::{
    AssociationGeneration, AssociationKey, ProviderRegistration, ProviderTransport,
    SdSubscriptionAttempt, SdSubscriptionGeneration, ServiceKey, TransmitId,
};
use crate::time::{MonoDuration, MonoTime};
use someipx_wire::Error as WireError;
use someipx_wire::sd::{Entry, OptionValue, Packet, RebootTracker, entry_type};
use std::collections::{BTreeMap, BTreeSet};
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

pub(super) const SEND_RETRY_BACKOFF: MonoDuration = MonoDuration::from_micros(50_000);
pub(super) const MAX_DIAGNOSTICS: usize = 64;

/// Pure protocol error returned by [`super::SdMachine`] transitions.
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

/// Observable protocol events emitted by [`super::SdMachine`].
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
/// injecting external closures into [`super::SdMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSubscriptionDeps {
    pub requires_udp_ready: bool,
    pub required_associations: Vec<(AssociationKey, AssociationGeneration)>,
}

/// Raw UDP datagram metadata delivered into [`super::SdMachine::parse_datagram`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdDatagram {
    pub bytes: Vec<u8>,
    pub source: SocketAddr,
    pub destination: IpAddr,
    pub interface: u32,
}

/// One decoded SD message ready for [`super::SdMachine::apply_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSdMessage {
    pub(super) kind: DecodedMessageKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DecodedMessageKind {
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
    /// active provider associations before calling [`super::SdMachine::apply_message`].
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

/// Result of committing a [`TransmitOutcome`] to [`super::SdMachine`].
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

/// Read-only structural and lease snapshot of [`super::SdMachine`] at an explicit [`MonoTime`].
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

pub(super) struct Offered {
    pub(super) generation: u64,
    pub(super) withdrawing: bool,
    pub(super) minor: u32,
    pub(super) ttl: u32,
    pub(super) endpoints: Vec<OptionValue>,
    pub(super) groups: Vec<u16>,
    pub(super) multicast: BTreeMap<u16, MulticastDelivery>,
    pub(super) schedule: OfferScheduler,
    pub(super) response_range: (u64, u64),
}

#[derive(Clone, Copy)]
pub(super) struct MulticastDelivery {
    pub(super) endpoint: SocketAddr,
    pub(super) threshold: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SubscriptionClose {
    Pending,
    Queued,
    Sent,
}

pub(super) struct WantedSubscription {
    pub(super) generation: SdSubscriptionGeneration,
    pub(super) attempt: SdSubscriptionAttempt,
    pub(super) peer: SocketAddr,
    pub(super) group: u16,
    pub(super) counter: u8,
    pub(super) ttl: u32,
    pub(super) endpoints: Vec<OptionValue>,
    pub(super) allow_multicast: bool,
    pub(super) local_ready: bool,
    pub(super) state: SubscriptionState,
    pub(super) lease: Lease,
    pub(super) next_retry: Option<MonoTime>,
    pub(super) sent_once: bool,
    pub(super) pre_ack_eligible: bool,
    pub(super) retries: u32,
    pub(super) retry_exhausted_logged: bool,
    pub(super) awaiting_ack: bool,
    pub(super) monitor_ack: bool,
    pub(super) initial_requested: bool,
    pub(super) closing: Option<SubscriptionClose>,
    pub(super) closing_notify: bool,
    pub(super) multicast_endpoint: Option<SocketAddr>,
}

pub(super) struct StaticSubscriberBinding {
    pub(super) generation: u64,
    pub(super) overridden: bool,
}

pub(super) struct ProviderSubscription {
    pub(super) registration: ProviderRegistration,
    pub(super) live: bool,
    pub(super) lease: Lease,
    pub(super) requires_udp_ready: bool,
    pub(super) required_associations: Vec<(AssociationKey, AssociationGeneration)>,
    pub(super) initial_retry_at: Option<MonoTime>,
    pub(super) endpoints: Vec<OptionValue>,
}

impl ProviderSubscription {
    pub(super) fn valid_at(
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

pub(super) type FindIdentity = (u16, u16, u8, u32);
pub(super) type FindSchedule = (MonoTime, u32, u64, u32);

pub(super) enum Delayed {
    Offer(ServiceKey, u64, SocketAddr, bool),
    Subscribe(ServiceKey, u16, u8, SdSubscriptionGeneration, bool),
}

#[derive(Clone, Copy)]
pub(super) enum SentTimer {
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

pub(super) struct PendingPacket {
    pub(super) target: SocketAddr,
    pub(super) reply: bool,
    pub(super) in_flight: Option<TransmitId>,
    pub(super) packet: Packet,
    pub(super) after_send: Vec<SdEvent>,
    pub(super) timers: Vec<(usize, SentTimer)>,
    pub(super) registrations: Vec<(usize, ProviderRegistration)>,
}

impl PendingPacket {
    pub(super) fn retain_entries(&mut self, mut keep: impl FnMut(usize, &Entry) -> bool) {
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
pub(super) struct SendSession {
    pub(super) next: u16,
    pub(super) reboot: bool,
    pub(super) sent: bool,
    pub(super) retry_at: Option<MonoTime>,
    pub(super) in_flight: Option<TransmitId>,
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
    pub(super) fn sent(&mut self) {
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
pub(super) struct Peer {
    pub(super) send: SendSession,
    pub(super) history: [RebootTracker; 2],
    pub(super) received: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Sender {
    pub(super) datagram_ip: IpAddr,
    pub(super) sd: SocketAddr,
}
