use super::timing::{Lease, OfferScheduler, OfferTrigger};
use crate::id::{
    AssociationGeneration, AssociationKey, ProviderRegistration, ProviderTransport, SdAttemptId,
    ServiceKey,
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

impl SubscriptionRejection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerNack => "peer_nack",
            Self::InvalidAck => "invalid_ack",
            Self::LocalEventCapacity => "local_event_capacity",
        }
    }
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
        attempt: SdAttemptId,
        endpoint: Option<SocketAddr>,
    },
    Subscription {
        key: ServiceKey,
        group: u16,
        attempt: SdAttemptId,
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
    pub attempt: SdAttemptId,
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

/// Driver-reported write error category for [`TransmitOutcome::Failed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransmitErrorKind {
    NetworkUnreachable,
    HostUnreachable,
    PermissionDenied,
    Other,
}

/// Outcome of attempting to write an outbound SD datagram to the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransmitOutcome {
    Sent,
    WouldBlock,
    Failed(TransmitErrorKind),
}

/// Result of committing a [`TransmitOutcome`] in [`super::SdMachine::flush_next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransmitCommit {
    Sent,
    Deferred,
    ReplyBackedOff,
    Dropped,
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

/// Diagnostic severity level for driver-side structured logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdDiagnosticLevel {
    Debug,
    Warn,
}

/// Rate-limit bucket for driver-side structured logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum SdDiagnosticBucket {
    AckDowngrade = 0,
    Transmit = 1,
    Decode = 2,
    PeerCapacity = 3,
    Offer = 4,
    SubscribeNack = 5,
    AckReject = 6,
    EntryDrop = 7,
    PeerReboot = 8,
    BadOptions = 9,
    RetryExhausted = 10,
    AckMismatch = 11,
}

impl SdDiagnosticBucket {
    pub const COUNT: usize = 12;
}

impl SdDiagnostic {
    pub const fn log_meta(&self) -> (SdDiagnosticLevel, SdDiagnosticBucket) {
        use SdDiagnosticBucket as B;
        use SdDiagnosticLevel::{Debug, Warn};
        match self {
            Self::AckDowngradedToNack { .. } => (Warn, B::AckDowngrade),
            Self::TransmitFailed { .. } => (Warn, B::Transmit),
            Self::DatagramFilteredInterface { .. } | Self::DatagramFilteredDestination { .. } => {
                (Debug, B::Decode)
            }
            Self::DecodeDiscardHeader { .. }
            | Self::DecodeDiscardPacket { .. }
            | Self::MalformedSubscribeNack { .. } => (Warn, B::Decode),
            Self::PeerCapacityDrop { .. } => (Warn, B::PeerCapacity),
            Self::PacketIgnoredUnicastFlagZero { .. } => (Debug, B::EntryDrop),
            Self::PeerRebooted { .. } => (Warn, B::PeerReboot),
            Self::EntryIgnoredMulticastSubscription { .. } => (Warn, B::EntryDrop),
            Self::FindIgnoredInvalidOptions { .. }
            | Self::OfferIgnoredInvalidOptions { .. }
            | Self::StopSubscribeIgnoredInvalidOptions { .. } => (Warn, B::BadOptions),
            Self::OfferRejectedUnusableEndpoint { .. }
            | Self::OfferRejectedCapacity { .. }
            | Self::OfferRejectedPeerConflict { .. } => (Warn, B::Offer),
            Self::SubscribeNack { .. } => (Warn, B::SubscribeNack),
            Self::SubscribeAckIgnoredUnknownOrExpiredRemote { .. } => (Debug, B::AckMismatch),
            Self::SubscribeAckIgnoredMismatch { .. } => (Warn, B::AckMismatch),
            Self::SubscribeRejected { .. } => (Warn, B::AckReject),
            Self::SubscribeRetriesExhausted { .. } => (Warn, B::RetryExhausted),
        }
    }
}

struct FmtSvc(ServiceKey);

impl fmt::Display for FmtSvc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "svc=0x{:04x} inst=0x{:04x} major={}",
            self.0.service, self.0.instance, self.0.major
        )
    }
}

impl fmt::Display for SdDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AckDowngradedToNack {
                peer,
                key,
                group,
                counter,
            } => write!(
                f,
                "event=ack_downgraded_to_nack peer={peer} {} eg=0x{group:04x} counter={counter}",
                FmtSvc(*key)
            ),
            Self::TransmitFailed {
                target,
                reply,
                kind,
            } => write!(
                f,
                "event=transmit_failed target={target} reply={reply} kind={kind:?}"
            ),
            Self::DatagramFilteredInterface {
                peer,
                expected_if,
                actual_if,
            } => write!(
                f,
                "event=datagram_filtered reason=interface_mismatch peer={peer} expected_if={expected_if} actual_if={actual_if}"
            ),
            Self::DatagramFilteredDestination { peer, destination } => write!(
                f,
                "event=datagram_filtered reason=destination_mismatch peer={peer} dst={destination}"
            ),
            Self::DecodeDiscardHeader { peer, error } => {
                write!(
                    f,
                    "event=decode_discard stage=header peer={peer} error={error}"
                )
            }
            Self::DecodeDiscardPacket {
                peer,
                session,
                error,
            } => write!(
                f,
                "event=decode_discard stage=sd_packet peer={peer} session={session} error={error}"
            ),
            Self::MalformedSubscribeNack { peer, count } => write!(
                f,
                "event=decode_malformed_subscribe_nack peer={peer} count={count}"
            ),
            Self::PeerCapacityDrop {
                peer,
                multicast,
                peers,
                limit,
            } => write!(
                f,
                "event=peer_capacity_drop peer={peer} multicast={multicast} peers={peers} limit={limit}"
            ),
            Self::PacketIgnoredUnicastFlagZero { peer, multicast } => write!(
                f,
                "event=packet_ignored reason=unicast_flag_zero peer={peer} multicast={multicast}"
            ),
            Self::PeerRebooted {
                peer,
                multicast,
                session,
                lost_offers,
                revoked_subs,
            } => write!(
                f,
                "event=peer_rebooted peer={peer} multicast={multicast} session={session} lost_offers={lost_offers} revoked_subs={revoked_subs}"
            ),
            Self::EntryIgnoredMulticastSubscription {
                peer,
                kind,
                key,
                group,
            } => write!(
                f,
                "event=entry_ignored reason=multicast_subscription peer={peer} kind=0x{kind:02x} {} eg=0x{group:04x}",
                FmtSvc(*key)
            ),
            Self::FindIgnoredInvalidOptions { peer, key, error } => write!(
                f,
                "event=find_ignored reason=invalid_options peer={peer} {} error={error}",
                FmtSvc(*key)
            ),
            Self::OfferIgnoredInvalidOptions {
                peer,
                key,
                ttl,
                error,
            } => write!(
                f,
                "event=offer_ignored reason=invalid_options peer={peer} {} ttl={ttl} error={error}",
                FmtSvc(*key)
            ),
            Self::OfferRejectedUnusableEndpoint { key, options } => write!(
                f,
                "event=offer_rejected reason=unusable_endpoint {} options={options}",
                FmtSvc(*key)
            ),
            Self::OfferRejectedCapacity { peer, key, limit } => write!(
                f,
                "event=offer_rejected reason=capacity_limit peer={peer} {} limit={limit}",
                FmtSvc(*key)
            ),
            Self::OfferRejectedPeerConflict {
                peer,
                existing_peer,
                key,
            } => write!(
                f,
                "event=offer_rejected reason=peer_conflict peer={peer} existing_peer={existing_peer} {}",
                FmtSvc(*key)
            ),
            Self::StopSubscribeIgnoredInvalidOptions {
                peer,
                key,
                group,
                counter,
            } => write!(
                f,
                "event=stop_subscribe_ignored reason=invalid_options peer={peer} {} eg=0x{group:04x} counter={counter}",
                FmtSvc(*key)
            ),
            Self::SubscribeNack {
                reason,
                peer,
                key,
                group,
                counter,
            } => write!(
                f,
                "event=subscribe_nack reason={} peer={peer} {} eg=0x{group:04x} counter={counter}",
                reason.as_str(),
                FmtSvc(*key)
            ),
            Self::SubscribeAckIgnoredUnknownOrExpiredRemote {
                peer,
                key,
                group,
                counter,
            } => write!(
                f,
                "event=subscribe_ack_ignored reason=unknown_or_expired_remote peer={peer} {} eg=0x{group:04x} counter={counter}",
                FmtSvc(*key)
            ),
            Self::SubscribeAckIgnoredMismatch {
                peer,
                expected_peer,
                key,
                group,
                counter,
                expected_counter,
                awaiting_ack,
                sent_once,
            } => write!(
                f,
                "event=subscribe_ack_ignored reason=state_or_counter_mismatch peer={peer} expected_peer={expected_peer} {} eg=0x{group:04x} counter={counter} expected_counter={expected_counter} awaiting_ack={awaiting_ack} sent_once={sent_once}",
                FmtSvc(*key)
            ),
            Self::SubscribeRejected {
                reason,
                peer,
                key,
                group,
                counter,
            } => write!(
                f,
                "event=subscribe_rejected reason={} peer={peer} {} eg=0x{group:04x} counter={counter}",
                reason.as_str(),
                FmtSvc(*key)
            ),
            Self::SubscribeRetriesExhausted {
                peer,
                key,
                group,
                retries,
            } => write!(
                f,
                "event=subscribe_retries_exhausted peer={peer} {} eg=0x{group:04x} retries={retries}",
                FmtSvc(*key)
            ),
        }
    }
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

/// Reply-queue quota usage across all queued reply packets.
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
    pub(super) base_attempt: SdAttemptId,
    pub(super) attempt: SdAttemptId,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct FindQuery {
    pub(super) service: u16,
    pub(super) instance: u16,
    pub(super) major: u8,
    pub(super) minor: u32,
}

impl FindQuery {
    #[inline]
    pub(super) const fn from_tuple((service, instance, major, minor): (u16, u16, u8, u32)) -> Self {
        Self {
            service,
            instance,
            major,
            minor,
        }
    }

    #[inline]
    pub(super) const fn as_tuple(self) -> (u16, u16, u8, u32) {
        (self.service, self.instance, self.major, self.minor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FindSchedule {
    pub(super) deadline: MonoTime,
    pub(super) sent: u32,
    pub(super) base_ms: u64,
    pub(super) repetitions: u32,
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct FindState {
    pub(super) active: bool,
    pub(super) schedule: Option<FindSchedule>,
}

pub(super) enum Delayed {
    Offer(ServiceKey, u64, SocketAddr, bool),
    Subscribe(ServiceKey, u16, u8, SdAttemptId, bool),
}

#[derive(Clone, Copy)]
pub(super) enum SentTimer {
    Offer(ServiceKey, u64, OfferTrigger),
    StopOffer(ServiceKey, u64),
    Find(FindQuery, FindSchedule),
    Subscribe(ServiceKey, u16, u8, SdAttemptId, bool),
    StopSubscribe(ServiceKey, u16, u8, SdAttemptId),
}

pub(super) struct PendingPacket {
    pub(super) target: SocketAddr,
    pub(super) reply: bool,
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
}

impl Default for SendSession {
    fn default() -> Self {
        Self {
            next: 1,
            reboot: true,
            sent: false,
            retry_at: None,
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
