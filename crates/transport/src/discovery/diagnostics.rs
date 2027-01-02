//! Rate-limited structured diagnostics emitted by [`DiscoveryDriver`].

use super::{DiscoveryDriver, SdSocket};
use someipx_observability::{KeyedRateLimiter, Suppressed};
use someipx_protocol::sd::{SdDiagnostic, SubscriptionRejection};
use std::net::SocketAddr;

static SD_RATE: KeyedRateLimiter<12> = KeyedRateLimiter::protocol();
const RATE_ACK_DOWNGRADE: usize = 0;
const RATE_TRANSMIT: usize = 1;
const RATE_DECODE: usize = 2;
const RATE_PEER_CAP: usize = 3;
const RATE_OFFER: usize = 4;
const RATE_SUBSCRIBE_NACK: usize = 5;
const RATE_ACK_REJECT: usize = 6;
const RATE_ENTRY_DROP: usize = 7;
const RATE_PEER_REBOOT: usize = 8;
const RATE_BAD_OPTIONS: usize = 9;
const RATE_RETRY_EXHAUSTED: usize = 10;
const RATE_ACK_MISMATCH: usize = 11;

impl<S: SdSocket> DiscoveryDriver<S> {
    pub(super) fn emit_diagnostics(&mut self) {
        let local = self.socket.local_addr();
        let domain = self.domain.as_str();
        for diagnostic in self.machine.drain_diagnostics() {
            emit_diagnostic(domain, local, diagnostic);
        }
    }
}

fn emit_diagnostic(domain: &str, local: SocketAddr, diagnostic: SdDiagnostic) {
    match diagnostic {
        SdDiagnostic::TransmitFailed { .. }
        | SdDiagnostic::DatagramFilteredInterface { .. }
        | SdDiagnostic::DatagramFilteredDestination { .. }
        | SdDiagnostic::DecodeDiscardHeader { .. }
        | SdDiagnostic::DecodeDiscardPacket { .. }
        | SdDiagnostic::MalformedSubscribeNack { .. }
        | SdDiagnostic::PeerCapacityDrop { .. }
        | SdDiagnostic::PacketIgnoredUnicastFlagZero { .. }
        | SdDiagnostic::PeerRebooted { .. } => {
            emit_transport_and_decode_diagnostic(domain, local, diagnostic);
        }
        SdDiagnostic::FindIgnoredInvalidOptions { .. }
        | SdDiagnostic::OfferIgnoredInvalidOptions { .. }
        | SdDiagnostic::OfferRejectedUnusableEndpoint { .. }
        | SdDiagnostic::OfferRejectedCapacity { .. }
        | SdDiagnostic::OfferRejectedPeerConflict { .. } => {
            emit_offer_and_find_diagnostic(domain, local, diagnostic);
        }
        SdDiagnostic::AckDowngradedToNack { .. }
        | SdDiagnostic::EntryIgnoredMulticastSubscription { .. }
        | SdDiagnostic::StopSubscribeIgnoredInvalidOptions { .. }
        | SdDiagnostic::SubscribeNack { .. }
        | SdDiagnostic::SubscribeAckIgnoredUnknownOrExpiredRemote { .. }
        | SdDiagnostic::SubscribeAckIgnoredMismatch { .. }
        | SdDiagnostic::SubscribeRejected { .. }
        | SdDiagnostic::SubscribeRetriesExhausted { .. } => {
            emit_subscription_diagnostic(domain, local, diagnostic);
        }
    }
}

fn emit_transport_and_decode_diagnostic(domain: &str, local: SocketAddr, diagnostic: SdDiagnostic) {
    match diagnostic {
        SdDiagnostic::TransmitFailed {
            target,
            reply,
            kind,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_TRANSMIT) {
                log::warn!(
                    target: "network.sd",
                    "event=transmit_failed domain={domain} local={local} target={target} reply={reply} kind={kind:?}{}",
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::DatagramFilteredInterface {
            peer,
            expected_if,
            actual_if,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_DECODE) {
                log::debug!(
                    target: "network.sd",
                    "event=datagram_filtered reason=interface_mismatch domain={domain} local={local} peer={peer} expected_if={expected_if} actual_if={actual_if}{}",
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::DatagramFilteredDestination { peer, destination } => {
            if let Some(suppressed) = SD_RATE.check(RATE_DECODE) {
                log::debug!(
                    target: "network.sd",
                    "event=datagram_filtered reason=destination_mismatch domain={domain} local={local} peer={peer} dst={destination}{}",
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::DecodeDiscardHeader { peer, error } => {
            if let Some(suppressed) = SD_RATE.check(RATE_DECODE) {
                log::warn!(
                    target: "network.sd",
                    "event=decode_discard stage=header domain={domain} local={local} peer={peer} error={error}{}",
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::DecodeDiscardPacket {
            peer,
            session,
            error,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_DECODE) {
                log::warn!(
                    target: "network.sd",
                    "event=decode_discard stage=sd_packet domain={domain} local={local} peer={peer} session={session} error={error}{}",
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::MalformedSubscribeNack { peer, count } => {
            if let Some(suppressed) = SD_RATE.check(RATE_DECODE) {
                log::warn!(
                    target: "network.sd",
                    "event=decode_malformed_subscribe_nack domain={domain} local={local} peer={peer} count={count}{}",
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::PeerCapacityDrop {
            peer,
            multicast,
            peers,
            limit,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_PEER_CAP) {
                log::warn!(
                    target: "network.sd",
                    "event=peer_capacity_drop domain={domain} local={local} peer={peer} multicast={multicast} peers={peers} limit={limit}{}",
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::PacketIgnoredUnicastFlagZero { peer, multicast } => {
            if let Some(suppressed) = SD_RATE.check(RATE_ENTRY_DROP) {
                log::debug!(
                    target: "network.sd",
                    "event=packet_ignored reason=unicast_flag_zero domain={domain} local={local} peer={peer} multicast={multicast}{}",
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::PeerRebooted {
            peer,
            multicast,
            session,
            lost_offers,
            revoked_subs,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_PEER_REBOOT) {
                log::warn!(
                    target: "network.sd",
                    "event=peer_rebooted domain={domain} local={local} peer={peer} multicast={multicast} session={session} lost_offers={lost_offers} revoked_subs={revoked_subs}{}",
                    Suppressed(suppressed)
                );
            }
        }
        _ => unreachable!("dispatched by emit_diagnostic"),
    }
}

fn emit_offer_and_find_diagnostic(domain: &str, local: SocketAddr, diagnostic: SdDiagnostic) {
    match diagnostic {
        SdDiagnostic::FindIgnoredInvalidOptions { peer, key, error } => {
            if let Some(suppressed) = SD_RATE.check(RATE_BAD_OPTIONS) {
                log::warn!(
                    target: "network.sd",
                    "event=find_ignored reason=invalid_options domain={domain} local={local} peer={peer} svc=0x{:04x} inst=0x{:04x} major={} error={error}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::OfferIgnoredInvalidOptions {
            peer,
            key,
            ttl,
            error,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_BAD_OPTIONS) {
                log::warn!(
                    target: "network.sd",
                    "event=offer_ignored reason=invalid_options domain={domain} local={local} peer={peer} svc=0x{:04x} inst=0x{:04x} major={} ttl={ttl} error={error}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::OfferRejectedUnusableEndpoint { key, options } => {
            if let Some(suppressed) = SD_RATE.check(RATE_OFFER) {
                log::warn!(
                    target: "network.sd",
                    "event=offer_rejected reason=unusable_endpoint domain={domain} local={local} svc=0x{:04x} inst=0x{:04x} major={} options={options}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::OfferRejectedCapacity { peer, key, limit } => {
            if let Some(suppressed) = SD_RATE.check(RATE_OFFER) {
                log::warn!(
                    target: "network.sd",
                    "event=offer_rejected reason=capacity_limit domain={domain} local={local} peer={peer} svc=0x{:04x} inst=0x{:04x} major={} limit={limit}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::OfferRejectedPeerConflict {
            peer,
            existing_peer,
            key,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_OFFER) {
                log::warn!(
                    target: "network.sd",
                    "event=offer_rejected reason=peer_conflict domain={domain} local={local} peer={peer} existing_peer={existing_peer} svc=0x{:04x} inst=0x{:04x} major={}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        _ => unreachable!("dispatched by emit_diagnostic"),
    }
}

fn emit_subscription_diagnostic(domain: &str, local: SocketAddr, diagnostic: SdDiagnostic) {
    match diagnostic {
        SdDiagnostic::AckDowngradedToNack {
            peer,
            key,
            group,
            counter,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_ACK_DOWNGRADE) {
                log::warn!(
                    target: "network.sd",
                    "event=ack_downgraded_to_nack domain={domain} local={local} peer={peer} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={counter}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::EntryIgnoredMulticastSubscription {
            peer,
            kind,
            key,
            group,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_ENTRY_DROP) {
                log::warn!(
                    target: "network.sd",
                    "event=entry_ignored reason=multicast_subscription domain={domain} local={local} peer={peer} kind=0x{kind:02x} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::StopSubscribeIgnoredInvalidOptions {
            peer,
            key,
            group,
            counter,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_BAD_OPTIONS) {
                log::warn!(
                    target: "network.sd",
                    "event=stop_subscribe_ignored reason=invalid_options domain={domain} local={local} peer={peer} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={counter}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::SubscribeNack {
            reason,
            peer,
            key,
            group,
            counter,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_SUBSCRIBE_NACK) {
                log::warn!(
                    target: "network.sd",
                    "event=subscribe_nack reason={} domain={domain} local={local} peer={peer} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={counter}{}",
                    reason.as_str(),
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::SubscribeAckIgnoredUnknownOrExpiredRemote {
            peer,
            key,
            group,
            counter,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_ACK_MISMATCH) {
                log::debug!(
                    target: "network.sd",
                    "event=subscribe_ack_ignored reason=unknown_or_expired_remote domain={domain} local={local} peer={peer} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={counter}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::SubscribeAckIgnoredMismatch {
            peer,
            expected_peer,
            key,
            group,
            counter,
            expected_counter,
            awaiting_ack,
            sent_once,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_ACK_MISMATCH) {
                log::warn!(
                    target: "network.sd",
                    "event=subscribe_ack_ignored reason=state_or_counter_mismatch domain={domain} local={local} peer={peer} expected_peer={expected_peer} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={counter} expected_counter={expected_counter} awaiting_ack={awaiting_ack} sent_once={sent_once}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::SubscribeRejected {
            reason,
            peer,
            key,
            group,
            counter,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_ACK_REJECT) {
                let reason_str = match reason {
                    SubscriptionRejection::PeerNack => "peer_nack",
                    SubscriptionRejection::InvalidAck => "invalid_ack",
                    SubscriptionRejection::LocalEventCapacity => "local_event_capacity",
                };
                log::warn!(
                    target: "network.sd",
                    "event=subscribe_rejected reason={reason_str} domain={domain} local={local} peer={peer} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={counter}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        SdDiagnostic::SubscribeRetriesExhausted {
            peer,
            key,
            group,
            retries,
        } => {
            if let Some(suppressed) = SD_RATE.check(RATE_RETRY_EXHAUSTED) {
                log::warn!(
                    target: "network.sd",
                    "event=subscribe_retries_exhausted domain={domain} local={local} peer={peer} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} retries={retries}{}",
                    key.service,
                    key.instance,
                    key.major,
                    Suppressed(suppressed)
                );
            }
        }
        _ => unreachable!("dispatched by emit_diagnostic"),
    }
}
