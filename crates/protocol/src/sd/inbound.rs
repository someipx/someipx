use super::SdMachine;
use super::options::{entry_options, resolve_sender};
use super::timing::{DelaySampler, Lease};
use super::types::{
    DecodedMessageKind, DecodedSdMessage, Delayed, MAX_ACK_REPLY_BYTES, REPLY_BYTES_CAPACITY,
    REPLY_ENTRIES_CAPACITY, RemoteLoss, RemoteService, SdDatagram, SdDiagnostic, SdError, SdEvent,
    Sender,
};
use crate::id::ServiceKey;
use crate::time::MonoTime;
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::{DecodeError, Entry, OptionValue, Packet, entry_type, option_type};
use someipx_wire::{Error as WireError, decode_datagram};
use std::net::SocketAddr;

pub(super) type StoppedList = Vec<(ServiceKey, u16, SocketAddr, u8)>;

impl SdMachine {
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
            self.handle_peer_reboot(now, source, multicast, session, sampler, &mut first_error);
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

    fn handle_peer_reboot(
        &mut self,
        now: MonoTime,
        source: SocketAddr,
        multicast: bool,
        session: u16,
        sampler: &mut impl DelaySampler,
        first_error: &mut Option<SdError>,
    ) {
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

    #[allow(clippy::too_many_arguments)]
    fn receive_entry(
        &mut self,
        packet: &Packet,
        e: &Entry,
        sender: Sender,
        multicast: bool,
        now: MonoTime,
        stopped: &mut StoppedList,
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
                self.handle_find_entry(packet, e, key, source, multicast, now, options, sampler)
            }
            entry_type::OFFER_SERVICE => {
                self.handle_offer_entry(e, key, source, multicast, now, options, sampler)
            }
            entry_type::SUBSCRIBE_EVENTGROUP => {
                self.handle_subscribe_entry(e, key, sender, now, options, stopped)
            }
            entry_type::SUBSCRIBE_EVENTGROUP_ACK => {
                self.handle_subscribe_ack_entry(e, key, source, now, options)
            }
            _ => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_find_entry(
        &mut self,
        packet: &Packet,
        e: &Entry,
        key: ServiceKey,
        source: SocketAddr,
        multicast: bool,
        now: MonoTime,
        options: Result<Vec<OptionValue>, WireError>,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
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
                    && Self::find_matches((e.service, e.instance, e.major, minor), **k, o.minor)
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
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_offer_entry(
        &mut self,
        e: &Entry,
        key: ServiceKey,
        source: SocketAddr,
        multicast: bool,
        now: MonoTime,
        options: Result<Vec<OptionValue>, WireError>,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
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
                .keys()
                .any(|q| Self::initial_offer_matches(q.as_tuple(), key, minor))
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
        let changed = self
            .remote
            .get(&key)
            .is_none_or(|previous| previous.minor != r.minor || previous.endpoints != r.endpoints);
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
        self.renew_wanted_subscriptions_for_offer(now, key, source, multicast, sampler)
    }

    fn renew_wanted_subscriptions_for_offer(
        &mut self,
        now: MonoTime,
        key: ServiceKey,
        source: SocketAddr,
        multicast: bool,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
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
            let next_attempt = self.alloc_attempt_id();
            let s = self.wanted.get_mut(&(key, group)).unwrap();
            // PRS_SOMEIPSD_00449: every Offer renews requested groups.
            // PRS_SOMEIPSD_00577: a unicast-triggered attempt does not
            // cause a Stop pair on the first following multicast Offer.
            let initial = s.awaiting_ack
                && (s.initial_requested || (s.sent_once && multicast && s.monitor_ack));
            s.attempt = next_attempt;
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
        Ok(())
    }
}
