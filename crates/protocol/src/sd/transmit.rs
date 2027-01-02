use super::SdMachine;
use super::timing::OfferTrigger;
use super::types::{
    FindSchedule, MAX_ACK_REPLY_BYTES, Peer, PendingPacket, REPLY_BYTES_CAPACITY,
    REPLY_ENTRIES_CAPACITY, SEND_RETRY_BACKOFF, SdDiagnostic, SdError, SdEvent, SentTimer,
    SubscriptionClose, SubscriptionState, TransmitCommit, TransmitErrorKind, TransmitOutcome,
};
use crate::id::ServiceKey;
use crate::time::{MonoDuration, MonoTime};
use someipx_wire::Error as WireError;
use someipx_wire::sd::{Entry, MAX_PAYLOAD_BYTES, OptionValue, Packet, entry_type};
use std::collections::BTreeSet;
use std::net::SocketAddr;

fn packet_reply_bytes(packet: &Packet) -> usize {
    someipx_wire::protocol::HEADER_BYTES
        + 12
        + packet.entries.len() * someipx_wire::sd::ENTRY_BYTES
        + packet
            .options
            .iter()
            .map(|option| 3 + option.data.len())
            .sum::<usize>()
}

impl SdMachine {
    pub(super) fn admit_peer(&mut self, target: SocketAddr) -> bool {
        if self.peers.contains_key(&target) {
            return true;
        }
        if self.peers.len() >= self.max_objects {
            return false;
        }
        self.peers.insert(target, Peer::default());
        true
    }

    pub(super) fn queue_normal(
        &mut self,
        entries: Vec<Entry>,
        options: Vec<OptionValue>,
        target: SocketAddr,
    ) -> Result<(), SdError> {
        self.queue_packet(entries, options, target, false)
    }

    pub(super) fn queue_packet(
        &mut self,
        entries: Vec<Entry>,
        options: Vec<OptionValue>,
        target: SocketAddr,
        reply: bool,
    ) -> Result<(), SdError> {
        if reply {
            let usage = self.reply_usage;
            if entries.len() > REPLY_ENTRIES_CAPACITY.saturating_sub(usage.entries)
                || entries.len() * MAX_ACK_REPLY_BYTES
                    > REPLY_BYTES_CAPACITY.saturating_sub(usage.bytes)
            {
                return Err(SdError::ResourceExhausted);
            }
        }
        // Only the newest packet for this peer can absorb work, preserving FIFO.
        // Normal and reply packets have independent bounds.
        if let Some(pending) = self.outbound.iter_mut().rev().find(|p| p.target == target)
            && pending.reply == reply
        {
            let entries_before = pending.packet.entries.len();
            let options_before = pending.packet.options.len();
            if pending
                .packet
                .try_append(&entries, &options, MAX_PAYLOAD_BYTES)?
            {
                if reply {
                    let added_entries = pending.packet.entries.len() - entries_before;
                    let added_option_bytes: usize = pending.packet.options[options_before..]
                        .iter()
                        .map(|option| 3 + option.data.len())
                        .sum();
                    self.reply_usage.entries += added_entries;
                    self.reply_usage.bytes +=
                        added_entries * someipx_wire::sd::ENTRY_BYTES + added_option_bytes;
                }
                return Ok(());
            }
        }
        let normal_packets = self.outbound.len() - self.reply_usage.packets;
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
        if reply {
            self.reply_usage.packets += 1;
            self.reply_usage.entries += packet.entries.len();
            self.reply_usage.bytes += packet_reply_bytes(&packet);
        }
        self.outbound.push_back(PendingPacket {
            target,
            reply,
            packet,
            after_send: Vec::new(),
            timers: Vec::new(),
            registrations: Vec::new(),
        });
        Ok(())
    }

    pub(super) fn track_send(&mut self, target: SocketAddr, action: SentTimer) {
        let pending = self
            .outbound
            .iter_mut()
            .rev()
            .find(|packet| packet.target == target && !packet.reply)
            .expect("queued timer entry exists on normal packet");
        pending
            .timers
            .push((pending.packet.entries.len() - 1, action));
    }

    pub(super) fn prune_empty_outbound(&mut self) {
        let events = &mut self.events;
        self.outbound.retain_mut(|pending| {
            if pending.packet.entries.is_empty() {
                debug_assert!(
                    !pending.reply,
                    "reply packet must not be emptied by pruning"
                );
                events.extend(pending.after_send.drain(..));
                false
            } else {
                true
            }
        });
    }

    pub(super) fn send_find_offer(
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

    pub(super) fn queue_offer(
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

    pub(super) fn cancel_scheduled_offer(&mut self, key: ServiceKey, generation: u64) {
        for pending in &mut self.outbound {
            if pending.reply {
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
        self.prune_empty_outbound();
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
            SentTimer::StopSubscribe(key, group, counter, attempt) => {
                let finalize = self.wanted.get_mut(&(key, group)).and_then(|wanted| {
                    if wanted.attempt == attempt
                        && wanted.counter == counter
                        && wanted.closing == Some(SubscriptionClose::Queued)
                    {
                        wanted.closing = Some(SubscriptionClose::Sent);
                        Some(wanted.closing_notify)
                    } else {
                        None
                    }
                });
                if let Some(notify) = finalize
                    && (!notify
                        || self
                            .emit(SdEvent::Subscription {
                                key,
                                group,
                                attempt,
                                state: SubscriptionState::Closed,
                            })
                            .is_ok())
                {
                    self.wanted.remove(&(key, group));
                }
            }
            SentTimer::Subscribe(key, group, counter, attempt, retry) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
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
            SentTimer::Find(query, schedule) => {
                if self.find_timing.is_some()
                    && let Some(state) = self.finds.get_mut(&query)
                    && state.active
                {
                    if schedule.sent < schedule.repetitions {
                        let delay_ms = schedule.base_ms.saturating_mul(1u64 << schedule.sent);
                        let delay = MonoDuration::saturating_from_millis(delay_ms);
                        state.schedule = Some(FindSchedule {
                            deadline: now.saturating_add(delay),
                            sent: schedule.sent + 1,
                            ..schedule
                        });
                    } else {
                        state.active = false;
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
            SentTimer::StopSubscribe(key, group, counter, attempt) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
                    && wanted.attempt == attempt
                    && wanted.counter == counter
                    && wanted.closing == Some(SubscriptionClose::Queued)
                {
                    wanted.closing = Some(SubscriptionClose::Pending);
                    wanted.next_retry = Some(retry_at);
                }
            }
            SentTimer::Subscribe(key, group, counter, attempt, _) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
                    && wanted.attempt == attempt
                    && wanted.counter == counter
                    && wanted.awaiting_ack
                    && wanted.closing.is_none()
                {
                    wanted.next_retry = Some(retry_at);
                }
            }
            SentTimer::Find(query, schedule)
                if self.find_timing.is_some()
                    && self.finds.get(&query).is_some_and(|state| state.active) =>
            {
                if let Some(state) = self.finds.get_mut(&query) {
                    state.schedule = Some(FindSchedule {
                        deadline: retry_at,
                        ..schedule
                    });
                }
            }
            _ => {}
        }
    }

    fn next_send_index(&self, now: MonoTime) -> Option<usize> {
        self.outbound.iter().position(|packet| {
            let session = if packet.target.ip().is_multicast() {
                &self.multicast_session
            } else {
                &self.peers[&packet.target].send
            };
            session.retry_at.is_none_or(|at| now >= at)
        })
    }

    pub fn has_ready_transmit(&self, now: MonoTime) -> bool {
        self.next_send_index(now).is_some()
    }

    fn dedup_coalesced_find_offers(pending: &mut PendingPacket) {
        // Coalesced multicast Find and periodic Offers carry one Entry per
        // instance. The reply timer resets the interval only after a write.
        let replies: BTreeSet<_> = pending
            .timers
            .iter()
            .filter_map(|(_, timer)| {
                if let SentTimer::Offer(key, offer_gen, OfferTrigger::MulticastFindResponse) = timer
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

    fn revalidate_queued_ack_replies(&mut self, index: usize, now: MonoTime) {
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
    }

    /// Encode and synchronously flush the next eligible outbound SD datagram.
    ///
    /// Reply ACKs are revalidated against exact registration generation, lease
    /// at `now`, UDP readiness, and captured transport association generations
    /// immediately before encoding. Session ID and Reboot Flag advance ONLY on
    /// [`TransmitOutcome::Sent`]; `WouldBlock` and send errors preserve packet
    /// order and Session IDs (PRS_SOMEIPSD_00157/00158/00255).
    pub fn flush_next(
        &mut self,
        now: MonoTime,
        send: impl FnOnce(SocketAddr, &[u8]) -> TransmitOutcome,
    ) -> Result<Option<TransmitCommit>, SdError> {
        let Some(index) = self.next_send_index(now) else {
            return Ok(None);
        };
        if let Some(pending) = self.outbound.get_mut(index) {
            debug_assert!(!pending.packet.entries.is_empty());
            Self::dedup_coalesced_find_offers(pending);
        }
        self.revalidate_queued_ack_replies(index, now);
        let (target, is_reply, bytes) = {
            let pending = self.outbound.get_mut(index).unwrap();
            let target = pending.target;
            let is_reply = pending.reply;
            let session = if target.ip().is_multicast() {
                self.multicast_session
            } else {
                self.peers[&target].send
            };
            pending.packet.reboot = session.reboot;
            let bytes = pending.packet.encode(session.next)?.encode()?;
            (target, is_reply, bytes)
        };
        match send(target, &bytes) {
            TransmitOutcome::WouldBlock => Ok(Some(TransmitCommit::Deferred)),
            TransmitOutcome::Sent => self.commit_sent_transmit(index, target, now).map(Some),
            TransmitOutcome::Failed(kind) => Ok(Some(
                self.commit_failed_transmit(index, target, is_reply, kind, now),
            )),
        }
    }

    fn commit_sent_transmit(
        &mut self,
        index: usize,
        target: SocketAddr,
        now: MonoTime,
    ) -> Result<TransmitCommit, SdError> {
        // PRS_SOMEIPSD_00157/00158/00255: advance only for an actually
        // sent message. Failed or blocked writes never consume IDs.
        if target.ip().is_multicast() {
            self.multicast_session.sent();
        } else {
            self.peers.get_mut(&target).unwrap().send.sent();
        }
        let sent = self.outbound.remove(index).unwrap();
        if sent.reply {
            self.reply_usage.packets -= 1;
            self.reply_usage.entries -= sent.packet.entries.len();
            self.reply_usage.bytes -= packet_reply_bytes(&sent.packet);
        }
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
                let Some(subscription) =
                    self.provided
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
                    // Registration ended before the ACK could be delivered;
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

    fn commit_failed_transmit(
        &mut self,
        index: usize,
        target: SocketAddr,
        is_reply: bool,
        kind: TransmitErrorKind,
        now: MonoTime,
    ) -> TransmitCommit {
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
            return TransmitCommit::ReplyBackedOff;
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
        TransmitCommit::Dropped
    }
}
