use super::SdMachine;
use super::options::entry_options;
use super::timing::{
    self, DelaySampler, FindTiming, Lease, MAX_DELAY_MS, OfferConfig, OfferScheduler,
    validate_delay_range,
};
use super::types::{
    Delayed, FindQuery, FindSchedule, FindState, MulticastDelivery, Offered, RemoteLoss,
    SEND_RETRY_BACKOFF, SdError, SdEvent, SentTimer, SubscriptionClose, SubscriptionState,
    WantedSubscription,
};
use crate::id::{SdAttemptId, ServiceKey};
use crate::time::MonoTime;
use someipx_wire::Error as WireError;
use someipx_wire::sd::{Entry, MAX_TTL, OptionValue, Packet, entry_type};
use std::collections::BTreeMap;
use std::net::SocketAddr;

impl SdMachine {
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
            if pending.reply {
                continue;
            }
            pending.retain_entries(|_, entry| {
                !(entry.kind == entry_type::OFFER_SERVICE
                    && entry.ttl != 0
                    && (entry.service, entry.instance, entry.major)
                        == (key.service, key.instance, key.major))
            });
        }
        self.prune_empty_outbound();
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
        if self.has_queued_stop_offer(key) {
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

    pub(super) fn has_queued_stop_offer(&self, key: ServiceKey) -> bool {
        self.outbound.iter().any(|pending| {
            pending.target == self.target
                && pending.packet.entries.iter().any(|entry| {
                    entry.kind == entry_type::OFFER_SERVICE
                        && entry.ttl == 0
                        && (entry.service, entry.instance, entry.major)
                            == (key.service, key.instance, key.major)
                })
        })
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
        let queries: Vec<FindQuery> = self.finds.keys().copied().collect();
        for query in queries {
            self.cancel_find(query);
            if !self.remote.iter().any(|(key, remote)| {
                remote.lease.valid(now) && Self::offer_identity_matches(query.as_tuple(), *key)
            }) {
                self.start_find(now, query, sampler)?;
            }
        }
        Ok(())
    }

    pub(super) fn start_find(
        &mut self,
        now: MonoTime,
        query: FindQuery,
        sampler: &mut impl DelaySampler,
    ) -> Result<(), SdError> {
        self.cancel_find(query);
        let Some(state) = self.finds.get_mut(&query) else {
            return Ok(());
        };
        if let Some(t) = self.find_timing {
            let delay = timing::sample_delay(t.initial_min_ms, t.initial_max_ms, sampler)?;
            state.active = true;
            state.schedule = Some(FindSchedule {
                deadline: now.saturating_add(delay),
                sent: 0,
                base_ms: t.repetition_base_ms,
                repetitions: t.repetitions,
            });
        } else {
            state.active = false;
            state.schedule = None;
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
        let query = FindQuery {
            service,
            instance,
            major,
            minor,
        };
        if !self.finds.contains_key(&query) {
            if self.finds.len() >= self.max_objects {
                return Err(SdError::ResourceExhausted);
            }
            self.finds.insert(query, FindState::default());
            if let Err(err) = self.start_find(now, query, sampler) {
                self.finds.remove(&query);
                return Err(err);
            }
        }
        let known: Vec<_> = self
            .remote
            .iter()
            .filter(|(k, r)| {
                r.lease.valid(now) && Self::offer_identity_matches(query.as_tuple(), **k)
            })
            .map(|(_, r)| r.clone())
            .collect();
        for remote in known {
            self.emit(SdEvent::Available(remote))?;
        }
        Ok(())
    }

    pub fn forget_query(&mut self, query: (u16, u16, u8, u32)) {
        let query = FindQuery::from_tuple(query);
        self.finds.remove(&query);
        self.cancel_find(query);
    }

    fn cancel_find(&mut self, query: FindQuery) {
        if let Some(state) = self.finds.get_mut(&query) {
            state.active = false;
            state.schedule = None;
        }
        // A Find queued before Offer/StopOffer must not escape after the client
        // has left Searching. Other Entries retain their order and options.
        let tuple = query.as_tuple();
        for pending in &mut self.outbound {
            if pending.reply {
                continue;
            }
            pending.retain_entries(|_, entry| {
                entry.kind != entry_type::FIND_SERVICE
                    || (
                        entry.service,
                        entry.instance,
                        entry.major,
                        u32::from_be_bytes(entry.tail),
                    ) != tuple
            });
        }
        self.prune_empty_outbound();
    }

    pub(super) fn stop_finding(&mut self, key: ServiceKey) {
        let queries: Vec<_> = self
            .finds
            .keys()
            .copied()
            .filter(|query| Self::offer_identity_matches(query.as_tuple(), key))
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
            .keys()
            .any(|query| Self::offer_identity_matches(query.as_tuple(), key))
            && self.remote.contains_key(&key)
        {
            self.lose_remote(now, key, RemoteLoss::Released, sampler)?;
        }
        Ok(())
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
    ) -> Result<SdAttemptId, SdError> {
        let (peer, monitor_ack, endpoints) =
            self.validate_subscribe_request(now, key, group, counter, ttl, endpoints)?;
        let initial_attempt = self.alloc_attempt_id();
        self.wanted.insert(
            (key, group),
            WantedSubscription {
                base_attempt: initial_attempt,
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
            attempt: initial_attempt,
            state: SubscriptionState::Pending,
        })?;
        Ok(initial_attempt)
    }

    fn validate_subscribe_request(
        &self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
        counter: u8,
        ttl: u32,
        endpoints: Vec<OptionValue>,
    ) -> Result<(SocketAddr, bool, Vec<OptionValue>), SdError> {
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
        Ok((peer, monitor_ack, endpoints))
    }

    pub(super) fn trigger_subscription(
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
            let (counter, base_attempt) = {
                let s = self
                    .wanted
                    .get(&(key, group))
                    .ok_or(WireError::Configuration)?;
                (s.counter, s.base_attempt)
            };
            if let Some((_, Delayed::Subscribe(_, _, _, _, pending_initial))) =
                self.delayed.iter_mut().find(|(_, a)| {
                    matches!(a, Delayed::Subscribe(k, g, c, base, _) if *k == key && *g == group && *c == counter && *base == base_attempt)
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
                Delayed::Subscribe(key, group, counter, base_attempt, initial),
                sampler,
            )?;
            self.wanted.get_mut(&(key, group)).unwrap().next_retry = None;
            Ok(())
        } else {
            self.queue_subscription(now, key, group, initial, false)
        }
    }

    pub(super) fn queue_subscription(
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
        let (counter, attempt) = (s.counter, s.attempt);
        self.queue_normal(entries, opts, peer)?;
        self.track_send(
            peer,
            SentTimer::Subscribe(key, group, counter, attempt, retry),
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
        if self
            .wanted
            .get(&(key, group))
            .is_none_or(|wanted| wanted.closing.is_some())
        {
            return Err(WireError::Configuration.into());
        }
        let next_attempt = self.alloc_attempt_id();
        let s = self.wanted.get_mut(&(key, group)).unwrap();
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
        s.attempt = next_attempt;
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

    pub(super) fn cancel_queued_subscription(
        &mut self,
        key: ServiceKey,
        group: u16,
        counter: u8,
        peer: SocketAddr,
    ) {
        for pending in &mut self.outbound {
            if pending.target != peer || pending.reply {
                continue;
            }
            let paired_stops: Vec<_> = pending
                .timers
                .iter()
                .filter_map(|(index, timer)| {
                    if matches!(
                        timer,
                        SentTimer::Subscribe(k, g, c, _, _)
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
        self.prune_empty_outbound();
    }

    fn begin_unsubscribe(&mut self, key: ServiceKey, group: u16) {
        if self
            .wanted
            .get(&(key, group))
            .is_none_or(|wanted| wanted.closing.is_some())
        {
            return;
        }
        let close_attempt = self.alloc_attempt_id();
        let wanted = self.wanted.get_mut(&(key, group)).unwrap();
        wanted.closing = Some(SubscriptionClose::Pending);
        wanted.awaiting_ack = false;
        wanted.pre_ack_eligible = false;
        wanted.attempt = close_attempt;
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

    pub(super) fn finish_unsubscribe(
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
            let (peer, counter, attempt, endpoints) = (
                wanted.peer,
                wanted.counter,
                wanted.attempt,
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
            self.track_send(peer, SentTimer::StopSubscribe(key, group, counter, attempt));
            let wanted = self.wanted.get_mut(&(key, group)).unwrap();
            wanted.closing = Some(SubscriptionClose::Queued);
            wanted.next_retry = None;
        }
        if let Some(attempt) = self
            .wanted
            .get(&(key, group))
            .filter(|wanted| wanted.closing == Some(SubscriptionClose::Sent))
            .map(|wanted| wanted.attempt)
        {
            if notify {
                self.emit(SdEvent::Subscription {
                    key,
                    group,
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
}
