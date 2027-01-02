use super::SdMachine;
use super::timing::{DelaySampler, Lease, OfferTrigger};
use super::types::{
    Delayed, RemoteLoss, SdDiagnostic, SdError, SdEvent, SentTimer, SubscriptionClose,
    SubscriptionState,
};
use crate::id::ServiceKey;
use crate::time::{MonoDuration, MonoTime};
use someipx_wire::sd::{Entry, entry_type};

impl SdMachine {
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
        let send_capacity = self.outbound.len() - self.reply_usage.packets < self.max_objects;
        for (&key, offered) in &self.offered {
            if offered.withdrawing && !self.has_queued_stop_offer(key) {
                return Some(now);
            }
            if send_capacity && let Some(at) = offered.schedule.deadline() {
                consider(at);
            }
        }
        if send_capacity {
            for (at, _) in &self.delayed {
                consider(*at);
            }
            for state in self.finds.values() {
                if let Some(schedule) = state.schedule {
                    consider(schedule.deadline);
                }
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

    pub(super) fn lose_remote(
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
            let next_attempt = self.alloc_attempt_id();
            if let Some(s) = self.wanted.get_mut(&(key, *group)) {
                s.lease = Lease::Expired;
                s.multicast_endpoint = None;
                s.awaiting_ack = false;
                s.sent_once = false;
                s.pre_ack_eligible = false;
                s.attempt = next_attempt;
            }
        }
        for group in groups {
            let (state_now, attempt) = {
                let wanted = &self.wanted[&(key, group)];
                (wanted.state.clone(), wanted.attempt)
            };
            if state_now == SubscriptionState::Recovering {
                continue;
            }
            self.emit(SdEvent::Subscription {
                key,
                group,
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
            .keys()
            .copied()
            .filter(|query| Self::offer_identity_matches(query.as_tuple(), key))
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
        self.tick_delayed_actions(now)?;
        self.tick_due_finds(now)?;
        let offers: Vec<_> = self
            .offered
            .iter()
            .filter(|(_, offer)| offer.schedule.due(now))
            .map(|(key, _)| *key)
            .collect();
        for key in offers {
            self.queue_offer(key, OfferTrigger::Scheduled, self.target)?;
        }
        self.tick_provider_initial_retries(now)?;
        self.tick_wanted_subscriptions(now)
    }

    fn tick_delayed_actions(&mut self, now: MonoTime) -> Result<(), SdError> {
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
                Delayed::Subscribe(key, group, counter, base_attempt, initial) => {
                    if self.wanted.get(&(key, group)).is_some_and(|s| {
                        s.base_attempt == base_attempt
                            && s.counter == counter
                            && s.awaiting_ack
                            && s.closing.is_none()
                    }) && self.remote.get(&key).is_some_and(|r| r.lease.valid(now))
                        && let Err(error) = self.queue_subscription(now, key, group, initial, false)
                    {
                        self.delayed.push_back((
                            at,
                            Delayed::Subscribe(key, group, counter, base_attempt, initial),
                        ));
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }

    fn tick_due_finds(&mut self, now: MonoTime) -> Result<(), SdError> {
        let due: Vec<_> = self
            .finds
            .iter()
            .filter(|(_, state)| state.schedule.is_some_and(|s| s.deadline <= now))
            .map(|(q, _)| *q)
            .collect();
        for q in due {
            if self.find_timing.is_none()
                || self.remote.iter().any(|(k, r)| {
                    r.lease.valid(now) && Self::offer_identity_matches(q.as_tuple(), *k)
                })
            {
                if let Some(state) = self.finds.get_mut(&q) {
                    state.active = false;
                    state.schedule = None;
                }
                continue;
            }
            let Some(schedule) = self
                .finds
                .get(&q)
                .and_then(|s| s.active.then_some(s.schedule))
                .flatten()
            else {
                if let Some(state) = self.finds.get_mut(&q) {
                    state.schedule = None;
                }
                continue;
            };
            self.queue_normal(
                vec![Entry::service(
                    entry_type::FIND_SERVICE,
                    q.service,
                    q.instance,
                    q.major,
                    q.minor,
                    someipx_wire::sd::FIND_TTL_PLACEHOLDER,
                )],
                Vec::new(),
                self.target,
            )?;
            self.track_send(self.target, SentTimer::Find(q, schedule));
            if let Some(state) = self.finds.get_mut(&q) {
                state.schedule = None;
            }
        }
        Ok(())
    }

    fn tick_provider_initial_retries(&mut self, now: MonoTime) -> Result<(), SdError> {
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
        Ok(())
    }

    fn tick_wanted_subscriptions(&mut self, now: MonoTime) -> Result<(), SdError> {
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
            let attempt = self.wanted[&(key, group)].attempt;
            self.emit(SdEvent::Subscription {
                key,
                group,
                attempt,
                state: SubscriptionState::Expired,
            })?;
            // The lease is already unusable. Record the reported state only
            // after queue admission, so resource pressure cannot lose expiry.
            let next_attempt =
                (!self.wanted[&(key, group)].awaiting_ack).then(|| self.alloc_attempt_id());
            let s = self.wanted.get_mut(&(key, group)).unwrap();
            s.state = SubscriptionState::Expired;
            s.pre_ack_eligible = false;
            if let Some(next_attempt) = next_attempt {
                s.sent_once = false;
                s.attempt = next_attempt;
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
}
