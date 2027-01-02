use super::consumer::ConsumerGroupLedger;
use super::types::{
    ConsumerAction, EventMemberSpec, INITIAL_RETRY_DELAY, MAX_PENDING_SAMPLES, PendingSampleMeta,
};
use crate::id::{HandleId, SdSubscriptionAttempt, SdSubscriptionGeneration};
use crate::sd::SubscriptionState as SdSubscriptionState;
use crate::service::SubscriptionStatus;
use crate::time::MonoTime;
use std::collections::{BTreeMap, BTreeSet};

impl ConsumerGroupLedger {
    /// Handle an SD subscription state transition for `(group, generation, attempt)`.
    ///
    /// Returns `false` (and performs zero state mutations or actions) if
    /// `generation` does not match the current bound SD subscription for `group`
    /// (for example a late `Closed`, `Active`, `Expired`, or `Recovering` from
    /// an earlier retired demand period).
    #[allow(clippy::too_many_arguments)]
    pub fn on_sd_subscription_state(
        &mut self,
        members: &[EventMemberSpec],
        group: u16,
        generation: SdSubscriptionGeneration,
        attempt: SdSubscriptionAttempt,
        wire_state: SdSubscriptionState,
        live_service_consumers: &BTreeSet<HandleId>,
        actions: &mut Vec<ConsumerAction>,
    ) -> bool {
        if !self
            .group_bindings
            .get(&group)
            .is_some_and(|b| b.sd_generation == generation)
        {
            return false;
        }
        let local_failure =
            wire_state == SdSubscriptionState::Active && self.failed_multicast.contains(&group);
        let accepted = wire_state == SdSubscriptionState::Active && !local_failure;
        let state_value = map_wire_state_status(&wire_state, local_failure);

        self.apply_group_state_transition(
            group,
            attempt,
            &wire_state,
            local_failure,
            accepted,
            actions,
        );
        self.retain_current_fields(members, actions);

        let events: Vec<u16> = members
            .iter()
            .filter(|m| m.groups.contains(&group) && self.events.contains(&m.id))
            // Preserve reachability of an Event still covered by another active group.
            .filter(|m| accepted || !m.groups.iter().any(|g| self.active.contains(g)))
            .map(|m| m.id)
            .collect();
        let recipients = accepted.then(|| {
            live_service_consumers
                .iter()
                .filter(|h| {
                    !self.missing_initials.contains_key(h) && !self.other_missing.contains(h)
                })
                .copied()
                .collect()
        });
        actions.push(ConsumerAction::SetStatus {
            events: events.clone(),
            state: state_value,
            recipients,
        });

        if accepted {
            self.flush_pending_on_active(
                group,
                generation,
                attempt,
                events,
                live_service_consumers,
                actions,
            );
        } else if local_failure
            || matches!(
                wire_state,
                SdSubscriptionState::Rejected(_)
                    | SdSubscriptionState::Expired
                    | SdSubscriptionState::Closed
                    | SdSubscriptionState::Recovering
            )
        {
            self.initial_consumers.remove(&group);
            self.strip_group_from_pending(group, actions);
        }
        true
    }

    fn apply_group_state_transition(
        &mut self,
        group: u16,
        attempt: SdSubscriptionAttempt,
        wire_state: &SdSubscriptionState,
        local_failure: bool,
        accepted: bool,
        actions: &mut Vec<ConsumerAction>,
    ) {
        if accepted {
            self.active.insert(group);
            self.initial_consumers.remove(&group);
            if let Some(binding) = self.group_bindings.get_mut(&group)
                && binding.attempt == attempt
            {
                binding.pre_ack_eligible = false;
            }
            return;
        }
        self.active.remove(&group);
        actions.push(ConsumerAction::DropMulticast { group });
        if *wire_state == SdSubscriptionState::Closed {
            self.group_bindings.remove(&group);
            self.groups.remove(&group);
        } else if (matches!(
            wire_state,
            SdSubscriptionState::Rejected(_)
                | SdSubscriptionState::Expired
                | SdSubscriptionState::Recovering
        ) || local_failure)
            && let Some(binding) = self.group_bindings.get_mut(&group)
        {
            binding.pre_ack_eligible = false;
        }
    }

    fn flush_pending_on_active(
        &mut self,
        group: u16,
        generation: SdSubscriptionGeneration,
        attempt: SdSubscriptionAttempt,
        events: Vec<u16>,
        live_service_consumers: &BTreeSet<HandleId>,
        actions: &mut Vec<ConsumerAction>,
    ) {
        let mut dropped_stale = Vec::new();
        for event_id in events {
            let matches_attempt = self.pending_samples.get(&event_id).is_some_and(|meta| {
                meta.admitted_groups.get(&group) == Some(&(generation, attempt))
            });
            if matches_attempt && let Some(mut meta) = self.pending_samples.remove(&event_id) {
                meta.recipients
                    .retain(|h| live_service_consumers.contains(h));
                if meta.recipients.is_empty() {
                    dropped_stale.push(event_id);
                } else {
                    let cache_field = self.field_events.contains(&event_id)
                        && (!self.missing_initials.is_empty() || !self.other_missing.is_empty());
                    actions.push(ConsumerAction::FlushPendingSample {
                        event_id,
                        recipients: meta.recipients,
                        cache_field,
                    });
                }
            }
        }
        // Strip `group` from any remaining pending samples admitted under an
        // earlier superseded attempt of this same `(group, generation)`.
        self.pending_samples.retain(|event_id, meta| {
            if meta
                .admitted_groups
                .get(&group)
                .is_some_and(|&(g, a)| g != generation || a != attempt)
            {
                meta.admitted_groups.remove(&group);
                if meta.admitted_groups.is_empty() {
                    dropped_stale.push(*event_id);
                    return false;
                }
            }
            true
        });
        if !dropped_stale.is_empty() {
            actions.push(ConsumerAction::DropPendingSamples {
                event_ids: dropped_stale,
            });
        }
    }

    /// Account for caching a Field payload of `payload_len` bytes.
    pub fn record_cache_field(
        &mut self,
        event_id: u16,
        payload_len: usize,
        actions: &mut Vec<ConsumerAction>,
    ) {
        self.cached_field_sizes.remove(&event_id);
        let bytes: usize = self
            .cached_field_sizes
            .values()
            .map(|&len| len.saturating_add(self.cache_entry_overhead))
            .fold(0usize, usize::saturating_add);
        let fits = payload_len
            .checked_add(self.cache_entry_overhead)
            .is_some_and(|needed| needed <= self.cache_capacity.saturating_sub(bytes));
        if fits {
            self.cached_field_sizes.insert(event_id, payload_len);
            self.uncached_fields.remove(&event_id);
            actions.push(ConsumerAction::StoreCachedField { event_id });
        } else if self.uncached_fields.insert(event_id) {
            actions.push(ConsumerAction::FieldCacheExhausted { event_id });
        }
    }

    /// Attempt to restore any consumers waiting in `missing_initials` now that
    /// `fresh` has just arrived.
    fn restore_fresh_initials(&mut self, fresh: u16, actions: &mut Vec<ConsumerAction>) {
        let restored: Vec<(HandleId, BTreeSet<u16>)> = self
            .missing_initials
            .iter()
            .filter(|(handle, fields)| {
                !self.other_missing.contains(handle)
                    && !self
                        .initial_consumers
                        .values()
                        .any(|pending| pending.contains(handle))
                    && fields.iter().all(|id| {
                        self.confirmed_events.contains(id)
                            && (*id == fresh || self.cached_field_sizes.contains_key(id))
                    })
            })
            .map(|(&handle, fields)| (handle, fields.clone()))
            .collect();
        for (handle, fields) in restored {
            let recipients = BTreeSet::from([handle]);
            actions.push(ConsumerAction::SetStatus {
                events: self.confirmed_events.iter().copied().collect(),
                state: SubscriptionStatus::Active,
                recipients: Some(recipients.clone()),
            });
            for id in fields.into_iter().filter(|id| *id != fresh) {
                actions.push(ConsumerAction::DeliverCachedField {
                    event_id: id,
                    recipients: recipients.clone(),
                });
            }
            self.missing_initials.remove(&handle);
        }
        if !self.is_static && self.missing_initials.is_empty() && self.other_missing.is_empty() {
            let evicted: Vec<u16> = self.cached_field_sizes.keys().copied().collect();
            self.cached_field_sizes.clear();
            self.uncached_fields.clear();
            if !evicted.is_empty() {
                actions.push(ConsumerAction::EvictCachedFields { event_ids: evicted });
            }
        }
    }

    /// Process an incoming network notification for `member` (after period validation).
    ///
    /// Samples arriving for a non-active group are buffered ONLY when at least
    /// one covering group has an active [`super::GroupSubscriptionBinding`] whose
    /// current attempt has completed wire transmission (`pre_ack_eligible`),
    /// preventing stale notifications during an unsubscribe/resubscribe gap,
    /// rejection/expiry interval, or superseded Offer attempt from polluting a
    /// replacement subscription.
    pub fn on_notification(
        &mut self,
        now: MonoTime,
        member: &EventMemberSpec,
        payload_len: usize,
        all_service_consumers: &BTreeMap<HandleId, Vec<u16>>,
        actions: &mut Vec<ConsumerAction>,
    ) {
        let active = member.groups.iter().any(|g| self.active.contains(g));
        if active
            && member.is_field_notifier
            && (self.is_static
                || !self.missing_initials.is_empty()
                || !self.other_missing.is_empty())
        {
            self.record_cache_field(member.id, payload_len, actions);
            self.restore_fresh_initials(member.id, actions);
        }
        if active {
            actions.push(ConsumerAction::DeliverLive {
                event_id: member.id,
            });
        }
        let (admitted_groups, recipients) =
            self.collect_pre_ack_admission(active, member, all_service_consumers);
        if !admitted_groups.is_empty() && !recipients.is_empty() {
            self.enqueue_pending_or_overflow(
                now,
                active,
                member,
                all_service_consumers,
                admitted_groups,
                recipients,
                actions,
            );
        }
    }

    fn collect_pre_ack_admission(
        &self,
        active: bool,
        member: &EventMemberSpec,
        all_service_consumers: &BTreeMap<HandleId, Vec<u16>>,
    ) -> (
        BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)>,
        BTreeSet<HandleId>,
    ) {
        if !active {
            let admitted: BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)> = member
                .groups
                .iter()
                .filter_map(|g| {
                    let b = self.group_bindings.get(g)?;
                    b.pre_ack_eligible
                        .then_some((*g, (b.sd_generation, b.attempt)))
                })
                .collect();
            let recips = if admitted.is_empty() {
                BTreeSet::new()
            } else {
                all_service_consumers
                    .iter()
                    .filter(|(_, events)| events.contains(&member.id))
                    .map(|(&handle, _)| handle)
                    .collect()
            };
            return (admitted, recips);
        }
        if !member.is_field_notifier {
            return (BTreeMap::new(), BTreeSet::new());
        }
        let mut admitted = BTreeMap::new();
        let mut recips = BTreeSet::new();
        for g in &member.groups {
            if self.active.contains(g)
                && let Some(handles) = self.initial_consumers.get(g)
                && !handles.is_empty()
                && let Some(binding) = self.group_bindings.get(g)
                && binding.pre_ack_eligible
            {
                admitted.insert(*g, (binding.sd_generation, binding.attempt));
                for handle in handles {
                    if all_service_consumers
                        .get(handle)
                        .is_some_and(|events| events.contains(&member.id))
                    {
                        recips.insert(*handle);
                    }
                }
            }
        }
        (admitted, recips)
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_pending_or_overflow(
        &mut self,
        now: MonoTime,
        active: bool,
        member: &EventMemberSpec,
        all_service_consumers: &BTreeMap<HandleId, Vec<u16>>,
        admitted_groups: BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)>,
        recipients: BTreeSet<HandleId>,
        actions: &mut Vec<ConsumerAction>,
    ) {
        self.pending_samples.remove(&member.id);
        if self.pending_samples.len() < MAX_PENDING_SAMPLES {
            self.pending_samples.insert(
                member.id,
                PendingSampleMeta {
                    recipients,
                    admitted_groups,
                },
            );
            actions.push(ConsumerAction::StorePendingSample {
                event_id: member.id,
            });
            return;
        }
        actions.push(ConsumerAction::PendingBufferExhausted {
            event_id: member.id,
        });
        let affected: BTreeSet<HandleId> = all_service_consumers
            .iter()
            .filter(|(handle, events)| {
                events.contains(&member.id) && (!active || recipients.contains(handle))
            })
            .map(|(&handle, events)| {
                if member.is_field_notifier {
                    self.missing_initials.insert(
                        handle,
                        events
                            .iter()
                            .copied()
                            .filter(|id| self.field_events.contains(id))
                            .collect(),
                    );
                }
                handle
            })
            .collect();
        actions.push(ConsumerAction::SetStatus {
            events: vec![member.id],
            state: SubscriptionStatus::Rejected,
            recipients: Some(affected),
        });
        if member.is_field_notifier {
            for &group in &member.groups {
                self.retry_initial_at
                    .entry(group)
                    .or_insert_with(|| now.saturating_add(INITIAL_RETRY_DELAY));
            }
        }
    }

    /// Remove a restored consumer handle after cross-lane shared initial recovery.
    pub fn mark_consumer_restored(&mut self, handle: HandleId, actions: &mut Vec<ConsumerAction>) {
        self.missing_initials.remove(&handle);
        self.other_missing.remove(&handle);
        if !self.is_static && self.missing_initials.is_empty() && self.other_missing.is_empty() {
            let evicted: Vec<u16> = self.cached_field_sizes.keys().copied().collect();
            self.cached_field_sizes.clear();
            self.uncached_fields.clear();
            if !evicted.is_empty() {
                actions.push(ConsumerAction::EvictCachedFields { event_ids: evicted });
            }
        }
    }
}

fn map_wire_state_status(
    wire_state: &SdSubscriptionState,
    local_failure: bool,
) -> SubscriptionStatus {
    if local_failure {
        return SubscriptionStatus::Rejected;
    }
    match wire_state {
        SdSubscriptionState::Pending => SubscriptionStatus::PendingAck,
        SdSubscriptionState::Active => SubscriptionStatus::Active,
        SdSubscriptionState::Rejected(_) => SubscriptionStatus::Rejected,
        SdSubscriptionState::Expired => SubscriptionStatus::Expired,
        SdSubscriptionState::Recovering => SubscriptionStatus::Recovering,
        SdSubscriptionState::Closed => SubscriptionStatus::Closed,
    }
}
