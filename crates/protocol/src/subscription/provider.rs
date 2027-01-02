use crate::id::{ProviderRegistration, PublicationOrigin, ServiceKey};
use std::collections::{BTreeMap, BTreeSet};

/// Provider-side tracker for pending dynamic Field initial-value retries and
/// static subscriber initial-value delivery deduplication.
///
/// Bounded by active SD provider registrations (dynamic) and active static
/// subscriber configurations (static).
#[derive(Debug, Default, Clone)]
pub struct ProviderInitialTracker {
    pending_dynamic: BTreeMap<(ServiceKey, ProviderRegistration), BTreeSet<u16>>,
    static_delivered: BTreeMap<(ServiceKey, u16, u64, u64), PublicationOrigin>,
}

impl ProviderInitialTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Prune pending dynamic retries for services or registrations no longer active.
    pub fn retain_dynamic(
        &mut self,
        active_services: &BTreeSet<ServiceKey>,
        active_registrations: &BTreeSet<ProviderRegistration>,
    ) {
        self.pending_dynamic.retain(|(service, reg), _| {
            active_services.contains(service) && active_registrations.contains(reg)
        });
    }

    /// Plan which Field notifier IDs must be sent for an initial subscription or
    /// retry event. On retry, only previously failed notifier IDs are returned.
    pub fn take_dynamic_plan(
        &mut self,
        service: ServiceKey,
        registration: ProviderRegistration,
        group_events: &[u16],
        is_retry: bool,
    ) -> Vec<u16> {
        let key = (service, registration);
        let pending = self.pending_dynamic.remove(&key);
        if is_retry {
            let Some(failed) = pending else {
                return Vec::new();
            };
            group_events
                .iter()
                .copied()
                .filter(|id| failed.contains(id))
                .collect()
        } else {
            group_events.to_vec()
        }
    }

    /// Record failed notifier IDs for `registration`. Returns `true` if a retry
    /// should be scheduled in `SdMachine`.
    pub fn record_dynamic_failures(
        &mut self,
        service: ServiceKey,
        registration: ProviderRegistration,
        failed: BTreeSet<u16>,
    ) -> bool {
        if failed.is_empty() {
            return false;
        }
        self.pending_dynamic.insert((service, registration), failed);
        true
    }

    /// Immediately cancel any pending retries for `registration` (e.g. unsubscribed/withdrawn).
    pub fn cancel_registration(&mut self, service: ServiceKey, registration: ProviderRegistration) {
        self.pending_dynamic.remove(&(service, registration));
    }

    /// Cancel all pending retries for a given `(service, group, peer)` on unsubscribe.
    pub fn cancel_peer_group(
        &mut self,
        service: ServiceKey,
        group: u16,
        peer: std::net::SocketAddr,
    ) {
        self.pending_dynamic
            .retain(|(svc, reg), _| !(*svc == service && reg.group == group && reg.peer == peer));
    }

    /// Return the currently tracked dynamic `(service, registration)` keys for
    /// external liveness inspection without introducing callbacks into the kernel.
    pub fn pending_dynamic_keys(&self) -> Vec<(ServiceKey, ProviderRegistration)> {
        self.pending_dynamic.keys().copied().collect()
    }

    #[inline]
    pub fn pending_dynamic_count(&self) -> usize {
        self.pending_dynamic.len()
    }

    /// Prune static initial-value records whose service, generation, or publication
    /// origin is no longer valid.
    pub fn retain_static(
        &mut self,
        valid_entries: &BTreeMap<(ServiceKey, u64), u64>,
        valid_origins: &BTreeSet<PublicationOrigin>,
    ) {
        self.static_delivered
            .retain(|(service, _, sub_id, generation), origin| {
                valid_entries.get(&(*service, *sub_id)) == Some(generation)
                    && valid_origins.contains(origin)
            });
    }

    /// Whether a static initial value for `(service, event_id, sub_id, gen)` with
    /// `origin` still needs to be sent.
    pub fn needs_static_initial(
        &self,
        service: ServiceKey,
        event_id: u16,
        subscriber_id: u64,
        static_generation: u64,
        origin: PublicationOrigin,
    ) -> bool {
        self.static_delivered
            .get(&(service, event_id, subscriber_id, static_generation))
            != Some(&origin)
    }

    /// Record that a static initial value was successfully handed to the writer.
    pub fn mark_static_initial_sent(
        &mut self,
        service: ServiceKey,
        event_id: u16,
        subscriber_id: u64,
        static_generation: u64,
        origin: PublicationOrigin,
    ) {
        self.static_delivered.insert(
            (service, event_id, subscriber_id, static_generation),
            origin,
        );
    }

    #[inline]
    pub fn static_delivered_count(&self) -> usize {
        self.static_delivered.len()
    }
}
