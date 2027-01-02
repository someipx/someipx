//! Public [`Runtime`] facade for service discovery, domain availability/pause
//! control, subscription status, and network publication queues.

use super::NetworkPublication;
use crate::Runtime;
use crate::registry::as_service_ref;
use someipx_ipc::*;
use someipx_protocol::id::{DomainServiceKey, EventgroupDemandPeriod, SubscriptionPeriod};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

impl Runtime {
    /// Complete local services and their current Offer period across all shards.
    pub fn offered_services(&self) -> Vec<(ServiceKey, u64)> {
        let mut out = Vec::new();
        for slot in &self.shards {
            out.extend(slot.lock().offered_services());
        }
        out
    }

    pub fn offered_services_in_shard(&self, shard: usize) -> Vec<(ServiceKey, u64)> {
        self.shards[shard].lock().offered_services()
    }

    pub fn discovery_queries(&self) -> Vec<DiscoveryQuery> {
        let mut set = BTreeSet::new();
        for slot in &self.shards {
            set.extend(slot.lock().discovery_queries());
        }
        set.into_iter().collect()
    }

    pub fn discovery_queries_in_shard(&self, shard: usize) -> Vec<DiscoveryQuery> {
        self.shards[shard].lock().discovery_queries()
    }

    pub fn discovery_capacity(&self) -> usize {
        crate::limits::MAX_DISCOVERED_SERVICES.saturating_sub(
            self.global
                .discovered_count
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    pub fn discovered(
        &self,
        service: ServiceKey,
        minor: u32,
        available: bool,
    ) -> Result<(), Error> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .discovered(&self.global, service, minor, available)
    }

    pub fn used_service_period(&self, service: &ServiceKey) -> Option<u64> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .used_service_period(&self.global, service)
    }

    /// Continuous local subscription lifecycle for a remote service, strictly
    /// distinct from `used_service_period` so last-unsubscribe + immediate
    /// resubscribe while `Use` remains never inherits prior network state.
    pub fn service_subscription_period(&self, service: &ServiceKey) -> Option<SubscriptionPeriod> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .registry
            .service_subscription_period(as_service_ref(service))
    }

    /// Authoritative continuous Eventgroup demand periods for a remote service,
    /// owned by `ServiceRegistry`. Demand `0 -> >0` creates a new period; demand
    /// `>0 -> 0` ends it; overlapping changes while demand stays `>0` keep the
    /// exact same period.
    pub fn service_group_demand_periods(
        &self,
        service: &ServiceKey,
    ) -> BTreeMap<u16, EventgroupDemandPeriod> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .registry
            .service_group_demand_periods(as_service_ref(service))
    }

    /// Authoritative continuous demand period for one `(service, group)`.
    pub fn eventgroup_demand_period(
        &self,
        service: &ServiceKey,
        group: u16,
    ) -> Option<EventgroupDemandPeriod> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .registry
            .eventgroup_demand_period(as_service_ref(service), group)
    }

    pub fn used_services(&self) -> Vec<(ServiceKey, u64)> {
        let mut out = Vec::new();
        for slot in &self.shards {
            out.extend(slot.lock().used_services(&self.global));
        }
        out
    }

    pub fn used_services_in_shard(&self, shard: usize) -> Vec<(ServiceKey, u64)> {
        self.shards[shard].lock().used_services(&self.global)
    }

    pub fn discovery_status(&self, service: ServiceKey, discovered: bool) {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .discovery_status(&self.global, service, discovered);
    }

    pub fn set_transport_ready(&self, service: ServiceKey, ready: bool) {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .set_transport_ready(&self.global, service, ready);
    }

    pub fn set_domain_online(&self, domain: &str, online: bool) {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .set_domain_online(&self.global, domain, online);
    }

    pub fn pause_domain(&self, domain: &str) -> bool {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .pause_domain(&self.global, domain)
    }

    /// Atomically pause `domain` and subscribe to its shard's active SD domain set.
    pub async fn pause_domain_and_watch_sd(
        &self,
        domain: String,
    ) -> Result<(bool, tokio::sync::watch::Receiver<BTreeSet<String>>), Error> {
        let index = self.shard_for_domain(&domain);
        self.on_owner(index, 0, move |rt| {
            let mut shard = rt.shards[index].lock();
            let changed = shard.pause_domain(&rt.global, &domain);
            (changed, shard.active_sd_domains_tx.subscribe())
        })
        .await
    }

    pub async fn resume_domain_on_owner(&self, domain: String) -> Result<(), Error> {
        self.on_owner(self.shard_for_domain(&domain), 0, move |rt| {
            let _ = rt.resume_domain(&domain);
        })
        .await
    }

    pub fn resume_domain(&self, domain: &str) -> bool {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .resume_domain(&self.global, domain)
    }

    pub fn is_domain_paused(&self, domain: &str) -> bool {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx].lock().registry.domain_paused(domain)
    }

    pub fn domain_pause_changes_for_shard(
        &self,
        shard: usize,
    ) -> tokio::sync::watch::Receiver<u64> {
        self.shards[shard].domain_pause_tx.subscribe()
    }

    pub fn set_sd_domain_active(&self, domain: &str, active: bool) {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .set_sd_domain_active(&self.global, domain, active);
    }

    pub fn forget_domain(&self, domain: &str) {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .forget_domain(&self.global, domain);
    }

    pub fn subscription_intents(&self) -> Vec<(u64, ServiceKey, Vec<u16>)> {
        let mut out = Vec::new();
        for slot in &self.shards {
            out.extend(slot.lock().subscription_intents());
        }
        out
    }

    pub fn subscription_intents_in_shard(&self, shard: usize) -> Vec<(u64, ServiceKey, Vec<u16>)> {
        self.shards[shard].lock().subscription_intents()
    }

    pub fn network_subscription_status(
        &self,
        service: &ServiceKey,
        event_ids: &[u16],
        state: SubscriptionState,
        recipients: Option<&BTreeSet<u64>>,
    ) {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx].lock().network_subscription_status(
            &self.global,
            service,
            event_ids,
            state,
            recipients,
        );
    }

    pub fn deliver_network_notification(
        &self,
        service: ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        recipients: Option<&BTreeSet<u64>>,
    ) {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx].lock().deliver_network_notification(
            &self.global,
            service,
            event,
            wire_prefix,
            payload,
            recipients,
        );
    }

    pub fn network_publication_wakeup(&self, domain: &str) -> Arc<tokio::sync::Notify> {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .network_publication_wakeup(domain)
    }

    pub fn take_network_publications(
        &self,
        domain: &str,
        max_items: usize,
        max_bytes: usize,
    ) -> (Vec<NetworkPublication>, bool) {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx].lock().take_network_publications(
            &self.global,
            domain,
            max_items,
            max_bytes,
        )
    }

    pub fn field_initial_values(
        &self,
        service: &ServiceKey,
        events: &[u16],
    ) -> Vec<NetworkPublication> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .field_initial_values(service, events)
    }

    /// Synchronize authoritative normalized Event-to-Eventgroup mappings from
    /// the daemon's effective configuration into every domain shard's
    /// `ServiceRegistry`, reconciling live subscriptions' group sets and
    /// continuous demand periods atomically.
    pub fn sync_effective_event_groups(
        &self,
        effective: &someipx_config::EffectiveConfig,
    ) -> Result<(), Error> {
        let mut by_shard: Vec<BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>>> =
            vec![BTreeMap::new(); self.shards.len()];
        let mut network_domains_by_shard: Vec<BTreeSet<String>> =
            vec![BTreeSet::new(); self.shards.len()];
        let mut static_subs_by_shard: Vec<BTreeSet<DomainServiceKey>> =
            vec![BTreeSet::new(); self.shards.len()];
        for domain in effective.domains.values() {
            if domain.discovery.is_some() {
                let shard_idx = self.shard_for_domain(&domain.name);
                network_domains_by_shard[shard_idx].insert(domain.name.clone());
            }
        }
        for service in effective.services.values() {
            if !service.static_subscribers.is_empty() {
                let shard_idx = self.shard_for_domain(&service.contract.domain);
                static_subs_by_shard[shard_idx].insert(DomainServiceKey::new(
                    &service.contract.domain,
                    service.contract.service_id,
                    service.contract.instance_id,
                    service.contract.major,
                ));
            }
        }
        for contract in effective
            .remote_services
            .values()
            .map(|r| &r.contract)
            .chain(effective.services.values().map(|s| &s.contract))
        {
            let shard_idx = self.shard_for_domain(&contract.domain);
            let key = DomainServiceKey::new(
                &contract.domain,
                contract.service_id,
                contract.instance_id,
                contract.major,
            );
            let entry = by_shard[shard_idx].entry(key).or_default();
            for ev in &contract.events {
                entry
                    .entry(ev.id)
                    .or_default()
                    .extend(ev.groups.iter().copied());
            }
        }
        for (shard_idx, ((mapping, network_domains), static_subs)) in by_shard
            .into_iter()
            .zip(network_domains_by_shard)
            .zip(static_subs_by_shard)
            .enumerate()
        {
            self.control(shard_idx, move |rt| {
                rt.shards[shard_idx].lock().sync_effective_event_groups(
                    &rt.global,
                    mapping,
                    network_domains,
                    static_subs,
                );
            })?;
        }
        Ok(())
    }

    /// Read the currently cached Field value for `handle` (for diagnostics/tests).
    #[cfg(test)]
    pub(crate) fn field_payload_value(&self, handle: u64) -> Option<Payload> {
        let shard_idx = crate::shard::decode_shard_id(handle, self.shards.len())?;
        self.shards[shard_idx]
            .lock()
            .registry
            .meta(someipx_protocol::id::HandleId(handle))
            .and_then(|m| m.field_payload.as_deref())
            .and_then(|p| p.value.clone())
    }
}
