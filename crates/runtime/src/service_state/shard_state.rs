//! Per-shard discovery, domain online/pause/forget state, subscription status,
//! and inbound network notification delivery.

use crate::global::GlobalState;
use crate::registry::{
    as_service_ref, from_proto_query, from_proto_service, map_service_error, to_proto_service,
    to_proto_sub_state,
};
use crate::shard::DomainShard;
use someipx_ipc::*;
use someipx_protocol::id::HandleId;
use someipx_protocol::service::MinorResolution;
use std::collections::BTreeSet;

impl DomainShard {
    pub(crate) fn offered_services(&self) -> Vec<(ServiceKey, u64)> {
        self.registry
            .offered_services()
            .into_iter()
            .map(|(k, period)| (from_proto_service(&k), period.raw()))
            .collect()
    }

    pub(crate) fn discovery_queries(&self) -> Vec<DiscoveryQuery> {
        self.registry
            .discovery_queries()
            .iter()
            .map(from_proto_query)
            .collect()
    }

    pub(crate) fn discovered(
        &mut self,
        global: &GlobalState,
        service: ServiceKey,
        minor: u32,
        available: bool,
    ) -> Result<(), Error> {
        let already_present = self
            .registry
            .found_minor(as_service_ref(&service))
            .is_some();
        let reserved = if available && !already_present {
            global.try_reserve_discovered()
        } else {
            true
        };
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        let delta = match self.registry.discovered(
            to_proto_service(&service),
            minor,
            available,
            reserved,
            &active_remote,
            &live_contracts,
            &mut removed,
            &mut actions,
        ) {
            Ok(delta) => delta,
            Err(err) => {
                if available && !already_present && reserved {
                    global.release_discovered(1);
                }
                return Err(map_service_error(err));
            }
        };
        if delta < 0 {
            global.release_discovered((-delta) as usize);
        } else if delta == 0 && available && !already_present && reserved {
            global.release_discovered(1);
        }
        if !actions.is_empty() {
            log::info!(
                target: "network.sd",
                "boot={} event=discovery {} minor={minor} available={available}",
                global.boot,
                crate::file_diagnostics::FmtService(&service)
            );
        }
        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, removed);
        Ok(())
    }

    pub(crate) fn refresh_service_interests_if_needed(&mut self, global: &GlobalState) {
        if self.uncovered_remote_interests {
            self.refresh_service_interests(global);
        }
    }

    pub(crate) fn refresh_service_interests(&mut self, global: &GlobalState) {
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        self.registry
            .refresh_service_interests(&active_remote, &live_contracts, &mut actions);
        self.apply_service_actions(global, actions);
    }

    pub(crate) fn used_service_period(
        &self,
        global: &GlobalState,
        service: &ServiceKey,
    ) -> Option<u64> {
        let sref = as_service_ref(service);
        let has_active_call = if self.registry.local_interest_count(sref) > 0 {
            false
        } else {
            self.active_remote_call_services(global.mono_now())
                .contains(&to_proto_service(service))
        };
        self.registry
            .used_service_period(sref, has_active_call)
            .map(|p| p.raw())
    }

    pub(crate) fn used_services(&self, global: &GlobalState) -> Vec<(ServiceKey, u64)> {
        let active_remote = if self.uncovered_remote_interests {
            self.active_remote_call_services(global.mono_now())
        } else {
            BTreeSet::new()
        };
        self.registry
            .used_services(&active_remote)
            .into_iter()
            .map(|(s, p)| (from_proto_service(&s), p.raw()))
            .collect()
    }

    pub(crate) fn discovery_status(
        &mut self,
        global: &GlobalState,
        service: ServiceKey,
        discovered: bool,
    ) {
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        let changed = self.registry.discovery_status(
            to_proto_service(&service),
            discovered,
            &active_remote,
            &live_contracts,
            &mut removed,
            &mut actions,
        );
        if changed {
            log::info!(
                target: "network.sd",
                "boot={} event=discovery_changed {} available={discovered}",
                global.boot,
                crate::file_diagnostics::FmtService(&service)
            );
        }
        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, removed);
    }

    pub(crate) fn emit_service_state(
        &self,
        global: &GlobalState,
        service: &ServiceKey,
        discovered: bool,
    ) {
        let minor = self.service_minor(global, service);
        let effective_discovered = discovered && !self.domain_effectively_offline(&service.domain);
        let transport_ready = self.ready(global, service);
        let shard_idx = self.shard_index();
        // Level 1 -> Level 2 short read; sort by session ID for deterministic delivery.
        let sessions = global.sessions.read();
        let mut ordered: Vec<_> = sessions
            .apps
            .values()
            .filter(|app| app.is_alive_relaxed())
            .collect();
        ordered.sort_by_key(|app| app.id());
        for app in ordered {
            global.event_to(
                shard_idx,
                app,
                Event::Service {
                    service: service.clone(),
                    minor,
                    discovered: effective_discovered,
                    transport_ready,
                },
            );
        }
    }

    pub(crate) fn service_minor(&self, global: &GlobalState, service: &ServiceKey) -> Option<u32> {
        match self.registry.resolve_minor(as_service_ref(service)) {
            MinorResolution::Resolved(minor) => Some(minor),
            MinorResolution::CheckStaticContracts => {
                let sessions = global.sessions.read();
                let mut ordered: Vec<_> = sessions
                    .apps
                    .values()
                    .filter(|app| app.is_alive_relaxed())
                    .collect();
                ordered.sort_by_key(|app| app.id());
                for app in ordered {
                    let Some(doc) = app.config.as_deref() else {
                        continue;
                    };
                    if let Some(interface) = doc.contracts().find(|s| {
                        s.domain == service.domain
                            && s.service_id == service.service_id
                            && s.instance_id == service.instance_id
                            && s.major == service.major
                    }) {
                        if doc
                            .domains
                            .iter()
                            .any(|d| d.name == service.domain && d.discovery.is_none())
                        {
                            return Some(interface.minor);
                        }
                        return None;
                    }
                }
                Some(0)
            }
        }
    }

    pub(crate) fn local_available(&self, s: &ServiceKey) -> bool {
        self.registry.local_available(as_service_ref(s))
    }

    pub(crate) fn ready(&self, global: &GlobalState, s: &ServiceKey) -> bool {
        self.registry
            .ready(as_service_ref(s), global.connections.healthy(s))
    }

    pub(crate) fn set_transport_ready(
        &mut self,
        global: &GlobalState,
        service: ServiceKey,
        ready: bool,
    ) {
        let healthy = global.connections.healthy(&service);
        let mut actions = Vec::new();
        self.registry
            .set_transport_ready(to_proto_service(&service), ready, healthy, &mut actions);
        self.apply_service_actions(global, actions);
    }

    pub(crate) fn domain_effectively_offline(&self, domain: &str) -> bool {
        self.registry.domain_effectively_offline(domain)
    }

    pub(crate) fn set_domain_online(&mut self, global: &GlobalState, domain: &str, online: bool) {
        let effective_online = online && !self.registry.domain_paused(domain);
        global.connections.domain_state(domain, effective_online);
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        let changed = self.registry.set_domain_online(
            domain,
            online,
            &active_remote,
            &live_contracts,
            &mut actions,
        );
        if changed {
            global.flight_recorder.record(
                "domain",
                if online { "online" } else { "offline" },
                Some(domain),
                None,
                None,
                format!("paused={}", self.registry.domain_paused(domain)),
            );
            log::info!(
                target: "runtime.domain",
                "boot={} domain={domain} online={online} paused={}",
                global.boot,
                self.registry.domain_paused(domain)
            );
        }
        self.apply_service_actions(global, actions);
        if changed {
            self.sync_all_direct_event_fanout(global);
        }
    }

    pub(crate) fn pause_domain(&mut self, global: &GlobalState, domain: &str) -> bool {
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        if !self
            .registry
            .pause_domain(domain, &active_remote, &live_contracts, &mut actions)
        {
            return false;
        }
        global
            .flight_recorder
            .record("domain", "paused", Some(domain), None, None, "");
        log::info!(
            target: "runtime.domain",
            "boot={} domain={domain} paused=true",
            global.boot
        );
        global.connections.domain_state(domain, false);
        self.apply_service_actions(global, actions);
        self.sync_all_direct_event_fanout(global);
        self.domain_pause_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        true
    }

    pub(crate) fn resume_domain(&mut self, global: &GlobalState, domain: &str) -> bool {
        let mut actions = Vec::new();
        let (changed, effective_online) = self.registry.resume_domain(domain, &mut actions);
        if !changed {
            return false;
        }
        global.flight_recorder.record(
            "domain",
            "resumed",
            Some(domain),
            None,
            None,
            format!("offline={}", self.registry.domain_offline(domain)),
        );
        log::info!(
            target: "runtime.domain",
            "boot={} domain={domain} paused=false offline={}",
            global.boot,
            self.registry.domain_offline(domain)
        );
        self.domain_pause_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        if effective_online {
            global.connections.domain_state(domain, true);
        }
        self.apply_service_actions(global, actions);
        if effective_online {
            let local_services: Vec<ServiceKey> = self
                .registry
                .domain_services(domain)
                .into_iter()
                .filter(|s| self.registry.local_available(s))
                .map(|s| from_proto_service(&s))
                .collect();
            for service in local_services {
                self.maybe_propose_direct_for_service(global, &service);
            }
        }
        self.sync_all_direct_event_fanout(global);
        true
    }

    pub(crate) fn set_sd_domain_active(
        &mut self,
        global: &GlobalState,
        domain: &str,
        active: bool,
    ) {
        self.active_sd_domains_tx.send_modify(|set| {
            if active {
                set.insert(domain.to_owned());
            } else {
                set.remove(domain);
            }
        });
        self.sync_all_direct_event_fanout(global);
    }

    pub(crate) fn forget_domain(&mut self, global: &GlobalState, domain: &str) {
        self.publication_wakeups.remove(domain);
        global.connections.domain_state(domain, false);
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        let (removed_found, was_paused) = self.registry.forget_domain(
            domain,
            &active_remote,
            &live_contracts,
            &mut removed,
            &mut actions,
        );
        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, removed);
        if was_paused {
            self.domain_pause_tx
                .send_modify(|rev| *rev = rev.wrapping_add(1));
        }
        self.set_sd_domain_active(global, domain, false);
        global.connections.forget_domain(domain);
        if removed_found > 0 {
            global.release_discovered(removed_found);
        }
        let released = self.network_publications.forget_domain(domain);
        if released > 0 {
            self.calls_lease.release(&global.calls_quota, released);
        }
        global.flight_recorder.record(
            "domain",
            "forgotten",
            Some(domain),
            None,
            None,
            format!("dropped_pub_bytes={released}"),
        );
        log::info!(
            target: "runtime.domain",
            "boot={} domain={domain} event=forgotten dropped_pub_bytes={released}",
            global.boot
        );
    }

    pub(crate) fn subscription_intents(&self) -> Vec<(u64, ServiceKey, Vec<u16>)> {
        self.registry
            .subscription_intents()
            .into_iter()
            .map(|intent| {
                (
                    intent.handle.raw(),
                    from_proto_service(&intent.service),
                    intent.events,
                )
            })
            .collect()
    }

    pub(crate) fn network_subscription_status(
        &mut self,
        global: &GlobalState,
        service: &ServiceKey,
        event_ids: &[u16],
        state: SubscriptionState,
        recipients: Option<&BTreeSet<u64>>,
    ) {
        let proto_recipients =
            recipients.map(|set| set.iter().copied().map(HandleId).collect::<BTreeSet<_>>());
        let mut actions = Vec::new();
        self.registry.network_subscription_status(
            as_service_ref(service),
            event_ids,
            to_proto_sub_state(state),
            proto_recipients.as_ref(),
            &mut actions,
        );
        self.apply_service_actions(global, actions);
    }

    pub(crate) fn deliver_network_notification(
        &self,
        global: &GlobalState,
        service: ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        recipients: Option<&BTreeSet<u64>>,
    ) {
        let proto_recipients =
            recipients.map(|set| set.iter().copied().map(HandleId).collect::<BTreeSet<_>>());
        let targets = self.registry.network_notification_recipients(
            as_service_ref(&service),
            event,
            proto_recipients.as_ref(),
        );
        if targets.is_empty() {
            log::debug!(
                target: "runtime.delivery",
                "boot={} event=network_notification_dropped reason=no_subscribers {} event=0x{event:04x}",
                global.boot,
                crate::file_diagnostics::FmtService(&service)
            );
            return;
        }
        let shard_idx = self.shard_index();
        if targets.len() == 1 {
            let target = targets[0];
            if let Some(meta) = self.registry.meta(target.handle) {
                global.event_to(
                    shard_idx,
                    &meta.owner,
                    Event::Notification {
                        subscription: target.scoped_subscription.map(HandleId::raw),
                        service,
                        event,
                        wire_prefix,
                        payload,
                    },
                );
            }
            return;
        }
        for target in targets {
            if let Some(meta) = self.registry.meta(target.handle) {
                global.event_to(
                    shard_idx,
                    &meta.owner,
                    Event::Notification {
                        subscription: target.scoped_subscription.map(HandleId::raw),
                        service: service.clone(),
                        event,
                        wire_prefix,
                        payload: payload.clone(),
                    },
                );
            }
        }
    }

    pub(crate) fn available(&self, s: &ServiceKey) -> bool {
        self.registry.available(as_service_ref(s))
    }

    pub(crate) fn notify_service(&mut self, global: &GlobalState, s: &ServiceKey) {
        let up = self.available(s) && !self.domain_effectively_offline(&s.domain);
        let ready = self.ready(global, s);
        log::info!(
            target: "runtime.service",
            "boot={} event=service_state {} available={up} transport_ready={ready}",
            global.boot,
            crate::file_diagnostics::FmtService(s)
        );
        let mut actions = Vec::new();
        self.registry
            .notify_service(as_service_ref(s), &mut actions);
        self.apply_service_actions(global, actions);
    }
}
