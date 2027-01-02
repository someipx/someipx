//! Read-only structural and byte-quota invariant inspection across `GlobalState`
//! and all `DomainShard`s in strict lock-hierarchy order.

use crate::Runtime;
use crate::global::AppRole;
use crate::registry::to_proto_service;
use crate::shard::{DomainShard, decode_shard_id};
use someipx_protocol::id::{DomainServiceKey, ServiceIncarnation};
use someipx_protocol::service::RegistrationKind;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

/// Exact byte-quota state across global `ShardedQuota` and per-shard leases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaInspection {
    pub limit_bytes: usize,
    pub chunk_bytes: usize,
    pub global_leased_bytes: usize,
    pub total_shard_reserved_bytes: usize,
    pub total_shard_used_bytes: usize,
    pub exact_live_charged_bytes: usize,
}

/// Per-shard structural consistency and resource counts for deterministic verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardInspection {
    pub shard_id: usize,
    pub registry_used_bytes: usize,
    pub registry_reserved_bytes: usize,
    pub exact_resource_charged_bytes: usize,
    pub calls_used_bytes: usize,
    pub calls_reserved_bytes: usize,
    pub exact_call_charged_bytes: usize,
    pub resource_count: usize,
    pub pending_call_count: usize,
    pub call_deadline_heap_len: usize,
    pub access_token_count: usize,
    pub access_child_count: usize,
    pub direct_grant_count: usize,
    pub unacked_direct_fd_count: usize,
    pub network_publication_items: usize,
    pub network_publication_bytes: usize,
    pub zombie_session_references: usize,
    pub dangling_token_references: usize,
    pub orphan_direct_grants: usize,
    pub index_inconsistencies: usize,
}

/// Read-only structural and quota snapshot across `GlobalState` and all `DomainShard`s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeInspection {
    pub active_sessions: usize,
    pub active_network_sessions: usize,
    pub total_in_flight_ops_recorded: usize,
    pub orphan_in_flight_ops: usize,
    pub retained_field_bytes_total: usize,
    pub discovered_count: usize,
    pub registry_quota: QuotaInspection,
    pub calls_quota: QuotaInspection,
    pub shards: Vec<ShardInspection>,
}

struct ShardInvariantCounts {
    zombie_session_references: usize,
    dangling_token_references: usize,
    orphan_direct_grants: usize,
    index_inconsistencies: usize,
}

fn check_shard_registry(
    shard: &DomainShard,
    shard_id: usize,
    shard_count: usize,
    expected_group_demand_bytes: usize,
    live_sessions: &HashSet<u64>,
    counts: &mut ShardInvariantCounts,
) {
    let mut expected_provider_counts: HashMap<DomainServiceKey, usize> = HashMap::new();
    let mut expected_use_counts: HashMap<DomainServiceKey, usize> = HashMap::new();
    let mut expected_local_interests: HashMap<DomainServiceKey, usize> = HashMap::new();

    if shard.handle_meta.len() != shard.registry.registrations().len() {
        counts.index_inconsistencies += 1;
    }
    if shard.group_demand_charged_bytes != expected_group_demand_bytes {
        counts.index_inconsistencies += 1;
    }
    for (&handle, reg) in shard.registry.registrations() {
        if decode_shard_id(handle.raw(), shard_count) != Some(shard_id) {
            counts.index_inconsistencies += 1;
        }
        let Some(meta) = shard.handle_meta.get(&handle.raw()) else {
            counts.index_inconsistencies += 1;
            continue;
        };
        if !meta.owner.is_alive() || !live_sessions.contains(&meta.owner.id()) {
            counts.zombie_session_references += 1;
        }
        let local_owner = meta.owner.role == AppRole::Local;
        match &reg.kind {
            RegistrationKind::Provide(svc) => {
                *expected_provider_counts.entry(svc.clone()).or_insert(0) += 1;
            }
            RegistrationKind::Use(svc) => {
                *expected_use_counts.entry(svc.clone()).or_insert(0) += 1;
                if local_owner {
                    *expected_local_interests.entry(svc.clone()).or_insert(0) += 1;
                }
            }
            RegistrationKind::Subscribe { service: svc, .. } if local_owner => {
                *expected_local_interests.entry(svc.clone()).or_insert(0) += 1;
            }
            _ => {}
        }
    }

    for (svc, count) in &expected_provider_counts {
        if shard.registry.provider_count(svc) != *count {
            counts.index_inconsistencies += 1;
        }
    }
    for (svc, count) in &expected_use_counts {
        if shard.registry.use_count(svc) != *count {
            counts.index_inconsistencies += 1;
        }
    }
    for (svc, count) in &expected_local_interests {
        if shard.registry.local_interest_count(svc) != *count {
            counts.index_inconsistencies += 1;
        }
    }
    for svc in shard.registry.local_offers().keys() {
        if !shard.registry.compute_local_available(svc) {
            counts.index_inconsistencies += 1;
        }
    }
    for (owner_id, svc) in shard.registry.provider_periods().keys() {
        if !live_sessions.contains(&owner_id.raw())
            || !shard.registry.registrations().values().any(|r| {
                r.owner == *owner_id && matches!(&r.kind, RegistrationKind::Provide(k) if k == svc)
            })
        {
            counts.zombie_session_references += 1;
        }
    }
    for &handle in shard.registry.access_tokens().keys() {
        if !matches!(
            shard.registry.registration(handle).map(|r| &r.kind),
            Some(RegistrationKind::Use(_))
        ) {
            counts.dangling_token_references += 1;
        }
    }
    for (&child, &parent) in shard.registry.access_children() {
        if !matches!(
            shard.registry.registration(child).map(|r| &r.kind),
            Some(RegistrationKind::Subscribe { .. })
        ) || !shard.registry.access_tokens().contains_key(&parent)
        {
            counts.dangling_token_references += 1;
        }
    }
    for &handle in shard.registry.local_subscription_periods().keys() {
        if !matches!(
            shard.registry.registration(handle).map(|r| &r.kind),
            Some(RegistrationKind::Subscribe { .. })
        ) {
            counts.dangling_token_references += 1;
        }
    }
}

fn check_shard_calls_and_direct(
    shard: &DomainShard,
    shard_id: usize,
    shard_count: usize,
    live_sessions: &HashSet<u64>,
    active_shard_calls: &mut HashSet<(u64, u64, u8)>,
    counts: &mut ShardInvariantCounts,
) {
    if shard.calls.len() != shard.call_resources.len()
        || shard.calls.check_invariants().is_err()
        || shard.direct.grant_count() != shard.direct_endpoints.len()
        || shard.direct.check_invariants().is_err()
    {
        counts.index_inconsistencies += 1;
    }
    for (&token, rec) in shard.calls.iter() {
        if decode_shard_id(token, shard_count) != Some(shard_id) {
            counts.index_inconsistencies += 1;
        }
        let Some(res) = shard.call_resources.get(&token) else {
            counts.index_inconsistencies += 1;
            continue;
        };
        if !res.caller.is_alive()
            || !live_sessions.contains(&res.caller.id())
            || !res.handler.is_alive()
            || !live_sessions.contains(&res.handler.id())
        {
            counts.zombie_session_references += 1;
        }
        if shard.registry.registration(rec.handler_handle).is_none()
            || rec.access_token.is_some_and(|tok| {
                !shard
                    .registry
                    .access_token(tok)
                    .is_some_and(|t| !t.invalidated)
            })
        {
            counts.dangling_token_references += 1;
        }
        active_shard_calls.insert((rec.caller.raw(), rec.operation, shard_id as u8));
    }

    for (&key, g) in shard.direct.iter() {
        let Some(ep) = shard.direct_endpoints.get(&key) else {
            counts.orphan_direct_grants += 1;
            continue;
        };
        if !ep.caller.is_alive()
            || !live_sessions.contains(&ep.caller.id())
            || !ep.provider.is_alive()
            || !live_sessions.contains(&ep.provider.id())
        {
            counts.zombie_session_references += 1;
        }
        let proto_svc = to_proto_service(&ep.service);
        let provider_ok = shard
            .registry
            .registration(g.provider_resource.handle)
            .is_some_and(|r| {
                r.owner == g.provider
                    && matches!(&r.kind, RegistrationKind::Provide(svc) if svc == &proto_svc)
            });
        let token_ok = shard
            .registry
            .registration(g.token_resource.handle)
            .is_some_and(|r| {
                r.owner == g.caller
                    && matches!(&r.kind, RegistrationKind::Use(svc) if svc == &proto_svc)
            })
            && shard
                .registry
                .access_token(g.token_resource.handle)
                .is_some_and(|t| {
                    !t.invalidated
                        && t.incarnation
                            == ServiceIncarnation(shard.provider_generation(&ep.service))
                });
        let members_ok = !g.scope.members().is_empty() && match g.scope.subscription() {
            Some(sub) => shard.registry.registration(sub).is_some_and(|r| {
                r.owner == g.caller
                    && matches!(
                        &r.kind,
                        RegistrationKind::Subscribe { service: svc, events, .. }
                        if svc == &proto_svc && g.scope.members().iter().all(|m| events.contains(m))
                    )
            }) && g.scope.members().iter().all(|member_id| {
                shard.registry.registrations().values().any(|r| {
                    r.owner == g.provider
                        && matches!(
                            &r.kind,
                            RegistrationKind::Event { service: svc, event }
                            if svc == &proto_svc && event == member_id
                        )
                })
            }),
            None => g.scope.members().iter().all(|member_id| {
                shard.registry.registrations().values().any(|r| {
                    r.owner == g.provider
                        && matches!(
                            &r.kind,
                            RegistrationKind::Method { service: svc, method }
                            if svc == &proto_svc && method == member_id
                        )
                })
            }),
        };
        if !g.is_active()
            || !ep.caller.is_alive()
            || !ep.provider.is_alive()
            || shard.domain_effectively_offline(&ep.service.domain)
            || shard.has_other_local_service_owner(ep.provider.id(), &ep.service)
            || !provider_ok
            || !token_ok
            || !members_ok
        {
            counts.orphan_direct_grants += 1;
        }
    }
}

impl Runtime {
    /// Capture a read-only structural and byte-quota invariant snapshot across
    /// `GlobalState` and all `DomainShard`s in strict lock-hierarchy order.
    pub fn inspect(&self) -> RuntimeInspection {
        let shard_count = self.shards.len();
        let (live_sessions, active_sessions, active_network_sessions, recorded_in_flight) = {
            let table = self.global.sessions.read();
            let mut live = HashSet::with_capacity(table.apps.len());
            let mut app_sessions = 0usize;
            let mut net_sessions = 0usize;
            let mut inflight = HashSet::new();
            for (&id, app) in &table.apps {
                if !app.is_alive() {
                    continue;
                }
                live.insert(id);
                if app.role == AppRole::NetworkIngress {
                    net_sessions += 1;
                } else {
                    app_sessions += 1;
                }
                let adm = app.admission.lock();
                for (op_id, op) in adm.in_flight_ops_iter() {
                    inflight.insert((id, op_id, op.shard));
                }
            }
            (live, app_sessions, net_sessions, inflight)
        };

        let mut shards = Vec::with_capacity(shard_count);
        let mut retained_field_bytes_total = 0usize;
        let mut active_shard_calls = HashSet::new();
        let mut total_reg_reserved = 0usize;
        let mut total_reg_used = 0usize;
        let mut total_reg_exact = 0usize;
        let mut total_calls_reserved = 0usize;
        let mut total_calls_used = 0usize;
        let mut total_calls_exact = 0usize;

        for (s, slot) in self.shards.iter().enumerate() {
            let shard = slot.lock();
            retained_field_bytes_total += shard
                .field_payloads
                .values()
                .filter_map(|f| f.value.as_ref())
                .map(|p| p.len() + 128)
                .sum::<usize>();
            let registry_used_bytes = shard.registry_lease.used();
            let registry_reserved_bytes = shard.registry_lease.reserved();
            let expected_group_demand_bytes =
                crate::registry::group_demand_index_bytes(&shard.registry);
            let exact_resource_charged_bytes: usize = shard
                .handle_meta
                .values()
                .map(|r| r.charged_bytes)
                .sum::<usize>()
                .saturating_add(expected_group_demand_bytes);
            let calls_used_bytes = shard.calls_lease.used();
            let calls_reserved_bytes = shard.calls_lease.reserved();
            let exact_call_charged_bytes: usize = shard
                .call_resources
                .values()
                .map(|c| c.charged_bytes)
                .sum::<usize>()
                .saturating_add(
                    shard
                        .network_publications
                        .domains
                        .values()
                        .flat_map(|q| q.entries.iter())
                        .map(|p| p.payload.len().max(64))
                        .sum::<usize>(),
                );

            total_reg_reserved = total_reg_reserved.saturating_add(registry_reserved_bytes);
            total_reg_used = total_reg_used.saturating_add(registry_used_bytes);
            total_reg_exact = total_reg_exact.saturating_add(exact_resource_charged_bytes);
            total_calls_reserved = total_calls_reserved.saturating_add(calls_reserved_bytes);
            total_calls_used = total_calls_used.saturating_add(calls_used_bytes);
            total_calls_exact = total_calls_exact.saturating_add(exact_call_charged_bytes);

            let mut counts = ShardInvariantCounts {
                zombie_session_references: 0,
                dangling_token_references: 0,
                orphan_direct_grants: 0,
                index_inconsistencies: 0,
            };
            check_shard_registry(
                &shard,
                s,
                shard_count,
                expected_group_demand_bytes,
                &live_sessions,
                &mut counts,
            );
            check_shard_calls_and_direct(
                &shard,
                s,
                shard_count,
                &live_sessions,
                &mut active_shard_calls,
                &mut counts,
            );

            shards.push(ShardInspection {
                shard_id: s,
                registry_used_bytes,
                registry_reserved_bytes,
                exact_resource_charged_bytes,
                calls_used_bytes,
                calls_reserved_bytes,
                exact_call_charged_bytes,
                resource_count: shard.registry.registrations().len(),
                pending_call_count: shard.calls.len(),
                call_deadline_heap_len: shard.calls.deadline_heap_len(),
                access_token_count: shard.registry.access_tokens().len(),
                access_child_count: shard.registry.access_children().len(),
                direct_grant_count: shard.direct.grant_count(),
                unacked_direct_fd_count: shard.direct.unacked_fd_count(),
                network_publication_items: shard.network_publications.items,
                network_publication_bytes: shard.network_publications.bytes,
                zombie_session_references: counts.zombie_session_references,
                dangling_token_references: counts.dangling_token_references,
                orphan_direct_grants: counts.orphan_direct_grants,
                index_inconsistencies: counts.index_inconsistencies,
            });
        }

        let orphan_in_flight_ops = recorded_in_flight
            .symmetric_difference(&active_shard_calls)
            .count();

        RuntimeInspection {
            active_sessions,
            active_network_sessions,
            total_in_flight_ops_recorded: recorded_in_flight.len(),
            orphan_in_flight_ops,
            retained_field_bytes_total,
            discovered_count: self.global.discovered_count.load(Ordering::Acquire),
            registry_quota: QuotaInspection {
                limit_bytes: self.global.registry_quota.limit(),
                chunk_bytes: self.global.registry_quota.chunk(),
                global_leased_bytes: self.global.registry_quota.leased(),
                total_shard_reserved_bytes: total_reg_reserved,
                total_shard_used_bytes: total_reg_used,
                exact_live_charged_bytes: total_reg_exact,
            },
            calls_quota: QuotaInspection {
                limit_bytes: self.global.calls_quota.limit(),
                chunk_bytes: self.global.calls_quota.chunk(),
                global_leased_bytes: self.global.calls_quota.leased(),
                total_shard_reserved_bytes: total_calls_reserved,
                total_shard_used_bytes: total_calls_used,
                exact_live_charged_bytes: total_calls_exact,
            },
            shards,
        }
    }
}
