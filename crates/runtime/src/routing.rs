//! Call tracking, deadline expiry, delivery, inbound adapter dispatch, and
//! per-shard IPC command execution with lock-free two-step `Call`/`Cancel`.

use crate::Runtime;
use crate::direct::DirectAttachment;
use crate::file_diagnostics::{self, CommandIdentity, DispatchProgress};
use crate::global::{AppRole, GlobalState, InFlightOp, SessionHandle, SessionRecord};
use crate::limits::*;
use crate::metrics::member_index_key;
use crate::registry::{
    AccessToken, Owned, Resource, session_field_has_e2e, session_member_e2e,
    validate_declared_interface,
};
use crate::shard::{DomainShard, decode_shard_id};
use crate::snapshot::SnapshotData;
use someipx_ipc::*;
use someipx_observability::resource::{ResourceKind, ResourceReason};
use someipx_wire::protocol::{message_type, return_code};
use std::sync::{Arc, atomic::Ordering};
use std::time::{Duration, Instant};

pub(crate) fn pending_metadata_bytes(service_domain_cap: usize) -> usize {
    std::mem::size_of::<Pending>() + 128 + service_domain_cap
}

/// Metadata follows a call until its final result enters the caller's IPC queue.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct CallSite {
    #[serde(flatten)]
    pub(crate) progress: DispatchProgress,
    pub(crate) service: Option<ServiceKey>,
    pub(crate) method: u16,
    pub(crate) handle: Option<u64>,
    pub(crate) trace_id: u64,
    pub(crate) origin: RequestOrigin,
    pub(crate) outbound: Option<RequestOrigin>,
}

pub(crate) struct Pending {
    pub(crate) charged_bytes: usize,
    pub(crate) session_memory: Option<someipx_wire::Reservation>,
    pub(crate) session_call_counted: bool,
    pub(crate) site: CallSite,
    pub(crate) access: Option<u64>,
    pub(crate) send_only: bool,
    pub(crate) caller: Arc<SessionRecord>,
    pub(crate) operation: u64,
    pub(crate) handler: Arc<SessionRecord>,
    pub(crate) handler_handle: u64,
    pub(crate) deadline: Instant,
    pub(crate) field: Option<u64>,
    pub(crate) field_e2e: bool,
}

pub(crate) struct OperationContext {
    pub(crate) dispatch: std::cell::Cell<DispatchProgress>,
    pub(crate) sampled: bool,
    pub(crate) local_received: Option<u64>,
    pub(crate) request: RequestContext,
    pub(crate) deadline: Option<Instant>,
    pub(crate) cancel_epoch0: u64,
}

enum CommandTarget {
    Shard(usize),
    ForgedHandle,
    Cancel,
    Close,
    SessionOnly,
}

fn classify_command(command: &Command, shard_count: usize) -> CommandTarget {
    match command {
        Command::Provide { service }
        | Command::Use { service }
        | Command::AcquireService { service, .. }
        | Command::RegisterMethod { service, .. }
        | Command::RegisterEvent { service, .. }
        | Command::RegisterField { service, .. }
        | Command::Subscribe { service, .. }
        | Command::Call { service, .. } => {
            CommandTarget::Shard(someipx_config::domain_worker(&service.domain, shard_count))
        }
        Command::Find { domain, .. } => {
            CommandTarget::Shard(someipx_config::domain_worker(domain, shard_count))
        }
        Command::CallWithToken { handle, .. }
        | Command::SubscribeWithToken { handle, .. }
        | Command::Release { handle }
        | Command::Publish { handle, .. }
        | Command::PublishRemaining { handle, .. }
        | Command::UpdateField { handle, .. } => match decode_shard_id(*handle, shard_count) {
            Some(s) => CommandTarget::Shard(s),
            None => CommandTarget::ForgedHandle,
        },
        Command::Reply { token, .. } => match decode_shard_id(*token, shard_count) {
            Some(s) => CommandTarget::Shard(s),
            None => CommandTarget::ForgedHandle,
        },
        Command::DirectAttachAck { key, .. } | Command::DirectDetach { key, .. } => {
            match decode_shard_id(key.grant_id, shard_count) {
                Some(s) => CommandTarget::Shard(s),
                None => CommandTarget::ForgedHandle,
            }
        }
        Command::Cancel { .. } => CommandTarget::Cancel,
        Command::Close => CommandTarget::Close,
        Command::RequireServiceTokens
        | Command::CallbackObservation { .. }
        | Command::Attach { .. }
        | Command::BindData { .. }
        | Command::TraceRequests { .. }
        | Command::FlightEvents { .. }
        | Command::ReloadSecurity
        | Command::PauseDomain { .. }
        | Command::ResumeDomain { .. }
        | Command::SetLogFilter { .. }
        | Command::Snapshot => CommandTarget::SessionOnly,
    }
}

fn validate_reply_header(msg_type: u8, rc: u8) -> Result<(), Error> {
    // PRS_SOMEIP_00191: reachability and timeout codes are internal results,
    // not values an application may send in a response.
    if !matches!(msg_type, message_type::RESPONSE | message_type::ERROR)
        || (msg_type == message_type::ERROR && rc == return_code::OK)
        || matches!(rc, return_code::NOT_REACHABLE | return_code::TIMEOUT)
    {
        return Err(GlobalState::err(
            ErrorCode::InvalidMessage,
            "invalid response type/return code",
        ));
    }
    Ok(())
}

impl DomainShard {
    /// Insert a pre-charged `Pending` call (`pending.charged_bytes` already leased in `calls_lease`).
    pub(crate) fn insert_call_precharged(&mut self, token: u64, pending: Pending) {
        if !self.uncovered_remote_interests
            && pending.handler.role == AppRole::RemoteProxy
            && let Some(owned) = self.resources.get(&pending.handler_handle)
        {
            match &owned.resource {
                Resource::Method(service, _) | Resource::Field { service, .. }
                    if self
                        .local_interest_counts
                        .get(service)
                        .copied()
                        .unwrap_or(0)
                        == 0 =>
                {
                    self.uncovered_remote_interests = true;
                }
                _ => {}
            }
        }
        let deadline = pending.deadline;
        self.calls.insert(token, pending);
        self.call_deadlines
            .push(std::cmp::Reverse((deadline, token)));
    }

    #[cfg(test)]
    pub(crate) fn insert_call_for_test(
        &mut self,
        global: &GlobalState,
        token: u64,
        mut pending: Pending,
    ) {
        let cap = pending
            .site
            .service
            .as_ref()
            .map_or(0, |s| s.domain.capacity());
        let charged = pending_metadata_bytes(cap);
        assert!(
            self.calls_lease.try_acquire(&global.calls_quota, charged),
            "test call quota exhausted"
        );
        pending.charged_bytes = charged;
        let _ = pending.caller.mark_shard_touched(self.shard_index());
        let _ = pending.handler.mark_shard_touched(self.shard_index());
        pending.caller.admission.lock().in_flight_ops.insert(
            pending.operation,
            InFlightOp {
                shard: self.shard_id,
                cancelled: None,
            },
        );
        self.insert_call_precharged(token, pending);
    }

    /// Single choke-point for removing a `Pending` call: releases shard call quota
    /// and clears `pending.caller.admission.in_flight_ops[pending.operation]` (Level 1 -> Level 3).
    pub(crate) fn remove_call(&mut self, global: &GlobalState, token: u64) -> Option<Pending> {
        let mut pending = self.calls.remove(&token)?;
        if self.calls.is_empty() {
            self.call_deadlines.clear();
        } else if self.call_deadlines.len() > 256
            && self.call_deadlines.len() > self.calls.len().saturating_mul(4)
        {
            self.call_deadlines = self
                .calls
                .iter()
                .map(|(&id, call)| std::cmp::Reverse((call.deadline, id)))
                .collect();
        }
        self.calls_lease
            .release(&global.calls_quota, pending.charged_bytes);
        if pending.session_call_counted {
            pending.caller.session_quota.release_pending_call();
        }
        // Release per-session centralized memory reservation immediately on removal.
        let _ = pending.session_memory.take();
        if global.calls_rejections.has_active() {
            global.calls_rejections.record_recovered(
                ResourceKind::DaemonCentralizedCalls,
                ResourceReason::BytesExhausted,
            );
        }
        if pending.caller.rejections.has_active() {
            pending.caller.rejections.record_recovered(
                ResourceKind::DaemonCentralizedCalls,
                ResourceReason::ItemsExhausted,
            );
            pending.caller.rejections.record_recovered(
                ResourceKind::DaemonCentralizedCalls,
                ResourceReason::BytesExhausted,
            );
            pending.caller.rejections.record_recovered(
                ResourceKind::DaemonCentralizedCalls,
                ResourceReason::SingleItemTooLarge,
            );
        }
        pending
            .caller
            .admission
            .lock()
            .in_flight_ops
            .remove(&pending.operation);
        Some(pending)
    }

    pub(crate) fn finish_call(
        &self,
        global: &GlobalState,
        pending: &Pending,
        result: Result<Reply, Error>,
        stage: &'static str,
    ) {
        if result.as_ref().is_err_and(|e| e.code == ErrorCode::Timeout)
            && !pending.send_only
            && pending.site.progress.last_confirmed != "handler_reply"
            && pending.handler.role == AppRole::Local
            && pending.handler.is_alive_relaxed()
            && pending
                .handler
                .require_service_tokens
                .load(Ordering::Acquire)
        {
            let token = pending.site.trace_id;
            let sent_probe = {
                let tx_guard = pending.handler.tx.read();
                tx_guard.as_ref().is_some_and(|tx| {
                    tx.try_send(ServerMessage::Event(Event::InspectCallback { token }))
                        .is_ok()
                })
            };
            if sent_probe {
                let mut probes = pending.handler.callback_probes.lock();
                if probes.len() == CALLBACK_PROBE_HISTORY {
                    probes.pop_front();
                }
                probes.push_back(token);
            } else {
                static PROBE_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = PROBE_RATE.check() {
                    log::warn!(
                        target: "runtime.callback",
                        "boot={} trace_id={token} handler_session={} observation=probe_not_queued{}",
                        global.boot,
                        pending.handler.id(),
                        someipx_observability::Suppressed(suppressed)
                    );
                }
            }
        }
        let non_ok = match &result {
            Err(_) => true,
            Ok(Reply::Response { return_code, .. }) => *return_code != return_code::OK,
            _ => false,
        };
        let mut updated_site;
        let site = if non_ok
            && pending.site.progress.last_confirmed == "handler_queue"
            && pending.handler.wrote_ipc(pending.site.trace_id)
        {
            updated_site = pending.site.clone();
            updated_site.progress.last_confirmed = "handler_ipc_write_complete";
            &updated_site
        } else {
            &pending.site
        };
        let registered = if result.as_ref().err().and_then(Runtime::call_reason)
            == Some("no_handler")
            && let Some(service) = &site.service
        {
            Some(self.registered_handler_json(service, site.method))
        } else {
            None
        };
        global.deliver_result_to_with_permit(
            self.shard_index(),
            &pending.caller,
            pending.operation,
            result,
            Some(site),
            registered,
            stage,
            None,
        );
    }

    pub(crate) fn registered_handler_json(
        &self,
        service: &ServiceKey,
        method: u16,
    ) -> serde_json::Value {
        self.registered_handler(service, method).map_or(
            serde_json::Value::Null,
            |(handle, owner)| {
                serde_json::json!({
                    "handle": handle,
                    "session": owner.id(),
                    "providing": self.provider(&owner, service),
                })
            },
        )
    }

    pub(crate) fn complete_send(
        &mut self,
        global: &GlobalState,
        token: u64,
        outcome: Result<(), Error>,
    ) {
        if !self.calls.get(&token).is_some_and(|p| p.send_only) {
            log::debug!(
                target: "runtime.operation",
                "boot={} trace_id={token} event=orphan_complete_send ok={}",
                global.boot,
                outcome.is_ok()
            );
            return;
        }
        let p = self.remove_call(global, token).unwrap();
        if p.deadline <= global.now() {
            self.finish_call(
                global,
                &p,
                Err(GlobalState::err(
                    ErrorCode::Timeout,
                    "local send deadline expired; delivery may have occurred",
                )),
                "transport",
            );
        } else {
            self.finish_call(global, &p, outcome.map(|()| Reply::Accepted), "transport");
        }
        self.refresh_service_interests(global);
    }

    pub(crate) fn fail_request(&mut self, global: &GlobalState, token: u64, error: Error) {
        if let Some(p) = self.remove_call(global, token) {
            self.finish_call(
                global,
                &p,
                Err(if p.deadline <= global.now() {
                    GlobalState::err(ErrorCode::Timeout, "request deadline expired")
                } else {
                    error
                }),
                "transport",
            );
        } else {
            log::debug!(
                target: "runtime.operation",
                "boot={} trace_id={token} event=orphan_fail_request error={:?}",
                global.boot,
                error.code
            );
        }
        self.refresh_service_interests(global);
    }

    pub(crate) fn expire_at(&mut self, global: &GlobalState, now: Instant) {
        let mut had_expired = false;
        while let Some(&std::cmp::Reverse((deadline, id))) = self.call_deadlines.peek() {
            if deadline > now {
                break;
            }
            self.call_deadlines.pop();
            if !self.calls.get(&id).is_some_and(|p| p.deadline <= now) {
                continue;
            }
            let Some(p) = self.remove_call(global, id) else {
                continue;
            };
            had_expired = true;
            self.finish_call(
                global,
                &p,
                Err(GlobalState::err(
                    ErrorCode::Timeout,
                    "deadline elapsed; execution may have occurred",
                )),
                if p.send_only {
                    "await_local_send"
                } else {
                    "await_reply"
                },
            );
        }
        self.expire_direct_attach_fds(now);
        if had_expired || self.uncovered_remote_interests {
            self.refresh_service_interests(global);
        }
    }

    pub(crate) fn execute_context(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        context: &OperationContext,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Option<Reply>, Error> {
        self.refresh_service_interests_if_needed(global);
        let result = self.execute_scoped(global, caller, operation, c, None, context, attachments);
        self.refresh_service_interests_if_needed(global);
        result
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_scoped(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        access: Option<u64>,
        context: &OperationContext,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Option<Reply>, Error> {
        if global.is_stopping() && !matches!(c, Command::Snapshot | Command::Close) {
            return Err(GlobalState::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        Runtime::validate_command_identifiers(&c)?;
        let app = caller.id();
        if access.is_none()
            && caller.require_service_tokens.load(Ordering::Acquire)
            && matches!(c, Command::Call { .. } | Command::Subscribe { .. })
        {
            return Err(GlobalState::err(
                ErrorCode::NotOwner,
                "service token required for this session",
            ));
        }
        let service = match &c {
            Command::Provide { service }
            | Command::Use { service }
            | Command::AcquireService { service, .. }
            | Command::RegisterMethod { service, .. }
            | Command::RegisterEvent { service, .. }
            | Command::RegisterField { service, .. }
            | Command::Subscribe { service, .. }
            | Command::Call { service, .. } => Some(service),
            _ => None,
        };
        if service.is_some_and(|s| s.domain.is_empty() || s.domain.len() > 128) {
            return Err(GlobalState::err(
                ErrorCode::InvalidConfig,
                "service domain must contain 1..128 bytes",
            ));
        }
        self.authorize(global, caller, operation, &c, context)?;
        self.refresh_service_interests_if_needed(global);
        if !self.proxy_interest_current(caller)
            && !matches!(
                c,
                Command::Close
                    | Command::Release { .. }
                    | Command::Reply { .. }
                    | Command::Snapshot
            )
        {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        if context
            .deadline
            .is_some_and(|deadline| deadline <= global.now())
        {
            return Err(GlobalState::err(
                ErrorCode::Timeout,
                "deadline elapsed before dispatch",
            ));
        }
        let shard_idx = self.shard_index();
        let reply = match c {
            Command::AcquireService { service, minor } => {
                if self.service_minor(global, &service) != Some(minor)
                    || !self.available(&service)
                    || self.domain_effectively_offline(&service.domain)
                {
                    return Err(GlobalState::err(
                        ErrorCode::Unavailable,
                        "service unavailable",
                    ));
                }
                let epoch = self.provider_generation(&service);
                let reply = self.alloc(global, caller, Resource::Use(service.clone()))?;
                if let Reply::Handle { handle } = reply {
                    self.access_tokens.insert(
                        handle,
                        AccessToken {
                            epoch,
                            invalidated: false,
                        },
                    );
                    self.maybe_propose_direct_for_token(
                        global,
                        caller,
                        handle,
                        &service,
                        minor,
                        attachments,
                    );
                }
                reply
            }
            Command::CallWithToken {
                handle,
                method,
                payload,
                timeout_ms,
                wire_prefix,
            } => {
                let service = self.access_service(app, handle)?;
                let fire_and_forget = self.method_mode(caller, &service, method)?;
                return self.execute_scoped(
                    global,
                    caller,
                    operation,
                    Command::Call {
                        service,
                        method,
                        payload,
                        timeout_ms,
                        fire_and_forget,
                        wire_prefix,
                    },
                    Some(handle),
                    context,
                    attachments,
                );
            }
            Command::SubscribeWithToken { handle, events } => {
                let service = self.access_service(app, handle)?;
                return self.execute_scoped(
                    global,
                    caller,
                    operation,
                    Command::Subscribe { service, events },
                    Some(handle),
                    context,
                    attachments,
                );
            }
            Command::Find {
                domain,
                service_id,
                instance_id,
                major,
                minor,
            } => {
                if domain.is_empty()
                    || domain.len() > 128
                    || service_id == 0
                    || service_id == 0xffff
                    || instance_id == Some(0xffff)
                    || major == Some(0xff)
                    || minor == Some(u32::MAX)
                {
                    return Err(GlobalState::err(
                        ErrorCode::InvalidMessage,
                        "use null for wildcard versions and instance; service must be concrete",
                    ));
                }
                let query = DiscoveryQuery {
                    domain,
                    service_id,
                    instance_id,
                    major,
                    minor,
                };
                let reply = self.alloc(global, caller, Resource::Find(query.clone()))?;
                for (service, minor) in &self.found {
                    if Self::query_matches(&query, service, *minor) {
                        global.event_to(
                            shard_idx,
                            caller,
                            Event::Discovered {
                                service: service.clone(),
                                minor: *minor,
                                available: true,
                            },
                        );
                    }
                }
                reply
            }
            Command::Provide { service } => {
                if caller.role == AppRole::RemoteProxy {
                    self.discovery.insert(service.clone(), true);
                }
                let reply = self.alloc(global, caller, Resource::Provide(service.clone()))?;
                self.invalidate_changed_access(global);
                self.notify_service(global, &service);
                self.maybe_propose_direct_for_service(global, &service, attachments);
                reply
            }
            Command::Use { service } => {
                let r = self.alloc(global, caller, Resource::Use(service.clone()))?;
                global.event_to(
                    shard_idx,
                    caller,
                    Event::Service {
                        service: service.clone(),
                        minor: self.service_minor(global, &service),
                        discovered: self.available(&service)
                            && !self.domain_effectively_offline(&service.domain),
                        transport_ready: self.ready(global, &service),
                    },
                );
                r
            }
            Command::RegisterMethod { service, method } => {
                if self.registered_handler(&service, method).is_some() {
                    return Err(GlobalState::err(
                        ErrorCode::Conflict,
                        "invalid or owned method",
                    ));
                }
                let reply =
                    self.alloc(global, caller, Resource::Method(service.clone(), method))?;
                self.maybe_propose_direct_for_service(global, &service, attachments);
                reply
            }
            Command::RegisterEvent { service, event } => {
                if self.owns_event(&service, event) {
                    return Err(GlobalState::err(
                        ErrorCode::Conflict,
                        "invalid or owned event",
                    ));
                }
                let reply = self.alloc(global, caller, Resource::Event(service.clone(), event))?;
                self.maybe_propose_direct_for_service(global, &service, attachments);
                reply
            }
            Command::RegisterField {
                service,
                field,
                getter,
                setter,
                notifier,
                initial,
                initial_wire_prefix,
            } => {
                if self.resources.values().any(|r| {
                    matches!(&r.resource, Resource::Field { service: k, field_id, .. } if k == &service && *field_id == field)
                }) {
                    return Err(GlobalState::err(ErrorCode::Conflict, "Field already owned"));
                }
                if getter.is_none() && setter.is_none() && notifier.is_none() {
                    return Err(GlobalState::err(
                        ErrorCode::InvalidConfig,
                        "field needs capability",
                    ));
                }
                if (getter.is_some() && getter == setter)
                    || getter
                        .into_iter()
                        .chain(setter)
                        .any(|m| self.registered_handler(&service, m).is_some())
                    || notifier.is_some_and(|n| self.owns_event(&service, n))
                {
                    return Err(GlobalState::err(
                        ErrorCode::Conflict,
                        "field identifiers/value invalid",
                    ));
                }
                let initial = initial
                    .map(|value| global.retain_payload(caller, value))
                    .transpose()?;
                let value_wire_prefix = initial.as_ref().and(initial_wire_prefix);
                let reply = self.alloc(
                    global,
                    caller,
                    Resource::Field {
                        service: service.clone(),
                        field_id: field,
                        getter,
                        setter,
                        notifier,
                        value: initial,
                        value_wire_prefix,
                    },
                )?;
                self.maybe_propose_direct_for_service(global, &service, attachments);
                reply
            }
            Command::Subscribe {
                service,
                mut events,
            } => {
                if events.is_empty() || events.len() > 1024 {
                    return Err(GlobalState::err(
                        ErrorCode::InvalidConfig,
                        "event selection",
                    ));
                }
                events.sort_unstable();
                events.dedup();
                let r = self.alloc(global, caller, Resource::Subscribe(service.clone(), events))?;
                if let (Some(parent), Reply::Handle { handle }) = (access, &r) {
                    self.access_children.insert(*handle, parent);
                }
                if let Reply::Handle { handle } = r {
                    let state = if self.local_available(&service) {
                        SubscriptionState::Active
                    } else {
                        SubscriptionState::WaitingService
                    };
                    self.subscription_states.insert(handle, state);
                    global.event_to(shard_idx, caller, Event::Subscription { handle, state });
                    self.deliver_local_initial(global, handle);
                    self.maybe_propose_direct_for_service(global, &service, attachments);
                }
                r
            }
            Command::Release { handle } => {
                if self.access_tokens.contains_key(&handle) {
                    let owner = self.resources.get(&handle).map(|r| r.owner.id());
                    if owner != Some(app) {
                        return Err(GlobalState::err(ErrorCode::NotOwner, "service token owner"));
                    }
                    self.end_access(
                        global,
                        handle,
                        ErrorCode::Cancelled,
                        "service token released",
                    );
                    self.access_tokens.remove(&handle);
                    self.remove_resource(global, handle, "released");
                    self.invalidate_changed_access(global);
                    return Ok(Some(Reply::Accepted));
                }
                let Some(r) = self.resources.get(&handle) else {
                    return Err(GlobalState::err(
                        ErrorCode::AlreadyReleased,
                        "resource released",
                    ));
                };
                if r.owner.id() != app {
                    return Err(GlobalState::err(ErrorCode::NotOwner, "resource owner"));
                }
                let app_session = caller.session;
                self.access_children.remove(&handle);
                let r = self.remove_resource(global, handle, "released").unwrap();
                self.network_active.remove(&handle);
                self.subscription_states.remove(&handle);
                self.local_subscription_periods.remove(&handle);
                let affected = match &r.resource {
                    Resource::Provide(s)
                    | Resource::Method(s, _)
                    | Resource::Event(s, _)
                    | Resource::Field { service: s, .. } => Some(s.clone()),
                    _ => None,
                };
                let withdrawn = match &r.resource {
                    Resource::Provide(s) if !self.provider(caller, s) => Some(s.clone()),
                    _ => None,
                };
                match &r.resource {
                    Resource::Provide(s) => {
                        let s = s.clone();
                        let is_withdrawn = withdrawn.is_some();
                        let provider_ref = ControlResourceRef {
                            session: app_session,
                            handle,
                        };
                        self.revoke_grants_matching(
                            global,
                            |g| {
                                g.provider.id() == app
                                    && g.service == s
                                    && (is_withdrawn || g.provider_resource == provider_ref)
                            },
                            "provider released",
                        );
                    }
                    Resource::Subscribe(..) => {
                        self.revoke_grants_matching(
                            global,
                            |g| g.subscription == Some(handle),
                            "subscription released",
                        );
                    }
                    Resource::Event(s, m) | Resource::Method(s, m) => {
                        let s = s.clone();
                        let m = *m;
                        self.revoke_grants_matching(
                            global,
                            |g| g.provider.id() == app && g.service == s && g.methods.contains(&m),
                            "method released",
                        );
                    }
                    _ => {}
                }
                let pending: Vec<_> = self
                    .calls
                    .iter()
                    .filter(|(_, p)| {
                        p.handler_handle == handle
                            || withdrawn.as_ref().is_some_and(|s| {
                                p.handler.id() == app
                                    && self.resources.get(&p.handler_handle).is_some_and(|r| {
                                        matches!(&r.resource, Resource::Method(k, _) | Resource::Field { service: k, .. } if k == s)
                                    })
                            })
                    })
                    .map(|(t, _)| *t)
                    .collect();
                for t in pending {
                    if let Some(p) = self.remove_call(global, t) {
                        self.finish_call(
                            global,
                            &p,
                            Err(GlobalState::err(ErrorCode::Unavailable, "handler released")),
                            "lifecycle",
                        );
                    }
                }
                self.invalidate_changed_access(global);
                if let Some(s) = affected {
                    self.notify_service(global, &s);
                    if self.local_available(&s) {
                        self.maybe_propose_direct_for_service(global, &s, attachments);
                    }
                }
                match r.resource {
                    Resource::Use(service) => {
                        if !self.resources.values().any(|r| {
                            r.owner.id() == app
                                && matches!(&r.resource, Resource::Use(s) if s == &service)
                        }) {
                            let children: Vec<_> = self
                                .resources
                                .iter()
                                .filter(|(_, r)| {
                                    r.owner.id() == app
                                        && matches!(&r.resource, Resource::Subscribe(s, _) if s == &service)
                                })
                                .map(|(h, _)| *h)
                                .collect();
                            for h in children {
                                self.remove_resource(global, h, "use_released");
                                self.network_active.remove(&h);
                                self.subscription_states.remove(&h);
                                self.local_subscription_periods.remove(&h);
                                self.access_children.remove(&h);
                                global.event_to(
                                    shard_idx,
                                    caller,
                                    Event::Subscription {
                                        handle: h,
                                        state: SubscriptionState::Closed,
                                    },
                                );
                            }
                        }
                    }
                    Resource::Subscribe(_, _) => global.event_to(
                        shard_idx,
                        caller,
                        Event::Subscription {
                            handle,
                            state: SubscriptionState::Closed,
                        },
                    ),
                    _ => {}
                }
                Reply::Accepted
            }
            cmd @ (Command::Publish { .. } | Command::PublishRemaining { .. }) => {
                let is_remaining = matches!(cmd, Command::PublishRemaining { .. });
                let (handle, payload, wire_prefix, delivered) = match cmd {
                    Command::Publish {
                        handle,
                        payload,
                        wire_prefix,
                    } => (handle, payload, wire_prefix, Vec::new()),
                    Command::PublishRemaining {
                        handle,
                        payload,
                        wire_prefix,
                        delivered,
                    } => (handle, payload, wire_prefix, delivered),
                    _ => unreachable!(),
                };
                let reject = |err: Error| -> Result<Option<Reply>, Error> {
                    if is_remaining {
                        global.record_publish_remaining_rejected(shard_idx, app, handle, &err);
                    }
                    Err(err)
                };
                let Some(r) = self.resources.get(&handle) else {
                    return reject(GlobalState::err(ErrorCode::StaleHandle, "publisher"));
                };
                if r.owner.id() != app {
                    return reject(GlobalState::err(ErrorCode::NotOwner, "publisher owner"));
                }
                let Resource::Event(s, e) = &r.resource else {
                    return reject(GlobalState::err(
                        ErrorCode::InvalidMessage,
                        "not event handle",
                    ));
                };
                if !self.provider(caller, s) || !self.local_available(s) {
                    return reject(GlobalState::err(
                        ErrorCode::Unavailable,
                        "publisher has no active provide",
                    ));
                }
                let s = s.clone();
                let e = *e;
                let pub_bytes = payload.len().max(64);
                let pub_session_memory = if caller.role == AppRole::Local {
                    match caller.session_quota.try_reserve_memory(pub_bytes) {
                        Ok(reservation) => Some(reservation),
                        Err(rej) => {
                            let reason = if rej.requested > rej.limit {
                                ResourceReason::SingleItemTooLarge
                            } else {
                                ResourceReason::BytesExhausted
                            };
                            caller.rejections.record_rejection(
                                ResourceKind::DaemonCentralizedCalls,
                                reason,
                                format_args!(
                                    "boot={} session={app} operation={operation} app={} stage=publish_admission used={} limit={} requested={}",
                                    global.boot, caller.name, rej.used, rej.limit, rej.requested
                                ),
                            );
                            return reject(GlobalState::err_resource(
                                reason,
                                "per-session centralized memory limit",
                            ));
                        }
                    }
                } else {
                    None
                };
                if !self.calls_lease.try_acquire(&global.calls_quota, pub_bytes) {
                    let limit = global.calls_quota.limit();
                    let reason = if pub_bytes > limit {
                        ResourceReason::SingleItemTooLarge
                    } else {
                        ResourceReason::BytesExhausted
                    };
                    global.calls_rejections.record_rejection(
                        ResourceKind::DaemonCentralizedCalls,
                        reason,
                        format_args!(
                            "boot={} session={app} operation={operation} app={} stage=publish_global_budget used={} limit={limit} requested={pub_bytes}",
                            global.boot,
                            caller.name,
                            self.calls_lease.used()
                        ),
                    );
                    return reject(GlobalState::err_resource(
                        reason,
                        "centralized memory byte budget",
                    ));
                }
                self.publish(
                    global,
                    handle,
                    &s,
                    e,
                    wire_prefix,
                    payload,
                    true,
                    &delivered,
                    pub_bytes,
                    pub_session_memory,
                );
                if is_remaining {
                    return Ok(None);
                }
                Reply::Accepted
            }
            Command::UpdateField {
                handle,
                payload,
                notify,
                wire_prefix,
            } => {
                let is_e2e_field = self.resources.get(&handle).is_some_and(|r| {
                    matches!(
                        &r.resource,
                        Resource::Field {
                            service,
                            getter,
                            setter,
                            notifier,
                            ..
                        } if session_field_has_e2e(&r.owner, service, *getter, *setter, *notifier)
                    )
                });
                if !is_e2e_field && self.calls.values().any(|p| p.field == Some(handle)) {
                    return Err(GlobalState::err(
                        ErrorCode::Conflict,
                        "field setter pending",
                    ));
                }
                let already_local = self.resources.get(&handle).is_some_and(|resource| {
                    matches!(&resource.resource, Resource::Field { service, .. } if self.local_available(service))
                });
                let payload = global.retain_payload(caller, payload)?;
                let r = self
                    .resources
                    .get_mut(&handle)
                    .ok_or_else(|| GlobalState::err(ErrorCode::StaleHandle, "field"))?;
                if r.owner.id() != app {
                    return Err(GlobalState::err(ErrorCode::NotOwner, "field owner"));
                }
                let Resource::Field {
                    service,
                    notifier,
                    value,
                    value_wire_prefix,
                    ..
                } = &mut r.resource
                else {
                    return Err(GlobalState::err(
                        ErrorCode::InvalidMessage,
                        "not field handle",
                    ));
                };
                let initialized = value.is_some();
                *value = Some(payload.clone());
                *value_wire_prefix = wire_prefix;
                let (s, n) = (service.clone(), *notifier);
                if !initialized {
                    self.refresh_local_offers();
                    if self.local_available(&s) {
                        self.maybe_propose_direct_for_service(global, &s, attachments);
                    }
                }
                if notify
                    && self.provider(caller, &s)
                    && self.available(&s)
                    && let Some(n) = n
                {
                    self.publish(
                        global,
                        handle,
                        &s,
                        n,
                        wire_prefix,
                        payload,
                        already_local,
                        &[],
                        0,
                        None,
                    );
                }
                Reply::Accepted
            }
            Command::Call {
                service,
                method,
                payload,
                timeout_ms: _,
                fire_and_forget,
                wire_prefix,
            } => {
                // Include actual request payload bytes in BOTH per-session and
                // global centralized memory quotas so total in-flight payload
                // memory across sessions stays strictly bounded by `centralized_memory_bytes`.
                let charged_bytes =
                    pending_metadata_bytes(service.domain.capacity()).saturating_add(payload.len());
                let (session_call_counted, session_memory) = if caller.role == AppRole::Local {
                    if let Err((used, limit)) = caller.session_quota.try_acquire_pending_call() {
                        caller.rejections.record_rejection(
                            ResourceKind::DaemonCentralizedCalls,
                            ResourceReason::ItemsExhausted,
                            format_args!(
                                "boot={} session={app} operation={operation} app={} stage=session_call_count used={used} limit={limit} requested=1",
                                global.boot, caller.name
                            ),
                        );
                        return Err(GlobalState::err_resource(
                            ResourceReason::ItemsExhausted,
                            "per-session pending centralized call limit",
                        ));
                    }
                    match caller.session_quota.try_reserve_memory(charged_bytes) {
                        Ok(reservation) => (true, Some(reservation)),
                        Err(rej) => {
                            caller.session_quota.release_pending_call();
                            let reason = if rej.requested > rej.limit {
                                ResourceReason::SingleItemTooLarge
                            } else {
                                ResourceReason::BytesExhausted
                            };
                            caller.rejections.record_rejection(
                                ResourceKind::DaemonCentralizedCalls,
                                reason,
                                format_args!(
                                    "boot={} session={app} operation={operation} app={} stage=session_call_memory used={} limit={} requested={}",
                                    global.boot, caller.name, rej.used, rej.limit, rej.requested
                                ),
                            );
                            return Err(GlobalState::err_resource(
                                reason,
                                "per-session centralized memory limit",
                            ));
                        }
                    }
                } else {
                    (false, None)
                };
                if !self
                    .calls_lease
                    .try_acquire(&global.calls_quota, charged_bytes)
                {
                    if session_call_counted {
                        caller.session_quota.release_pending_call();
                    }
                    drop(session_memory);
                    let limit = global.calls_quota.limit();
                    let reason = if charged_bytes > limit {
                        ResourceReason::SingleItemTooLarge
                    } else {
                        ResourceReason::BytesExhausted
                    };
                    global.calls_rejections.record_rejection(
                        ResourceKind::DaemonCentralizedCalls,
                        reason,
                        format_args!(
                            "boot={} session={app} operation={operation} app={} stage=call_admission used={} limit={limit} requested={charged_bytes}",
                            global.boot,
                            caller.name,
                            self.calls_lease.used()
                        ),
                    );
                    return Err(GlobalState::err_resource(
                        reason,
                        "centralized pending call byte budget",
                    ));
                }
                let mut committed = false;
                let res = self.execute_call_with_budget(
                    global,
                    caller,
                    operation,
                    access,
                    context,
                    charged_bytes,
                    session_memory,
                    session_call_counted,
                    &mut committed,
                    service,
                    method,
                    payload,
                    fire_and_forget,
                    wire_prefix,
                );
                if !committed {
                    self.calls_lease.release(&global.calls_quota, charged_bytes);
                    if session_call_counted {
                        caller.session_quota.release_pending_call();
                    }
                }
                return res;
            }
            Command::Reply {
                confirm,
                sdk_failure,
                timing,
                token,
                message_type: msg_type,
                return_code: rc,
                payload,
                wire_prefix,
            } => {
                validate_reply_header(msg_type, rc)?;
                let p = self.calls.get(&token).ok_or_else(|| {
                    GlobalState::err(ErrorCode::StaleHandle, "completed/FF request")
                })?;
                if p.send_only {
                    return Err(GlobalState::err(
                        ErrorCode::InvalidMessage,
                        "FF has no business reply",
                    ));
                }
                if p.handler.id() != app {
                    return Err(GlobalState::err(ErrorCode::NotOwner, "request handler"));
                }
                if let Some(s) = timing {
                    global.request_trace.sdk_reply(token, s);
                }
                let mut p = self.remove_call(global, token).unwrap();
                p.site.progress.last_confirmed = "handler_reply";
                if rc != return_code::OK {
                    p.site.progress.sdk_failure = sdk_failure;
                }
                if p.deadline <= global.now() {
                    self.finish_call(
                        global,
                        &p,
                        Err(GlobalState::err(ErrorCode::Timeout, "late reply")),
                        "reply",
                    );
                    return Err(GlobalState::err(ErrorCode::StaleHandle, "late reply"));
                }
                let mut cached = None;
                let payload = if rc == 0 && p.field.is_some() && !p.field_e2e {
                    match global.retain_payload(caller, payload) {
                        Ok(value) => {
                            cached = Some(value.clone());
                            value
                        }
                        Err(error) => {
                            self.finish_call(global, &p, Err(error.clone()), "lifecycle");
                            return Err(error);
                        }
                    }
                } else {
                    payload
                };
                let mut notification = None;
                if rc == 0
                    && !p.field_e2e
                    && let Some(h) = p.field
                    && let Some(Owned {
                        resource:
                            Resource::Field {
                                service,
                                notifier,
                                value,
                                value_wire_prefix,
                                ..
                            },
                        ..
                    }) = self.resources.get_mut(&h)
                {
                    *value = cached.clone();
                    *value_wire_prefix = None;
                    notification = notifier.map(|n| (h, service.clone(), n));
                }
                if let Some((publisher, s, n)) = notification
                    && self.provider(caller, &s)
                {
                    self.publish(
                        global,
                        publisher,
                        &s,
                        n,
                        None,
                        cached.unwrap(),
                        true,
                        &[],
                        0,
                        None,
                    );
                }
                self.finish_call(
                    global,
                    &p,
                    Ok(Reply::Response {
                        message_type: msg_type,
                        return_code: rc,
                        payload,
                        wire_prefix,
                    }),
                    "reply",
                );
                if !confirm {
                    return Ok(None);
                }
                Reply::Accepted
            }
            Command::DirectAttachAck { key, generation } => {
                self.handle_direct_attach_ack(app, key, generation);
                return Ok(None);
            }
            Command::DirectDetach {
                key,
                generation,
                reason,
            } => {
                self.handle_direct_detach(global, app, key, generation, reason)?;
                Reply::Accepted
            }
            _ => unreachable!("non-shard command dispatched to DomainShard"),
        };
        Ok(Some(reply))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_call_with_budget(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        access: Option<u64>,
        context: &OperationContext,
        charged_bytes: usize,
        session_memory: Option<someipx_wire::Reservation>,
        session_call_counted: bool,
        committed: &mut bool,
        service: ServiceKey,
        method: u16,
        payload: Payload,
        fire_and_forget: bool,
        wire_prefix: Option<[u8; 8]>,
    ) -> Result<Option<Reply>, Error> {
        let shard_idx = self.shard_index();
        caller.mark_shard_touched(shard_idx)?;
        if !self.local_offers.contains_key(&service) && !self.remote_available(&service) {
            return Err(GlobalState::err(
                ErrorCode::Unavailable,
                "service unavailable",
            ));
        }
        let mut target = None;
        let mut field_e2e = false;
        if let Some(handles) = self.method_index.get(&member_index_key(&service, method)) {
            for &h in handles {
                let Some(r) = self.resources.get(&h) else {
                    continue;
                };
                match &r.resource {
                    Resource::Method(k, m)
                        if k == &service && *m == method && self.provider(&r.owner, &service) =>
                    {
                        target = Some((Arc::clone(&r.owner), None, h));
                        break;
                    }
                    Resource::Field {
                        service: k,
                        getter,
                        setter,
                        notifier,
                        value,
                        ..
                    } if k == &service
                        && (*getter == Some(method) || *setter == Some(method))
                        && self.provider(&r.owner, &service) =>
                    {
                        let e2e_field =
                            session_field_has_e2e(&r.owner, k, *getter, *setter, *notifier);
                        if *getter == Some(method) {
                            if fire_and_forget {
                                return Err(GlobalState::err(
                                    ErrorCode::InvalidMessage,
                                    "Field accessor requires RR",
                                ));
                            }
                            if e2e_field {
                                field_e2e = true;
                                target = Some((Arc::clone(&r.owner), None, h));
                                break;
                            }
                            if !payload.is_empty() {
                                return Err(GlobalState::err(
                                    ErrorCode::InvalidMessage,
                                    "getter payload must be empty",
                                ));
                            }
                            return Ok(Some(Reply::Response {
                                message_type: message_type::RESPONSE,
                                return_code: return_code::OK,
                                payload: value.clone().ok_or_else(|| {
                                    GlobalState::err(ErrorCode::Unavailable, "field uninitialized")
                                })?,
                                wire_prefix: None,
                            }));
                        }
                        if *setter == Some(method) {
                            if fire_and_forget {
                                return Err(GlobalState::err(
                                    ErrorCode::InvalidMessage,
                                    "Field accessor requires RR",
                                ));
                            }
                            field_e2e = e2e_field;
                            target = Some((Arc::clone(&r.owner), Some(h), h));
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        let (handler, field, handler_handle) =
            target.ok_or_else(|| GlobalState::err(ErrorCode::Unavailable, "no method handler"))?;
        handler.mark_shard_touched(shard_idx)?;
        let is_remote = handler.role == AppRole::RemoteProxy;
        let is_network_inbound = matches!(
            context.request.origin,
            someipx_ipc::RequestOrigin::Network { .. }
        );
        let caller_e2e = session_member_e2e(caller, &service, method, true);
        let provider_e2e = (!is_remote)
            .then(|| session_member_e2e(&handler, &service, method, false))
            .flatten();
        let is_ordinary = caller_e2e
            .or(provider_e2e)
            .is_some_and(|c| !c.protection.profile.method());
        if !is_ordinary {
            if wire_prefix.is_some() {
                return Err(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "wire_prefix is only allowed for Ordinary Profile E2E calls",
                ));
            }
        } else if !is_network_inbound {
            let Some(prefix) = wire_prefix else {
                return Err(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "Ordinary Profile E2E call requires wire_prefix",
                ));
            };
            let got_client_id = u16::from_be_bytes([prefix[0], prefix[1]]);
            let expected_client_id = {
                let leases = caller.e2e_client_ids.read();
                if is_remote {
                    leases
                        .get(&service.domain)
                        .map(|l| l.value)
                        .ok_or_else(|| {
                            GlobalState::err(
                                ErrorCode::InvalidConfig,
                                "missing E2E Client ID lease for remote domain",
                            )
                        })?
                } else {
                    leases
                        .get(&service.domain)
                        .map(|l| l.value)
                        .unwrap_or(caller.local_client_id)
                }
            };
            if got_client_id != expected_client_id {
                return Err(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "wire_prefix client_id does not match caller lease",
                ));
            }
        } else if wire_prefix.is_none() {
            return Err(GlobalState::err(
                ErrorCode::InvalidMessage,
                "Ordinary Profile E2E call requires wire_prefix",
            ));
        }
        context
            .dispatch
            .set(DispatchProgress::selected(handler.id(), handler_handle));
        if (self.domain_effectively_offline(&service.domain)
            || self.discovery.get(&service) == Some(&false))
            && is_remote
        {
            return Err(GlobalState::err(
                ErrorCode::Unavailable,
                "network domain or service unavailable",
            ));
        }
        if field.is_some() && self.calls.values().any(|p| p.field == field) {
            return Err(GlobalState::err(
                ErrorCode::ResourceExhausted,
                "field setter busy",
            ));
        }

        // Two-step Call/Cancel check: after Authorizer and pre-dispatch checks,
        // verify whether a concurrent control-lane Cancel marked this operation.
        if caller.cancel_epoch.load(Ordering::Acquire) != context.cancel_epoch0 {
            let mut adm = caller.admission.lock();
            if let Some(deadline_elapsed) = adm
                .in_flight_ops
                .get(&operation)
                .and_then(|op| op.cancelled)
            {
                adm.in_flight_ops.remove(&operation);
                drop(adm);
                return Err(if deadline_elapsed {
                    GlobalState::err(ErrorCode::Timeout, "SDK deadline elapsed before dispatch")
                } else {
                    GlobalState::err(ErrorCode::Cancelled, "cancelled before dispatch")
                });
            }
        }

        let token = context.request.trace_id;
        let sampled = context.sampled
            || (!fire_and_forget
                && context.local_received.is_some()
                && handler.role == AppRole::Local
                && global
                    .request_trace
                    .begin_local(service.service_id, method, token, context.local_received)
                    .is_some());
        let wait_send = fire_and_forget && is_remote;
        if !fire_and_forget || wait_send {
            let deadline = context.deadline.expect("call context owns its deadline");
            if is_remote && let Some(lease) = caller.e2e_client_ids.read().get(&service.domain) {
                lease.observe_deadline(deadline);
            }
            self.insert_call_precharged(
                token,
                Pending {
                    charged_bytes,
                    session_memory,
                    session_call_counted,
                    site: CallSite {
                        progress: DispatchProgress {
                            last_confirmed: "handler_queue",
                            ..context.dispatch.get()
                        },
                        service: Some(service.clone()),
                        method,
                        handle: access,
                        trace_id: token,
                        origin: context.request.origin.clone(),
                        outbound: None,
                    },
                    access,
                    send_only: wait_send,
                    caller: Arc::clone(caller),
                    operation,
                    handler: Arc::clone(&handler),
                    handler_handle,
                    deadline,
                    field,
                    field_e2e,
                },
            );
            *committed = true;
            if global.calls_rejections.has_active() {
                global.calls_rejections.record_recovered(
                    ResourceKind::DaemonCentralizedCalls,
                    ResourceReason::SingleItemTooLarge,
                );
            }
        }
        let delivery = global.try_send_to(
            shard_idx,
            &handler,
            ServerMessage::Event(Event::Invocation {
                timing_ns: sampled.then_some(0),
                context: Box::new(context.request.clone()),
                token,
                service,
                method,
                payload,
                fire_and_forget,
                wire_prefix,
            }),
        );
        if let Err(error) = delivery {
            if *committed {
                self.remove_call(global, token);
            }
            if error.code == ErrorCode::Disconnected {
                global.mark_session_failed(&handler);
            }
            return Err(error);
        }
        context.dispatch.set(DispatchProgress {
            last_confirmed: "handler_queue",
            ..context.dispatch.get()
        });
        self.centralized_calls_forwarded = self.centralized_calls_forwarded.saturating_add(1);
        if fire_and_forget && !wait_send {
            Ok(Some(Reply::Accepted))
        } else {
            Ok(None)
        }
    }
}

impl Runtime {
    pub fn reject(&self, session: &SessionHandle, id: u64, error: Error) {
        self.global.deliver_result_to_with_permit(
            MAX_REACTORS,
            &session.0,
            id,
            Err(error),
            None,
            None,
            "operation",
            None,
        );
    }

    pub(crate) fn result(&self, session: &SessionHandle, id: u64, result: Result<Reply, Error>) {
        self.global.deliver_result_to_with_permit(
            MAX_REACTORS,
            &session.0,
            id,
            result,
            None,
            None,
            "operation",
            None,
        );
    }

    /// Internal transport completion, never a remote business response.
    pub fn complete_send(&self, token: u64, outcome: Result<(), Error>) {
        if let Some(s) = decode_shard_id(token, self.shards.len()) {
            self.shards[s]
                .lock()
                .complete_send(&self.global, token, outcome);
        }
    }

    /// Terminal local transport failure; never manufactures a SOME/IP Error message.
    pub fn fail_request(&self, token: u64, error: Error) {
        if let Some(s) = decode_shard_id(token, self.shards.len()) {
            self.shards[s]
                .lock()
                .fail_request(&self.global, token, error);
        }
    }

    pub fn request_remaining(&self, token: u64) -> Option<Duration> {
        let s = decode_shard_id(token, self.shards.len())?;
        let now = self.global.now();
        self.shards[s]
            .lock()
            .calls
            .get(&token)
            .and_then(|p| p.deadline.checked_duration_since(now))
            .filter(|d| !d.is_zero())
    }

    pub fn request_pending(&self, token: u64) -> bool {
        self.request_remaining(token).is_some()
    }

    pub fn record_failure(&self, kind: &'static str, details: serde_json::Value) {
        self.global
            .record_failure_on_shard(MAX_REACTORS, kind, details);
    }

    pub fn outbound_identity(&self, token: u64, origin: RequestOrigin) {
        if let Some(s) = decode_shard_id(token, self.shards.len())
            && let Some(p) = self.shards[s].lock().calls.get_mut(&token)
        {
            p.site.outbound = Some(origin);
            p.site.progress.last_confirmed = "wire_id_assigned";
        }
    }

    pub fn outbound_dispatched(&self, token: u64, origin: RequestOrigin, written: bool) {
        if let Some(s) = decode_shard_id(token, self.shards.len())
            && let Some(p) = self.shards[s].lock().calls.get_mut(&token)
        {
            p.site.outbound = Some(origin);
            p.site.progress.last_confirmed = if written {
                "transport_write_complete"
            } else {
                "wire_id_assigned"
            };
        }
    }

    pub fn outbound_written(&self, token: u64) {
        if let Some(s) = decode_shard_id(token, self.shards.len())
            && let Some(p) = self.shards[s].lock().calls.get_mut(&token)
        {
            p.site.progress.last_confirmed = "transport_write_complete";
        }
    }

    /// Expire timed-out calls and unacked direct FDs on a single shard.
    pub fn expire_shard(&self, shard_index: usize) {
        self.expire_shard_at(shard_index, self.global.now());
    }

    pub(crate) fn expire_shard_at(&self, shard_index: usize, now: Instant) {
        if shard_index < self.shards.len() {
            self.shards[shard_index].lock().expire_at(&self.global, now);
        }
    }

    /// Drain sessions marked failed by queue overflow/closure outside all shard locks.
    pub fn drain_failed_sessions(&self) {
        for failed in self.global.take_failed_sessions() {
            self.disconnect_with_reason(&failed, TerminationReason::ControlDisconnect);
        }
    }

    pub fn expire(&self) {
        self.expire_at(self.global.now());
    }

    pub(crate) fn expire_at(&self, now: Instant) {
        self.drain_failed_sessions();
        for s in 0..self.shards.len() {
            self.expire_shard_at(s, now);
        }
        self.drain_failed_sessions();
    }

    #[cfg(test)]
    pub(crate) fn set_call_deadline(&self, token: u64, deadline: Instant) {
        if let Some(s) = decode_shard_id(token, self.shards.len()) {
            let mut shard = self.shards[s].lock();
            if let Some(p) = shard.calls.get_mut(&token) {
                p.deadline = deadline;
                shard
                    .call_deadlines
                    .push(std::cmp::Reverse((deadline, token)));
            }
        }
    }

    pub(crate) fn call_reason(e: &Error) -> Option<&'static str> {
        match e.message.as_str() {
            "no method handler" => Some("no_handler"),
            "service unavailable" | "service temporarily unavailable" => {
                Some("service_unavailable")
            }
            "service incarnation changed; find again" => Some("service_changed"),
            "application receive queue exhausted" => Some("handler_queue_full"),
            "response queue byte/item budget" => Some("response_queue_full"),
            "deadline elapsed before dispatch" => Some("deadline_before_dispatch"),
            "deadline elapsed; execution may have occurred" => Some("deadline_elapsed"),
            "local send deadline expired; delivery may have occurred" => {
                Some("local_send_deadline")
            }
            "request deadline expired" => Some("request_deadline"),
            "handler disconnected; execution may have occurred" => Some("handler_disconnected"),
            "invalid or owned method" => Some("method_already_owned"),
            "invalid or owned event" => Some("event_already_owned"),
            "service withdrawn; remote execution may have occurred" => Some("service_withdrawn"),
            "network domain offline; remote execution may have occurred" => Some("domain_offline"),
            "network domain paused; remote execution may have occurred" => Some("domain_paused"),
            "daemon stopping; execution may have occurred" => Some("daemon_stopping"),
            "SDK wait deadline elapsed" => Some("caller_deadline"),
            "SDK deadline elapsed before dispatch" => Some("caller_deadline_before_dispatch"),
            "cancelled before dispatch" => Some("cancelled_before_dispatch"),
            "cancelled wait; remote execution may continue" => Some("caller_cancelled"),
            "field uninitialized" => Some("field_uninitialized"),
            "getter payload must be empty" => Some("invalid_getter_payload"),
            "handler released" => Some("handler_released"),
            "per-session pending centralized call limit" => Some("session_pending_limit"),
            "per-session centralized memory limit" => Some("session_memory_limit"),
            "centralized pending call byte budget" => Some("centralized_call_budget"),
            "centralized memory byte budget" => Some("centralized_memory_budget"),
            "registry memory byte budget" => Some("registry_memory_budget"),
            "daemon IPC receive byte budget" => Some("ipc_receive_capacity"),
            "late reply" => Some("late_reply"),
            "completed/FF request" => Some("no_pending_request"),
            "network domain or service unavailable" => Some("network_unavailable"),
            "remote service concurrent request limit" => Some("remote_pending_limit"),
            "method requires an interface declaration" => Some("method_not_declared"),
            "publisher has no active provide" => Some("publisher_not_providing"),
            "retained Field byte budget" => Some("field_cache_capacity"),
            "remote route or invocation owner released" => Some("remote_route_released"),
            "operation is outside this application's declared interface" => {
                Some("outside_declared_interface")
            }
            "call mode differs from interface" => Some("wrong_call_mode"),
            "field setter busy" => Some("field_setter_busy"),
            "service token required for this session" => Some("service_token_required"),
            "status busy" => Some("status_busy"),
            "E2E Client ID prefix exhausted" => Some("e2e_client_id_exhausted"),
            "local Client ID space exhausted" => Some("local_client_id_exhausted"),
            "grant generation mismatch" => Some("grant_generation_mismatch"),
            "not grant participant" => Some("not_grant_participant"),
            "publisher" => Some("stale_publisher"),
            "field" => Some("stale_field"),
            "subscription" => Some("stale_subscription"),
            "token" => Some("stale_token"),
            "resource handle" => Some("stale_resource"),
            "service access token" => Some("stale_service_token"),
            "remote interest period ended" => Some("remote_interest_ended"),
            msg if msg.starts_with("local transport failed:") => {
                if msg.contains("outbound payload quota") {
                    Some("outbound_payload_quota")
                } else if msg.contains("outbound request queue full") {
                    Some("outbound_queue_full")
                } else if msg.contains("connection write queue full") {
                    Some("outbound_write_queue_full")
                } else if msg.contains("retired transport quota") {
                    Some("outbound_retired_quota")
                } else if msg.contains("client id pool exhausted") {
                    Some("outbound_client_id_exhausted")
                } else if msg.contains("client security context is no longer current") {
                    Some("security_context_rotated")
                } else if msg.contains("gateway sequence exhausted") {
                    Some("gateway_sequence_exhausted")
                } else if msg.contains("RR transport returned no response") {
                    Some("remote_no_response")
                } else if msg.contains("already pending") {
                    Some("outbound_session_conflict")
                } else {
                    Some("remote_transport_failed")
                }
            }
            msg if msg.contains("wire_prefix") || msg.contains("E2E") => Some("e2e_prefix_error"),
            _ => None,
        }
    }

    fn log_operation_failure(
        boot: u64,
        app: u64,
        id: u64,
        operation_kind: &str,
        action: &CommandIdentity,
        error: &Error,
    ) {
        static OP_ERR_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        let Some(suppressed) = OP_ERR_RATE.check() else {
            return;
        };
        let reason = Self::call_reason(error).unwrap_or("unspecified");
        if action.is_empty() {
            log::warn!(
                target: "runtime.operation",
                "boot={boot} app={app} operation={id} kind={operation_kind} error={:?} reason={reason}{}",
                error.code,
                someipx_observability::Suppressed(suppressed)
            );
        } else {
            log::warn!(
                target: "runtime.operation",
                "boot={boot} app={app} operation={id} kind={operation_kind} {action} error={:?} reason={reason}{}",
                error.code,
                someipx_observability::Suppressed(suppressed)
            );
        }
    }

    pub(crate) fn validate_command_identifiers(command: &Command) -> Result<(), Error> {
        use someipx_config::{valid_event_id, valid_method_id};
        let valid = match command {
            Command::RegisterMethod { method, .. }
            | Command::Call { method, .. }
            | Command::CallWithToken { method, .. } => valid_method_id(*method),
            Command::RegisterEvent { event, .. } => valid_event_id(*event),
            Command::RegisterField {
                getter,
                setter,
                notifier,
                ..
            } => {
                getter.iter().chain(setter).all(|id| valid_method_id(*id))
                    && notifier.is_none_or(valid_event_id)
            }
            Command::Subscribe { events, .. } | Command::SubscribeWithToken { events, .. } => {
                events.iter().all(|id| valid_event_id(*id))
            }
            _ => true,
        };
        if valid {
            Ok(())
        } else {
            Err(GlobalState::err(
                ErrorCode::InvalidConfig,
                "reserved Method/Event identifier",
            ))
        }
    }

    pub(crate) fn make_operation_context(
        &self,
        session: &SessionRecord,
        c: &Command,
        origin: Option<RequestOrigin>,
    ) -> OperationContext {
        let timeout_ms = match c {
            Command::Call { timeout_ms, .. } | Command::CallWithToken { timeout_ms, .. } => {
                Some((*timeout_ms).min(86_400_000))
            }
            _ => None,
        };
        let has_authorizer = self.global.authorizer_gen.load(Ordering::Acquire) != 0;
        let needs_origin = has_authorizer || timeout_ms.is_some();
        OperationContext {
            dispatch: Default::default(),
            sampled: false,
            local_received: None,
            request: RequestContext {
                origin: origin.unwrap_or_else(|| RequestOrigin::Local {
                    application: if needs_origin {
                        session.name.clone()
                    } else {
                        String::new()
                    },
                    session_id: session.id(),
                }),
                daemon_boot: self.global.boot,
                trace_id: 0,
                deadline_local: timeout_ms.and_then(|timeout| {
                    LocalDeadline::from_timeout(Duration::from_millis(timeout))
                }),
                deadline_unix_ms: timeout_ms.map_or(0, |timeout| {
                    (std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis()
                        .min(u64::MAX as u128) as u64)
                        .saturating_add(timeout)
                }),
            },
            deadline: timeout_ms.map(|timeout| {
                self.global
                    .now()
                    .checked_add(Duration::from_millis(timeout))
                    .unwrap()
            }),
            cancel_epoch0: 0,
        }
    }

    fn unsharded_call_site(
        &self,
        app: u64,
        command: &Command,
        context: &OperationContext,
    ) -> Option<CallSite> {
        let (key, method, handle) = match command {
            Command::Call {
                service, method, ..
            } => (Some(service.clone()), *method, None),
            Command::CallWithToken { handle, method, .. } => {
                let service = decode_shard_id(*handle, self.shards.len()).and_then(|s| {
                    let shard = self.shards[s].lock();
                    shard
                        .resources
                        .get(handle)
                        .filter(|r| r.owner.id() == app)
                        .and_then(|r| match &r.resource {
                            Resource::Use(svc) => Some(svc.clone()),
                            _ => None,
                        })
                });
                (service, *method, Some(*handle))
            }
            _ => return None,
        };
        let service = key.map(|key| ServiceKey {
            domain: key.domain.chars().take(128).collect(),
            service_id: key.service_id,
            instance_id: key.instance_id,
            major: key.major,
        });
        Some(CallSite {
            progress: context.dispatch.get(),
            service,
            method,
            handle,
            trace_id: context.request.trace_id,
            origin: context.request.origin.clone(),
            outbound: None,
        })
    }

    fn remote_proxy_interest_current(&self, session: &SessionRecord, c: &Command) -> bool {
        if session.role != AppRole::RemoteProxy
            || matches!(
                c,
                Command::Close
                    | Command::Release { .. }
                    | Command::Reply { .. }
                    | Command::Snapshot
            )
        {
            return true;
        }
        let Some((ref svc, period)) = session.remote_interest else {
            return false;
        };
        let s = self.shard_for_domain(&svc.domain);
        let mut shard = self.shards[s].lock();
        shard.refresh_service_interests_if_needed(&self.global);
        shard.service_interests.get(svc) == Some(&period)
    }

    /// Trusted network adapter entry point. Origin is never accepted from IPC payloads.
    pub fn handle_inbound(
        &self,
        session: &SessionHandle,
        req: Request,
        origin: RequestOrigin,
        received: Option<u64>,
    ) -> Option<u64> {
        let context = self.make_operation_context(&session.0, &req.command, Some(origin));
        let (sample, attachments) =
            self.dispatch_admitted(session, req, None, context, Some(received));
        for plan in attachments {
            let pair = plan.socket_pair();
            self.finish_direct_attachment(plan, pair);
        }
        sample
    }

    /// Validate, authorize, acquire a shared snapshot permit, and capture
    /// snapshot data across shards so JSON building can run unlocked.
    pub fn prepare_session_snapshot(
        &self,
        session: &SessionHandle,
        req: Request,
    ) -> Option<(u64, SnapshotData, tokio::sync::OwnedSemaphorePermit)> {
        let record = &session.0;
        let context = self.make_operation_context(record, &req.command, None);
        {
            let mut adm = record.admission.lock();
            if !record.is_alive_relaxed()
                || req.session != Some(record.session)
                || !adm.seen.accepts(req.id)
            {
                drop(adm);
                self.global.deliver_result_to_with_permit(
                    MAX_REACTORS,
                    record,
                    req.id,
                    Err(GlobalState::err(
                        ErrorCode::StaleHandle,
                        "stale session or operation sequence",
                    )),
                    None,
                    None,
                    "admission",
                    None,
                );
                return None;
            }
            adm.seen.record(req.id);
            if !adm.cancelled.is_empty() {
                let floor = adm
                    .seen
                    .highest_id()
                    .saturating_sub(OPERATION_REORDER_WINDOW);
                while adm
                    .cancelled
                    .first_key_value()
                    .is_some_and(|(id, _)| *id <= floor)
                {
                    adm.cancelled.pop_first();
                }
            }
        }
        if record.rejections.has_active() {
            record.rejections.record_recovered(
                ResourceKind::DaemonIpcReceive,
                ResourceReason::BytesExhausted,
            );
        }
        if let Err(error) =
            self.global
                .authorize_session_only(record, req.id, &req.command, &context)
        {
            self.global.deliver_result_to_with_permit(
                MAX_REACTORS,
                record,
                req.id,
                Err(error),
                None,
                None,
                "dispatch",
                None,
            );
            return None;
        }
        let Some(permit) = self.try_acquire_app_snapshot_permit() else {
            self.global.deliver_result_to_with_permit(
                MAX_REACTORS,
                record,
                req.id,
                Err(GlobalState::err_resource(
                    ResourceReason::ItemsExhausted,
                    "status busy",
                )),
                None,
                None,
                "dispatch",
                None,
            );
            return None;
        };
        Some((req.id, self.capture_snapshot(), permit))
    }

    pub fn complete_session_snapshot(
        &self,
        session: &SessionHandle,
        id: u64,
        value: serde_json::Value,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        self.global.deliver_result_to_with_permit(
            MAX_REACTORS,
            &session.0,
            id,
            Ok(Reply::Snapshot { value }),
            None,
            None,
            "dispatch",
            Some(permit),
        );
    }

    pub fn handle(&self, session: &SessionHandle, req: Request) -> Vec<DirectAttachment> {
        if matches!(req.command, Command::Snapshot) {
            if let Some((id, data, permit)) = self.prepare_session_snapshot(session, req) {
                self.complete_session_snapshot(session, id, data.into_value(), permit);
            }
            return Vec::new();
        }
        let mut context = self.make_operation_context(&session.0, &req.command, None);
        context.local_received = self.global.request_trace.received();
        self.dispatch_admitted(session, req, None, context, None).1
    }

    pub fn reject_request(&self, session: &SessionHandle, req: Request, reason: Error) {
        let context = self.make_operation_context(&session.0, &req.command, None);
        let _ = self.dispatch_admitted(session, req, Some(reason), context, None);
    }

    fn dispatch_admitted(
        &self,
        session: &SessionHandle,
        req: Request,
        rejection: Option<Error>,
        mut context: OperationContext,
        inbound_received: Option<Option<u64>>,
    ) -> (Option<u64>, Vec<DirectAttachment>) {
        let record = &session.0;
        let app = record.id();
        let (target, operation_kind) = match &req.command {
            Command::Call { .. } | Command::CallWithToken { .. } => ("runtime.call", "call"),
            Command::Reply { .. } => ("runtime.call", "reply"),
            Command::Cancel { .. } => ("runtime.call", "cancel"),
            Command::Subscribe { .. } | Command::SubscribeWithToken { .. } => {
                ("runtime.subscribe", "subscribe")
            }
            Command::PublishRemaining { .. } | Command::Publish { .. } => {
                ("runtime.event", "publish")
            }
            Command::UpdateField { .. } => ("runtime.field", "update"),
            Command::Attach { .. } | Command::BindData { .. } => ("runtime.config", "attach"),
            Command::Close => ("runtime.config", "close"),
            Command::Provide { .. } => ("runtime.service", "provide"),
            Command::Use { .. } | Command::AcquireService { .. } => ("runtime.service", "use"),
            Command::CallbackObservation { .. } => ("runtime.callback", "observation"),
            Command::RequireServiceTokens => ("runtime.session", "require_tokens"),
            Command::Find { .. } => ("runtime.service", "find"),
            Command::Release { .. } => ("runtime.service", "release"),
            Command::RegisterMethod { .. } => ("runtime.config", "register_method"),
            Command::RegisterEvent { .. } => ("runtime.config", "register_event"),
            Command::RegisterField { .. } => ("runtime.config", "register_field"),
            Command::DirectAttachAck { .. } => ("runtime.direct", "direct_attach_ack"),
            Command::DirectDetach { .. } => ("runtime.direct", "direct_detach"),
            Command::Snapshot | Command::TraceRequests { .. } | Command::FlightEvents { .. } => {
                ("runtime.diagnostics", "observe")
            }
            Command::ReloadSecurity
            | Command::PauseDomain { .. }
            | Command::ResumeDomain { .. }
            | Command::SetLogFilter { .. } => ("runtime.admin", "admin"),
        };
        log::debug!(
            target: target,
            "app={app} operation={} kind={operation_kind} received",
            req.id
        );
        let is_call = matches!(
            req.command,
            Command::Call { .. } | Command::CallWithToken { .. }
        );
        let action = file_diagnostics::CommandIdentity::of(&req.command);
        let classification = classify_command(&req.command, self.shards.len());

        // Step 1: Per-session admission (Level 3) — released before touching any shard!
        {
            let mut adm = record.admission.lock();
            if !record.is_alive_relaxed()
                || req.session != Some(record.session)
                || !adm.seen.accepts(req.id)
            {
                drop(adm);
                let site = self.unsharded_call_site(app, &req.command, &context);
                self.global.deliver_result_to_with_permit(
                    MAX_REACTORS,
                    record,
                    req.id,
                    Err(GlobalState::err(
                        ErrorCode::StaleHandle,
                        "stale session or operation sequence",
                    )),
                    site.as_ref(),
                    None,
                    "admission",
                    None,
                );
                return (None, Vec::new());
            }
            adm.seen.record(req.id);
            if !adm.cancelled.is_empty() {
                let floor = adm
                    .seen
                    .highest_id()
                    .saturating_sub(OPERATION_REORDER_WINDOW);
                while adm
                    .cancelled
                    .first_key_value()
                    .is_some_and(|(id, _)| *id <= floor)
                {
                    adm.cancelled.pop_first();
                }
                if is_call && let Some(deadline_elapsed) = adm.cancelled.remove(&req.id) {
                    drop(adm);
                    let site = self.unsharded_call_site(app, &req.command, &context);
                    self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        req.id,
                        Err(if deadline_elapsed {
                            GlobalState::err(
                                ErrorCode::Timeout,
                                "SDK deadline elapsed before dispatch",
                            )
                        } else {
                            GlobalState::err(ErrorCode::Cancelled, "cancelled before dispatch")
                        }),
                        site.as_ref(),
                        None,
                        "admission",
                        None,
                    );
                    return (None, Vec::new());
                }
            }
            if is_call
                && rejection.is_none()
                && let CommandTarget::Shard(s) = classification
            {
                context.cancel_epoch0 = record.cancel_epoch.load(Ordering::Acquire);
                adm.in_flight_ops.insert(
                    req.id,
                    InFlightOp {
                        shard: s as u8,
                        cancelled: None,
                    },
                );
            }
        }

        if let Some(reason) = rejection {
            let site = self.unsharded_call_site(app, &req.command, &context);
            if reason.code == ErrorCode::ResourceExhausted {
                record.rejections.record_rejection(
                    ResourceKind::DaemonIpcReceive,
                    ResourceReason::BytesExhausted,
                    format_args!(
                        "boot={} session={app} operation={} app={} stage=ipc_receive limit={IPC_QUEUE_BYTES}",
                        self.global.boot, req.id, record.name
                    ),
                );
            }
            if let Command::Reply { token, .. } = &req.command
                && let Some(s) = decode_shard_id(*token, self.shards.len())
            {
                let mut shard = self.shards[s].lock();
                if shard
                    .calls
                    .get(token)
                    .is_some_and(|pending| pending.handler.id() == app)
                {
                    shard.fail_request(&self.global, *token, reason.clone());
                }
            }
            self.global.deliver_result_to_with_permit(
                MAX_REACTORS,
                record,
                req.id,
                Err(reason),
                site.as_ref(),
                None,
                "ipc_admission",
                None,
            );
            return (None, Vec::new());
        }

        if record.rejections.has_active() {
            record.rejections.record_recovered(
                ResourceKind::DaemonIpcReceive,
                ResourceReason::BytesExhausted,
            );
        }

        let id = req.id;
        match classification {
            CommandTarget::Close => {
                // Top-level Close: authorize and disconnect with ZERO shard locks held!
                let auth_res =
                    self.global
                        .authorize_session_only(record, id, &req.command, &context);
                match auth_res {
                    Ok(()) => {
                        self.result(session, id, Ok(Reply::Accepted));
                        self.disconnect(session);
                    }
                    Err(e) => {
                        Self::log_operation_failure(
                            self.global.boot,
                            app,
                            id,
                            operation_kind,
                            &action,
                            &e,
                        );
                        self.global.deliver_result_to_with_permit(
                            MAX_REACTORS,
                            record,
                            id,
                            Err(e),
                            None,
                            None,
                            "dispatch",
                            None,
                        );
                    }
                }
                (None, Vec::new())
            }
            CommandTarget::Cancel => {
                let outcome = self.execute_cancel_command(record, id, req.command, &context);
                if let Err(error) = &outcome {
                    Self::log_operation_failure(
                        self.global.boot,
                        app,
                        id,
                        operation_kind,
                        &action,
                        error,
                    );
                }
                match outcome {
                    Ok(Some(reply)) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Ok(reply),
                        None,
                        None,
                        "dispatch",
                        None,
                    ),
                    Ok(None) => {}
                    Err(e) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Err(e),
                        None,
                        None,
                        "dispatch",
                        None,
                    ),
                }
                (None, Vec::new())
            }
            CommandTarget::SessionOnly => {
                let outcome = self.execute_session_only_command(record, id, req.command, &context);
                if let Err(error) = &outcome {
                    Self::log_operation_failure(
                        self.global.boot,
                        app,
                        id,
                        operation_kind,
                        &action,
                        error,
                    );
                }
                match outcome {
                    Ok(Some(reply)) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Ok(reply),
                        None,
                        None,
                        "dispatch",
                        None,
                    ),
                    Ok(None) => {}
                    Err(e) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Err(e),
                        None,
                        None,
                        "dispatch",
                        None,
                    ),
                }
                (None, Vec::new())
            }
            CommandTarget::ForgedHandle => {
                let call_meta = is_call.then(|| match &req.command {
                    Command::CallWithToken { handle, method, .. } => (*method, Some(*handle)),
                    _ => unreachable!(),
                });
                let outcome = self.execute_forged_handle_command(record, id, req.command, &context);
                let site = call_meta.map(|(method, handle)| CallSite {
                    progress: context.dispatch.get(),
                    service: None,
                    method,
                    handle,
                    trace_id: context.request.trace_id,
                    origin: context.request.origin.clone(),
                    outbound: None,
                });
                if let Err(error) = &outcome
                    && site.is_none()
                {
                    Self::log_operation_failure(
                        self.global.boot,
                        app,
                        id,
                        operation_kind,
                        &action,
                        error,
                    );
                }
                match outcome {
                    Ok(Some(reply)) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Ok(reply),
                        site.as_ref(),
                        None,
                        "dispatch",
                        None,
                    ),
                    Ok(None) => {}
                    Err(e) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Err(e),
                        site.as_ref(),
                        None,
                        "dispatch",
                        None,
                    ),
                }
                (None, Vec::new())
            }
            CommandTarget::Shard(s) => {
                let mut attachments = Vec::new();
                let mut sample = None;
                {
                    let mut shard = self.shards[s].lock();
                    context.request.trace_id = shard.next_id();
                    if let Some(received) = inbound_received
                        && let Command::Call {
                            service,
                            method,
                            fire_and_forget: false,
                            ..
                        } = &req.command
                    {
                        sample = self.global.request_trace.begin(
                            service.service_id,
                            *method,
                            context.request.trace_id,
                            received,
                        );
                        context.sampled = sample.is_some();
                    }
                    let affected = match &req.command {
                        Command::RegisterMethod { service, .. }
                        | Command::RegisterField { service, .. }
                        | Command::RegisterEvent { service, .. } => Some(service.clone()),
                        Command::UpdateField { handle, .. } => {
                            shard.resources.get(handle).and_then(|r| {
                                if let Resource::Field { service, .. } = &r.resource {
                                    Some(service.clone())
                                } else {
                                    None
                                }
                            })
                        }
                        _ => None,
                    };
                    let previous = affected
                        .as_ref()
                        .map(|svc| (shard.available(svc), shard.local_available(svc)));
                    let mut call_meta = is_call.then(|| match &req.command {
                        Command::Call {
                            service, method, ..
                        } => (Some(service.clone()), *method, None),
                        Command::CallWithToken { handle, method, .. } => {
                            (None, *method, Some(*handle))
                        }
                        _ => unreachable!(),
                    });
                    let is_control = !matches!(
                        req.command,
                        Command::Call { .. }
                            | Command::CallWithToken { .. }
                            | Command::Reply { .. }
                            | Command::Cancel { .. }
                            | Command::PublishRemaining { .. }
                            | Command::Publish { .. }
                            | Command::Snapshot
                            | Command::TraceRequests { .. }
                            | Command::FlightEvents { .. }
                            | Command::CallbackObservation { .. }
                            | Command::DirectAttachAck { .. }
                    );
                    let outcome = shard.execute_context(
                        &self.global,
                        record,
                        id,
                        req.command,
                        &context,
                        &mut attachments,
                    );
                    if is_call && !matches!(outcome, Ok(None)) {
                        record.admission.lock().in_flight_ops.remove(&id);
                    }
                    if is_control && outcome.is_ok() {
                        shard.notify_control();
                    }
                    let (site, registered_handler) = if !matches!(outcome, Ok(None)) {
                        let site = call_meta.take().map(|(service, method, handle)| {
                            let key = service.or_else(|| {
                                handle
                                    .and_then(|h| shard.resources.get(&h))
                                    .filter(|r| r.owner.id() == app)
                                    .and_then(|r| match &r.resource {
                                        Resource::Use(svc) => Some(svc.clone()),
                                        _ => None,
                                    })
                            });
                            let service = key.map(|key| ServiceKey {
                                domain: key.domain.chars().take(128).collect(),
                                service_id: key.service_id,
                                instance_id: key.instance_id,
                                major: key.major,
                            });
                            CallSite {
                                progress: context.dispatch.get(),
                                service,
                                method,
                                handle,
                                trace_id: context.request.trace_id,
                                origin: context.request.origin.clone(),
                                outbound: None,
                            }
                        });
                        let reg = if outcome.as_ref().err().and_then(Self::call_reason)
                            == Some("no_handler")
                            && let Some(ref call_site) = site
                            && let Some(ref svc) = call_site.service
                        {
                            Some(shard.registered_handler_json(svc, call_site.method))
                        } else {
                            None
                        };
                        (site, reg)
                    } else {
                        (None, None)
                    };
                    let op_err_to_log = match &outcome {
                        Err(error) if site.is_none() => Some(error.clone()),
                        _ => None,
                    };
                    match outcome {
                        Ok(Some(reply)) => self.global.deliver_result_to_with_permit(
                            s,
                            record,
                            id,
                            Ok(reply),
                            site.as_ref(),
                            registered_handler,
                            "dispatch",
                            None,
                        ),
                        Ok(None) => {}
                        Err(e) => self.global.deliver_result_to_with_permit(
                            s,
                            record,
                            id,
                            Err(e),
                            site.as_ref(),
                            registered_handler,
                            "dispatch",
                            None,
                        ),
                    }
                    if let Some(service) = affected
                        && previous
                            != Some((shard.available(&service), shard.local_available(&service)))
                    {
                        shard.invalidate_changed_access(&self.global);
                        shard.notify_service(&self.global, &service);
                    }
                    drop(shard);
                    if let Some(error) = &op_err_to_log {
                        Self::log_operation_failure(
                            self.global.boot,
                            app,
                            id,
                            operation_kind,
                            &action,
                            error,
                        );
                    }
                }
                (sample, attachments)
            }
        }
    }

    fn execute_cancel_command(
        &self,
        record: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        context: &OperationContext,
    ) -> Result<Option<Reply>, Error> {
        if self.global.is_stopping() {
            return Err(GlobalState::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        self.global
            .authorize_session_only(record, operation, &c, context)?;
        if !self.remote_proxy_interest_current(record, &c) {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        let Command::Cancel {
            operation: op,
            deadline_elapsed,
        } = c
        else {
            unreachable!()
        };
        let target_shard = {
            let mut adm = record.admission.lock();
            if let Some(inflight) = adm.in_flight_ops.get_mut(&op) {
                inflight.cancelled.get_or_insert(deadline_elapsed);
                record.cancel_epoch.fetch_add(1, Ordering::Release);
                Some(inflight.shard as usize)
            } else {
                if !adm.seen.contains(op)
                    && op
                        > adm
                            .seen
                            .highest_id()
                            .saturating_sub(OPERATION_REORDER_WINDOW)
                    && op
                        <= adm
                            .seen
                            .highest_id()
                            .saturating_add(OPERATION_REORDER_WINDOW)
                    && adm.cancelled.len() < OPERATION_REORDER_WINDOW as usize
                {
                    adm.cancelled.entry(op).or_insert(deadline_elapsed);
                    record.cancel_epoch.fetch_add(1, Ordering::Release);
                } else {
                    log::debug!(
                        target: "runtime.operation",
                        "boot={} app={} target_op={op} event=cancel_outside_window highest_seen={} pending_cancels={}",
                        self.global.boot,
                        record.id(),
                        adm.seen.highest_id(),
                        adm.cancelled.len()
                    );
                }
                None
            }
        };
        if let Some(s) = target_shard
            && s < self.shards.len()
        {
            let mut shard = self.shards[s].lock();
            let app = record.id();
            let token = shard
                .calls
                .iter()
                .find(|(_, p)| p.caller.id() == app && p.operation == op)
                .map(|(t, _)| *t);
            if let Some(p) = token.and_then(|t| shard.remove_call(&self.global, t)) {
                shard.finish_call(
                    &self.global,
                    &p,
                    Err(if deadline_elapsed {
                        GlobalState::err(ErrorCode::Timeout, "SDK wait deadline elapsed")
                    } else {
                        GlobalState::err(
                            ErrorCode::Cancelled,
                            "cancelled wait; remote execution may continue",
                        )
                    }),
                    "cancel",
                );
            }
        }
        Ok(Some(Reply::Accepted))
    }

    fn execute_session_only_command(
        &self,
        record: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        context: &OperationContext,
    ) -> Result<Option<Reply>, Error> {
        if self.global.is_stopping() && !matches!(c, Command::Snapshot | Command::Close) {
            return Err(GlobalState::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        Self::validate_command_identifiers(&c)?;
        self.global
            .authorize_session_only(record, operation, &c, context)?;
        if !self.remote_proxy_interest_current(record, &c) {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        let reply = match c {
            Command::RequireServiceTokens => {
                if !record.is_alive() {
                    return Err(GlobalState::err(
                        ErrorCode::Disconnected,
                        "application unavailable",
                    ));
                }
                record.require_service_tokens.store(true, Ordering::Release);
                Reply::Accepted
            }
            Command::CallbackObservation { token, state } => {
                let mut outstanding = record.callback_probes.lock();
                let i = outstanding
                    .iter()
                    .position(|&t| t == token)
                    .ok_or_else(|| {
                        GlobalState::err(
                            ErrorCode::StaleHandle,
                            "callback observation not requested",
                        )
                    })?;
                outstanding.remove(i);
                log::info!(
                    target: "runtime.callback",
                    "boot={} trace_id={token} handler_session={} observation={state:?}",
                    self.global.boot,
                    record.id()
                );
                Reply::Accepted
            }
            Command::Attach { .. } | Command::BindData { .. } => {
                return Err(GlobalState::err(ErrorCode::Conflict, "already attached"));
            }
            Command::TraceRequests { .. } | Command::FlightEvents { .. } => {
                return Err(GlobalState::err(
                    ErrorCode::NotOwner,
                    "diagnostic query requires observer connection",
                ));
            }
            Command::ReloadSecurity
            | Command::PauseDomain { .. }
            | Command::ResumeDomain { .. }
            | Command::SetLogFilter { .. } => {
                return Err(GlobalState::err(
                    ErrorCode::NotOwner,
                    "administrative command requires privileged control channel",
                ));
            }
            Command::Snapshot => {
                let Some(_permit) = self.try_acquire_app_snapshot_permit() else {
                    return Err(GlobalState::err_resource(
                        ResourceReason::ItemsExhausted,
                        "status busy",
                    ));
                };
                Reply::Snapshot {
                    value: self.snapshot(),
                }
            }
            _ => unreachable!("non-session command dispatched to execute_session_only_command"),
        };
        Ok(Some(reply))
    }

    fn execute_forged_handle_command(
        &self,
        record: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        context: &OperationContext,
    ) -> Result<Option<Reply>, Error> {
        if self.global.is_stopping() {
            return Err(GlobalState::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        Self::validate_command_identifiers(&c)?;
        self.global
            .authorize_session_only(record, operation, &c, context)?;
        validate_declared_interface(record, &c)?;
        if !self.remote_proxy_interest_current(record, &c) {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        if context
            .deadline
            .is_some_and(|deadline| deadline <= self.global.now())
        {
            return Err(GlobalState::err(
                ErrorCode::Timeout,
                "deadline elapsed before dispatch",
            ));
        }
        match c {
            Command::CallWithToken { .. } | Command::SubscribeWithToken { .. } => Err(
                GlobalState::err(ErrorCode::AlreadyReleased, "service token released"),
            ),
            Command::Release { .. } => Err(GlobalState::err(
                ErrorCode::AlreadyReleased,
                "resource released",
            )),
            Command::Publish { .. } => Err(GlobalState::err(ErrorCode::StaleHandle, "publisher")),
            Command::PublishRemaining { handle, .. } => {
                let err = GlobalState::err(ErrorCode::StaleHandle, "publisher");
                self.global.record_publish_remaining_rejected(
                    MAX_REACTORS,
                    record.id(),
                    handle,
                    &err,
                );
                Err(err)
            }
            Command::UpdateField { payload, .. } => {
                let _ = self.global.retain_payload(record, payload)?;
                Err(GlobalState::err(ErrorCode::StaleHandle, "field"))
            }
            Command::Reply {
                message_type: msg_type,
                return_code: rc,
                ..
            } => {
                validate_reply_header(msg_type, rc)?;
                Err(GlobalState::err(
                    ErrorCode::StaleHandle,
                    "completed/FF request",
                ))
            }
            Command::DirectAttachAck { key, generation } => {
                log::debug!(
                    target: "runtime.direct",
                    "boot={} app={} grant={} gen={generation} event=forged_attach_ack_ignored",
                    self.global.boot,
                    record.id(),
                    key.grant_id
                );
                Ok(None)
            }
            Command::DirectDetach {
                key, generation, ..
            } => {
                log::debug!(
                    target: "runtime.direct",
                    "boot={} app={} grant={} gen={generation} event=forged_detach_ignored",
                    self.global.boot,
                    record.id(),
                    key.grant_id
                );
                Ok(Some(Reply::Accepted))
            }
            _ => unreachable!("non-handle command routed to forged handle handler"),
        }
    }

    #[cfg(test)]
    pub(crate) fn execute(
        &self,
        app: u64,
        operation: u64,
        c: Command,
    ) -> Result<Option<Reply>, Error> {
        let session = self
            .global
            .session_by_id(app)
            .ok_or_else(|| GlobalState::err(ErrorCode::Disconnected, "application unavailable"))?;
        let mut context = self.make_operation_context(&session.0, &c, None);
        let classification = classify_command(&c, self.shards.len());
        match classification {
            CommandTarget::Close => {
                self.global
                    .authorize_session_only(&session.0, operation, &c, &context)?;
                self.result(&session, operation, Ok(Reply::Accepted));
                self.disconnect(&session);
                Ok(None)
            }
            CommandTarget::Cancel => {
                self.execute_cancel_command(&session.0, operation, c, &context)
            }
            CommandTarget::SessionOnly => {
                self.execute_session_only_command(&session.0, operation, c, &context)
            }
            CommandTarget::ForgedHandle => {
                self.execute_forged_handle_command(&session.0, operation, c, &context)
            }
            CommandTarget::Shard(s) => {
                let is_call = matches!(c, Command::Call { .. } | Command::CallWithToken { .. });
                if is_call {
                    let mut adm = session.0.admission.lock();
                    context.cancel_epoch0 = session.0.cancel_epoch.load(Ordering::Acquire);
                    adm.in_flight_ops.insert(
                        operation,
                        InFlightOp {
                            shard: s as u8,
                            cancelled: None,
                        },
                    );
                }
                let mut attachments = Vec::new();
                let res = {
                    let mut shard = self.shards[s].lock();
                    context.request.trace_id = shard.next_id();
                    let res = shard.execute_context(
                        &self.global,
                        &session.0,
                        operation,
                        c,
                        &context,
                        &mut attachments,
                    );
                    if is_call && !matches!(res, Ok(None)) {
                        session.0.admission.lock().in_flight_ops.remove(&operation);
                    }
                    res
                };
                for plan in attachments {
                    let pair = plan.socket_pair();
                    self.finish_direct_attachment(plan, pair);
                }
                res
            }
        }
    }
}
