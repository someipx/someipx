//! Per-shard command execution and service/event/field/reply command handlers.

use super::OperationContext;
use crate::Runtime;
use crate::direct::{DirectAttachment, to_proto_resource_ref};
use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::registry::{
    from_proto_service, map_service_error, session_field_has_e2e, to_proto_query, to_proto_service,
};
use crate::shard::{DomainShard, RetainedFieldPayload};

use someipx_ipc::*;
use someipx_observability::resource::{ResourceKind, ResourceReason};
use someipx_protocol::call::{CentralizedCleanupScope, TerminalKind};
use someipx_protocol::direct::DirectRevokeScope;
use someipx_protocol::id::{HandleId, SessionId};
use someipx_protocol::service::{FieldSpec, RegistrationKind, ServiceError};
use std::collections::BTreeSet;
use std::sync::{Arc, atomic::Ordering};

impl DomainShard {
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
        self.preflight_scoped_command(global, caller, operation, &c, access, context)?;
        let app = caller.id();
        let reply = match c {
            Command::AcquireService { service, minor } => {
                self.exec_acquire_service(global, caller, service, minor, attachments)?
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
            } => self.exec_find(
                global,
                caller,
                domain,
                service_id,
                instance_id,
                major,
                minor,
            )?,
            Command::Provide { service } => {
                self.exec_provide(global, caller, service, attachments)?
            }
            Command::Use { service } => self.exec_use(global, caller, service)?,
            Command::RegisterMethod { service, method } => {
                let reply = self.alloc_registration(
                    global,
                    caller,
                    RegistrationKind::Method {
                        service: to_proto_service(&service),
                        method,
                    },
                    None,
                )?;
                self.maybe_propose_direct_for_service(global, &service, attachments);
                reply
            }
            Command::RegisterEvent { service, event } => {
                let reply = self.alloc_registration(
                    global,
                    caller,
                    RegistrationKind::Event {
                        service: to_proto_service(&service),
                        event,
                    },
                    None,
                )?;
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
            } => self.exec_register_field(
                global,
                caller,
                service,
                field,
                FieldSpec {
                    getter,
                    setter,
                    notifier,
                },
                initial,
                initial_wire_prefix,
                attachments,
            )?,
            Command::Subscribe { service, events } => {
                self.exec_subscribe(global, caller, service, events, access, attachments)?
            }
            Command::Release { handle } => {
                self.exec_release(global, caller, handle, attachments)?
            }
            Command::Publish {
                handle,
                payload,
                wire_prefix,
            } => {
                self.exec_publish(
                    global,
                    caller,
                    operation,
                    handle,
                    payload,
                    wire_prefix,
                    Vec::new(),
                    false,
                )?;
                Reply::Accepted
            }
            Command::PublishRemaining {
                handle,
                payload,
                wire_prefix,
                delivered,
            } => {
                self.exec_publish(
                    global,
                    caller,
                    operation,
                    handle,
                    payload,
                    wire_prefix,
                    delivered,
                    true,
                )?;
                return Ok(None);
            }
            Command::UpdateField {
                handle,
                payload,
                notify,
                wire_prefix,
            } => self.exec_update_field(
                global,
                caller,
                handle,
                payload,
                notify,
                wire_prefix,
                attachments,
            )?,
            Command::Call {
                service,
                method,
                payload,
                timeout_ms: _,
                fire_and_forget,
                wire_prefix,
            } => {
                return self.exec_call(
                    global,
                    caller,
                    operation,
                    access,
                    context,
                    service,
                    method,
                    payload,
                    fire_and_forget,
                    wire_prefix,
                );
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
                return self.exec_reply(
                    global,
                    caller,
                    confirm,
                    sdk_failure,
                    timing,
                    token,
                    msg_type,
                    rc,
                    payload,
                    wire_prefix,
                );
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

    fn preflight_scoped_command(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        c: &Command,
        access: Option<u64>,
        context: &OperationContext,
    ) -> Result<(), Error> {
        if global.is_stopping() && !matches!(c, Command::Snapshot | Command::Close) {
            return Err(GlobalState::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        Runtime::validate_command_identifiers(c)?;
        if access.is_none()
            && caller.require_service_tokens.load(Ordering::Acquire)
            && matches!(c, Command::Call { .. } | Command::Subscribe { .. })
        {
            return Err(GlobalState::err(
                ErrorCode::NotOwner,
                "service token required for this session",
            ));
        }
        let service = match c {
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
        self.authorize(global, caller, operation, c, context)?;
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
        Ok(())
    }

    fn exec_acquire_service(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        service: ServiceKey,
        minor: u32,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Reply, Error> {
        if self.service_minor(global, &service) != Some(minor)
            || !self.available(&service)
            || self.domain_effectively_offline(&service.domain)
        {
            return Err(GlobalState::err(
                ErrorCode::Unavailable,
                "service unavailable",
            ));
        }
        let app = caller.id();
        let proto_svc = to_proto_service(&service);
        let kind = RegistrationKind::Use(proto_svc.clone());
        let prepared = self.prepare_handle_allocation(global, caller, &kind, true)?;
        let handle = prepared.handle();
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        if let Err(err) = self.registry.acquire_service_token(
            HandleId(handle),
            SessionId(app),
            proto_svc,
            &active_remote,
            &live_contracts,
            &mut actions,
        ) {
            self.abort_handle_allocation(global, prepared);
            return Err(map_service_error(err));
        }
        self.commit_handle_allocation(global, caller, prepared, None);
        self.apply_service_actions(global, actions);
        self.maybe_propose_direct_for_token(global, caller, handle, &service, minor, attachments);
        Ok(Reply::Handle { handle })
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_find(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        domain: String,
        service_id: u16,
        instance_id: Option<u16>,
        major: Option<u8>,
        minor: Option<u32>,
    ) -> Result<Reply, Error> {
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
        let app = caller.id();
        let query = DiscoveryQuery {
            domain,
            service_id,
            instance_id,
            major,
            minor,
        };
        let proto_query = to_proto_query(&query);
        let kind = RegistrationKind::Find(proto_query.clone());
        let prepared = self.prepare_handle_allocation(global, caller, &kind, false)?;
        let handle = prepared.handle();
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        if let Err(err) = self.registry.register_find(
            HandleId(handle),
            SessionId(app),
            proto_query,
            &active_remote,
            &live_contracts,
            &mut actions,
        ) {
            self.abort_handle_allocation(global, prepared);
            return Err(map_service_error(err));
        }
        self.commit_handle_allocation(global, caller, prepared, None);
        self.apply_service_actions(global, actions);
        Ok(Reply::Handle { handle })
    }

    fn exec_provide(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        service: ServiceKey,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Reply, Error> {
        let app = caller.id();
        let proto_svc = to_proto_service(&service);
        let kind = RegistrationKind::Provide(proto_svc.clone());
        let prepared = self.prepare_handle_allocation(global, caller, &kind, false)?;
        let handle = prepared.handle();
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        if let Err(err) = self.registry.register_provide(
            HandleId(handle),
            SessionId(app),
            proto_svc,
            &active_remote,
            &live_contracts,
            &mut removed,
            &mut actions,
        ) {
            self.abort_handle_allocation(global, prepared);
            return Err(map_service_error(err));
        }
        self.commit_handle_allocation(global, caller, prepared, None);
        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, removed);
        self.maybe_propose_direct_for_service(global, &service, attachments);
        Ok(Reply::Handle { handle })
    }

    fn exec_use(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        service: ServiceKey,
    ) -> Result<Reply, Error> {
        let shard_idx = self.shard_index();
        let r = self.alloc_registration(
            global,
            caller,
            RegistrationKind::Use(to_proto_service(&service)),
            None,
        )?;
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
        Ok(r)
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_register_field(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        service: ServiceKey,
        field: u16,
        spec: FieldSpec,
        initial: Option<Payload>,
        initial_wire_prefix: Option<[u8; 8]>,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Reply, Error> {
        let proto_svc = to_proto_service(&service);
        self.registry
            .validate_field_registration(&proto_svc, field, spec)
            .map_err(map_service_error)?;
        let initial = initial
            .map(|value| global.retain_payload(caller, value))
            .transpose()?;
        let value_wire_prefix = initial.as_ref().and(initial_wire_prefix);
        let has_e2e =
            session_field_has_e2e(caller, &service, spec.getter, spec.setter, spec.notifier);
        let initialized = initial.is_some();
        let reply = self.alloc_registration(
            global,
            caller,
            RegistrationKind::Field {
                service: proto_svc,
                field_id: field,
                spec,
                initialized,
                has_e2e,
                active_setter: None,
            },
            Some(RetainedFieldPayload {
                value: initial,
                wire_prefix: value_wire_prefix,
            }),
        )?;
        self.maybe_propose_direct_for_service(global, &service, attachments);
        Ok(reply)
    }

    fn exec_subscribe(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        service: ServiceKey,
        mut events: Vec<u16>,
        access: Option<u64>,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Reply, Error> {
        if events.is_empty() || events.len() > 1024 {
            return Err(GlobalState::err(
                ErrorCode::InvalidConfig,
                "event selection",
            ));
        }
        let app = caller.id();
        events.sort_unstable();
        events.dedup();
        let event_set: BTreeSet<u16> = events.into_iter().collect();
        let proto_svc = to_proto_service(&service);
        let parent_token = access.map(HandleId);
        caller.mark_shard_touched(self.shard_index())?;
        self.sync_session(caller);
        let groups =
            self.registry
                .resolve_subscription_groups(SessionId(app), &proto_svc, &event_set);
        let kind = RegistrationKind::Subscribe {
            service: proto_svc.clone(),
            events: event_set.clone(),
            groups: groups.clone(),
            parent_token,
        };
        let prepared = self.prepare_handle_allocation(global, caller, &kind, false)?;
        let handle = prepared.handle();
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        if let Err(err) = self.registry.register_subscription(
            HandleId(handle),
            SessionId(app),
            proto_svc,
            event_set,
            groups,
            parent_token,
            &active_remote,
            &live_contracts,
            &mut actions,
        ) {
            self.abort_handle_allocation(global, prepared);
            return Err(map_service_error(err));
        }
        self.commit_handle_allocation(global, caller, prepared, None);
        self.apply_service_actions(global, actions);
        self.maybe_propose_direct_for_service(global, &service, attachments);
        Ok(Reply::Handle { handle })
    }

    fn exec_release(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        handle: u64,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Reply, Error> {
        let app = caller.id();
        let app_session = caller.session;
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        let outcome = self
            .registry
            .release(
                SessionId(app),
                HandleId(handle),
                &active_remote,
                &live_contracts,
                &mut actions,
            )
            .map_err(|err| match err {
                ServiceError::NotOwner
                    if self.registry.access_token(HandleId(handle)).is_some() =>
                {
                    GlobalState::err(ErrorCode::NotOwner, "service token owner")
                }
                other => map_service_error(other),
            })?;

        if !outcome.was_token {
            match &outcome.released {
                RegistrationKind::Provide(s) => {
                    let is_withdrawn = outcome.provider_withdrawn.is_some();
                    let provider_ref = to_proto_resource_ref(ControlResourceRef {
                        session: app_session,
                        handle,
                    });
                    self.revoke_direct_scope(
                        global,
                        DirectRevokeScope::ProviderService {
                            provider: SessionId(app),
                            service: s,
                            only_provider_resource: (!is_withdrawn).then_some(provider_ref),
                        },
                        ErrorCode::Cancelled,
                        "provider released",
                        false,
                    );
                }
                RegistrationKind::Subscribe { .. } => {
                    self.revoke_direct_scope(
                        global,
                        DirectRevokeScope::Subscription(HandleId(handle)),
                        ErrorCode::Cancelled,
                        "subscription released",
                        false,
                    );
                }
                RegistrationKind::Event {
                    service: s,
                    event: m,
                }
                | RegistrationKind::Method {
                    service: s,
                    method: m,
                } => {
                    self.revoke_direct_scope(
                        global,
                        DirectRevokeScope::ProviderMember {
                            provider: SessionId(app),
                            service: s,
                            member: *m,
                        },
                        ErrorCode::Cancelled,
                        "method released",
                        false,
                    );
                }
                _ => {}
            }
            let now_mono = global.mono_now();
            let withdrawn = outcome
                .provider_withdrawn
                .as_ref()
                .map(|s| (SessionId(app), s));
            let terminated = self.calls.drain_scope(
                CentralizedCleanupScope::HandlerHandle {
                    handle: HandleId(handle),
                    withdrawn_provider_service: withdrawn,
                },
                TerminalKind::Unavailable,
                now_mono,
            );
            for term in terminated {
                if let Some(res) = self.release_call_resources(global, &term.record, true) {
                    self.finish_call(
                        global,
                        &term.record,
                        &res,
                        Err(GlobalState::err(ErrorCode::Unavailable, "handler released")),
                        "lifecycle",
                    );
                }
            }
        }

        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, outcome.removed_handles);
        if let Some(s) = outcome.affected_service {
            let svc = from_proto_service(&s);
            if self.local_available(&svc) {
                self.maybe_propose_direct_for_service(global, &svc, attachments);
            }
        }
        Ok(Reply::Accepted)
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_publish(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        handle: u64,
        payload: Payload,
        wire_prefix: Option<[u8; 8]>,
        delivered: Vec<u64>,
        is_remaining: bool,
    ) -> Result<(), Error> {
        let app = caller.id();
        let shard_idx = self.shard_index();
        let reject = |err: Error| -> Result<(), Error> {
            if is_remaining {
                global.record_publish_remaining_rejected(shard_idx, app, handle, &err);
            }
            Err(err)
        };
        let (proto_svc, e, _origin) = match self
            .registry
            .check_publish_event(SessionId(app), HandleId(handle))
        {
            Ok(ok) => ok,
            Err(ServiceError::AlreadyReleased) => {
                return reject(GlobalState::err(ErrorCode::StaleHandle, "publisher"));
            }
            Err(ServiceError::NotOwner) => {
                return reject(GlobalState::err(ErrorCode::NotOwner, "publisher owner"));
            }
            Err(ServiceError::InvalidHandle) => {
                return reject(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "not event handle",
                ));
            }
            Err(other) => return reject(map_service_error(other)),
        };
        let s = from_proto_service(&proto_svc);
        let pub_bytes = crate::service_state::publication_weight(&payload);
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
        if pub_session_memory.is_some() {
            caller.record_memory_admission();
        }
        if let Err(reason) = self.calls_lease.try_acquire(
            &global.calls_quota,
            pub_bytes,
            format_args!(
                "boot={} session={app} operation={operation} app={} stage=publish_global_budget",
                global.boot, caller.name
            ),
        ) {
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
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_update_field(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        handle: u64,
        payload: Payload,
        notify: bool,
        wire_prefix: Option<[u8; 8]>,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Reply, Error> {
        let app = caller.id();
        let map_field_err = |err: ServiceError| match err {
            ServiceError::AlreadyReleased => GlobalState::err(ErrorCode::StaleHandle, "field"),
            ServiceError::NotOwner => GlobalState::err(ErrorCode::NotOwner, "field owner"),
            ServiceError::InvalidHandle => {
                GlobalState::err(ErrorCode::InvalidMessage, "not field handle")
            }
            other => map_service_error(other),
        };
        // Validate registration ownership and setter conflict before retaining payload.
        self.registry
            .check_field_update(SessionId(app), HandleId(handle))
            .map_err(map_field_err)?;
        let payload = global.retain_payload(caller, payload)?;
        let mut actions = Vec::new();
        let decision = self
            .registry
            .commit_field_update(SessionId(app), HandleId(handle), notify, &mut actions)
            .map_err(map_field_err)?;
        self.field_payloads.insert(
            handle,
            RetainedFieldPayload {
                value: Some(payload.clone()),
                wire_prefix,
            },
        );
        self.apply_service_actions(global, actions);
        let s = from_proto_service(&decision.service);
        if decision.became_initialized && self.local_available(&s) {
            self.maybe_propose_direct_for_service(global, &s, attachments);
        }
        if let Some(n) = decision.notify_event {
            self.publish(
                global,
                handle,
                &s,
                n,
                wire_prefix,
                payload,
                decision.deliver_local,
                &[],
                0,
                None,
            );
        }
        Ok(Reply::Accepted)
    }
}
