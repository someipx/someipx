//! Top-level IPC/inbound admission, command classification dispatch, and
//! non-shard command handlers (`Cancel`, `Close`, `SessionOnly`, `ForgedHandle`).

use super::{CallSite, CommandTarget, OperationContext, classify_command};
use crate::Runtime;
use crate::direct::DirectAttachment;
use crate::file_diagnostics::{self, CommandIdentity};
use crate::global::{GlobalState, SessionHandle, SessionRecord};
use crate::limits::MAX_REACTORS;
use crate::registry::from_proto_service;
use crate::shard::{DomainShard, decode_shard_id};

use someipx_ipc::*;
use someipx_observability::resource::{ResourceKind, ResourceReason};
use someipx_protocol::call::AdmitOpDecision;
use someipx_protocol::id::{HandleId, SessionId};
use someipx_protocol::service::RegistrationKind;
use std::sync::{Arc, atomic::Ordering};

fn command_log_meta(command: &Command) -> (&'static str, &'static str) {
    match command {
        Command::Call { .. } | Command::CallWithToken { .. } => ("runtime.call", "call"),
        Command::Reply { .. } => ("runtime.call", "reply"),
        Command::Cancel { .. } => ("runtime.call", "cancel"),
        Command::Subscribe { .. } | Command::SubscribeWithToken { .. } => {
            ("runtime.subscribe", "subscribe")
        }
        Command::PublishRemaining { .. } | Command::Publish { .. } => ("runtime.event", "publish"),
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
    }
}

fn build_shard_call_site(
    shard: &DomainShard,
    app: u64,
    context: &OperationContext,
    call_meta: Option<(Option<ServiceKey>, u16, Option<u64>)>,
    outcome: &Result<Option<Reply>, Error>,
) -> (Option<CallSite>, Option<serde_json::Value>) {
    if matches!(outcome, Ok(None)) {
        return (None, None);
    }
    let site = call_meta.map(|(service, method, handle)| {
        let key = service.or_else(|| {
            handle
                .and_then(|h| shard.registry.registration(HandleId(h)))
                .filter(|r| r.owner == SessionId(app))
                .and_then(|r| match &r.kind {
                    RegistrationKind::Use(svc) => Some(from_proto_service(svc)),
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
    let registered_handler = if outcome.as_ref().err().and_then(Runtime::call_reason)
        == Some("no_handler")
        && let Some(ref call_site) = site
        && let Some(ref svc) = call_site.service
    {
        Some(shard.registered_handler_json(svc, call_site.method))
    } else {
        None
    };
    (site, registered_handler)
}

impl Runtime {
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
    ) -> Option<(u64, tokio::sync::OwnedSemaphorePermit)> {
        let record = &session.0;
        let context = self.make_operation_context(record, &req.command, None);
        {
            let mut adm = record.admission.lock();
            match adm.admit_operation(
                req.id,
                record.is_alive_relaxed(),
                req.session == Some(record.session),
                false,
                None,
            ) {
                AdmitOpDecision::StaleOrDuplicate => {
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
                AdmitOpDecision::CancelledBeforeDispatch { .. } | AdmitOpDecision::Admitted => {}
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
        Some((req.id, permit))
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
            if let Some((id, permit)) = self.prepare_session_snapshot(session, req) {
                match self.capture_snapshot() {
                    Ok(data) => {
                        self.complete_session_snapshot(session, id, data.into_value(), permit)
                    }
                    Err(e) => self.result(session, id, Err(e)),
                }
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

    /// The two IPC lanes of one session are polled by the same reactor. Record
    /// the operation and its deadline before yielding to mailbox backpressure.
    pub async fn dispatch_ipc(
        &self,
        session: &SessionHandle,
        req: Request,
        rejection: Option<Error>,
        weight: usize,
    ) -> Result<(), Error> {
        let mut context = self.make_operation_context(&session.0, &req.command, None);
        context.local_received = self.global.request_trace.received();
        let Some(classification) = self.admit(session, &req, rejection.is_some(), &mut context)
        else {
            return Ok(());
        };
        let index = match (&classification, &req.command) {
            (CommandTarget::Shard(s), _) => Some(*s),
            (_, Command::Cancel { operation, .. }) => session
                .0
                .admission
                .lock()
                .in_flight_shard(*operation)
                .map(usize::from),
            _ => None,
        };
        let work = move |rt: &Runtime, session: &SessionHandle| {
            if !session.0.is_alive() {
                return;
            }
            let (_, plans) =
                rt.apply_admitted(session, req, rejection, context, None, classification);
            for plan in plans {
                let pair = plan.socket_pair();
                rt.finish_direct_attachment(plan, pair);
            }
        };
        if let Some(index) = index {
            let session = session.clone();
            self.on_owner(index, weight.max(64), move |rt| work(rt, &session))
                .await?;
        } else {
            work(self, session);
        }
        Ok(())
    }

    fn admit(
        &self,
        session: &SessionHandle,
        req: &Request,
        rejected: bool,
        context: &mut OperationContext,
    ) -> Option<CommandTarget> {
        let record = &session.0;
        let app = record.id();
        let is_call = matches!(
            req.command,
            Command::Call { .. } | Command::CallWithToken { .. }
        );
        let classification = classify_command(&req.command, self.shards.len());

        // Step 1: Per-session admission (Level 3) — released before touching any shard!
        {
            let mut adm = record.admission.lock();
            let in_flight_shard = match (is_call && !rejected, &classification) {
                (true, CommandTarget::Shard(s)) => {
                    context.cancel_epoch0 = record.cancel_epoch.load(Ordering::Acquire);
                    Some(*s as u8)
                }
                _ => None,
            };
            match adm.admit_operation(
                req.id,
                record.is_alive_relaxed(),
                req.session == Some(record.session),
                is_call,
                in_flight_shard,
            ) {
                AdmitOpDecision::StaleOrDuplicate => {
                    drop(adm);
                    let site = self.unsharded_call_site(app, &req.command, context);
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
                    return None;
                }
                AdmitOpDecision::CancelledBeforeDispatch { deadline_elapsed } => {
                    drop(adm);
                    let site = self.unsharded_call_site(app, &req.command, context);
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
                    return None;
                }
                AdmitOpDecision::Admitted => {}
            }
        }

        Some(classification)
    }

    fn dispatch_admitted(
        &self,
        session: &SessionHandle,
        req: Request,
        rejection: Option<Error>,
        mut context: OperationContext,
        inbound_received: Option<Option<u64>>,
    ) -> (Option<u64>, Vec<DirectAttachment>) {
        let Some(classification) = self.admit(session, &req, rejection.is_some(), &mut context)
        else {
            return (None, Vec::new());
        };
        self.apply_admitted(
            session,
            req,
            rejection,
            context,
            inbound_received,
            classification,
        )
    }

    fn apply_rejected_command(
        &self,
        record: &Arc<SessionRecord>,
        req: &Request,
        reason: Error,
        context: &OperationContext,
    ) {
        let app = record.id();
        let site = self.unsharded_call_site(app, &req.command, context);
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
                .get(*token)
                .is_some_and(|pending| pending.handler == SessionId(app))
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
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_command_outcome(
        &self,
        shard_idx: usize,
        record: &Arc<SessionRecord>,
        id: u64,
        outcome: Result<Option<Reply>, Error>,
        site: Option<&CallSite>,
        registered_handler: Option<serde_json::Value>,
    ) {
        match outcome {
            Ok(Some(reply)) => self.global.deliver_result_to_with_permit(
                shard_idx,
                record,
                id,
                Ok(reply),
                site,
                registered_handler,
                "dispatch",
                None,
            ),
            Ok(None) => {}
            Err(e) => self.global.deliver_result_to_with_permit(
                shard_idx,
                record,
                id,
                Err(e),
                site,
                registered_handler,
                "dispatch",
                None,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_shard_command(
        &self,
        shard_idx: usize,
        record: &Arc<SessionRecord>,
        req: Request,
        is_call: bool,
        operation_kind: &str,
        action: &CommandIdentity,
        context: &mut OperationContext,
        inbound_received: Option<Option<u64>>,
    ) -> (Option<u64>, Vec<DirectAttachment>) {
        let app = record.id();
        let id = req.id;
        let mut attachments = Vec::new();
        let mut sample = None;
        let op_err_to_log = {
            let mut shard = self.shards[shard_idx].lock();
            if !record.is_alive() {
                return (None, Vec::new());
            }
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
                Command::UpdateField { handle, .. } => shard
                    .registry
                    .registration(HandleId(*handle))
                    .and_then(|r| {
                        if let RegistrationKind::Field { service, .. } = &r.kind {
                            Some(from_proto_service(service))
                        } else {
                            None
                        }
                    }),
                _ => None,
            };
            let previous = affected
                .as_ref()
                .map(|svc| (shard.available(svc), shard.local_available(svc)));
            let call_meta = is_call.then(|| match &req.command {
                Command::Call {
                    service, method, ..
                } => (Some(service.clone()), *method, None),
                Command::CallWithToken { handle, method, .. } => (None, *method, Some(*handle)),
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
                context,
                &mut attachments,
            );
            if is_call && !matches!(outcome, Ok(None)) {
                record.admission.lock().remove_in_flight(id);
            }
            if is_control && outcome.is_ok() {
                shard.notify_control();
            }
            let (site, registered_handler) =
                build_shard_call_site(&shard, app, context, call_meta, &outcome);
            let op_err_to_log = match &outcome {
                Err(error) if site.is_none() => Some(error.clone()),
                _ => None,
            };
            self.deliver_command_outcome(
                shard_idx,
                record,
                id,
                outcome,
                site.as_ref(),
                registered_handler,
            );
            if let Some(service) = affected
                && previous != Some((shard.available(&service), shard.local_available(&service)))
            {
                shard.invalidate_changed_access(&self.global);
                shard.notify_service(&self.global, &service);
            }
            op_err_to_log
        };
        if let Some(error) = &op_err_to_log {
            Self::log_operation_failure(self.global.boot, app, id, operation_kind, action, error);
        }
        (sample, attachments)
    }

    fn apply_admitted(
        &self,
        session: &SessionHandle,
        req: Request,
        rejection: Option<Error>,
        mut context: OperationContext,
        inbound_received: Option<Option<u64>>,
        classification: CommandTarget,
    ) -> (Option<u64>, Vec<DirectAttachment>) {
        let record = &session.0;
        let app = record.id();
        let (target, operation_kind) = command_log_meta(&req.command);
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
        if let Some(reason) = rejection {
            self.apply_rejected_command(record, &req, reason, &context);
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
                match self
                    .global
                    .authorize_session_only(record, id, &req.command, &context)
                {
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
                        self.deliver_command_outcome(MAX_REACTORS, record, id, Err(e), None, None);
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
                self.deliver_command_outcome(MAX_REACTORS, record, id, outcome, None, None);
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
                self.deliver_command_outcome(MAX_REACTORS, record, id, outcome, None, None);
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
                self.deliver_command_outcome(
                    MAX_REACTORS,
                    record,
                    id,
                    outcome,
                    site.as_ref(),
                    None,
                );
                (None, Vec::new())
            }
            CommandTarget::Shard(s) => self.apply_shard_command(
                s,
                record,
                req,
                is_call,
                operation_kind,
                &action,
                &mut context,
                inbound_received,
            ),
        }
    }
}
