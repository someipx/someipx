//! Session attachment, payload retention, non-blocking IPC delivery, and
//! typed runtime failure recording on [`GlobalState`].

use super::{
    AdmissionState, AppRole, GlobalState, SessionHandle, SessionQuota, SessionRecord, SessionTable,
};
use crate::channel::*;
use crate::client_id::ClientIdLease;
use crate::file_diagnostics::{
    self, CallFailureDetails, FailureDetails, FailureRecord, RegisteredHandlerInfo,
    UndeliveredFailureDetails,
};
use crate::limits::*;
use crate::metrics::Metric;
use crate::routing::CallSite;
use parking_lot::{Mutex, RwLock};
use someipx_ipc::*;
use someipx_observability::resource::{
    KindRejectionTracker, RESOURCE_TARGET, ResourceKind, ResourceReason,
};
use someipx_wire::protocol::return_code;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU16, AtomicU64},
};
use std::time::Duration;

fn document_has_any_e2e(doc: &someipx_config::ConfigDocument) -> bool {
    doc.contracts().any(|c| {
        c.methods.iter().any(|m| c.member_e2e(m.id).is_some())
            || c.events.iter().any(|e| c.member_e2e(e.id).is_some())
            || c.fields.iter().any(|f| {
                [f.getter, f.setter, f.notifier]
                    .into_iter()
                    .flatten()
                    .any(|id| c.member_e2e(id).is_some())
            })
    })
}

fn record_queue_recovery(application: &SessionRecord, cleared: u8) {
    if cleared == 0 {
        return;
    }
    if cleared & QUEUE_REJECT_ITEMS != 0 {
        application.queue_rejections.record_recovery(
            ResourceReason::ItemsExhausted,
            RESOURCE_TARGET,
            format_args!(""),
        );
    }
    if cleared & QUEUE_REJECT_BYTES != 0 {
        application.queue_rejections.record_recovery(
            ResourceReason::BytesExhausted,
            RESOURCE_TARGET,
            format_args!(""),
        );
    }
    if cleared & QUEUE_REJECT_OVERSIZE != 0 {
        application.queue_rejections.record_recovery(
            ResourceReason::SingleItemTooLarge,
            RESOURCE_TARGET,
            format_args!(""),
        );
    }
}

impl GlobalState {
    fn check_session_attach_quota(
        &self,
        table: &mut SessionTable,
        name: &str,
        role: AppRole,
    ) -> Result<(), Error> {
        if role == AppRole::NetworkIngress {
            if table.network_sessions >= MAX_NETWORK_SESSIONS {
                table.rejections.record_rejection(
                    ResourceReason::ItemsExhausted,
                    RESOURCE_TARGET,
                    format_args!(
                        "boot={} app={name} stage=network_session_attach used={} limit={MAX_NETWORK_SESSIONS} requested=1",
                        self.boot, table.network_sessions
                    ),
                );
                return Err(Self::err_resource(
                    ResourceReason::ItemsExhausted,
                    "network session quota",
                ));
            }
        } else {
            let application_sessions = table.apps.len().saturating_sub(table.network_sessions);
            if application_sessions >= self.max_sessions {
                table.rejections.record_rejection(
                    ResourceReason::ItemsExhausted,
                    RESOURCE_TARGET,
                    format_args!(
                        "boot={} app={name} stage=session_attach used={application_sessions} limit={} requested=1",
                        self.boot, self.max_sessions
                    ),
                );
                return Err(Self::err_resource(
                    ResourceReason::ItemsExhausted,
                    "application quota",
                ));
            }
        }
        if table.rejections.has_active() {
            table.rejections.record_recovery(
                ResourceReason::ItemsExhausted,
                RESOURCE_TARGET,
                format_args!(""),
            );
        }
        if table
            .apps
            .values()
            .any(|a| &*a.name == name && a.role == role)
        {
            return Err(Self::err(
                ErrorCode::Conflict,
                "application name already active",
            ));
        }
        Ok(())
    }

    fn allocate_e2e_client_ids(
        &self,
        table: &mut SessionTable,
        name: &str,
        role: AppRole,
        config: Option<&someipx_config::ConfigDocument>,
    ) -> Result<BTreeMap<String, ClientIdLease>, Error> {
        let mut e2e_client_ids = BTreeMap::new();
        let (AppRole::Local, Some(doc)) = (role, config) else {
            return Ok(e2e_client_ids);
        };
        let domains: BTreeSet<_> = doc
            .remote_services
            .iter()
            .filter(|r| {
                r.contract.methods.iter().any(|m| {
                    r.contract
                        .member_e2e(m.id)
                        .is_some_and(|c| !c.protection.profile.method())
                }) || r.contract.fields.iter().any(|f| {
                    [f.getter, f.setter].into_iter().flatten().any(|id| {
                        r.contract
                            .member_e2e(id)
                            .is_some_and(|c| !c.protection.profile.method())
                    })
                })
            })
            .map(|r| r.contract.domain.as_str())
            .collect();
        for domain_name in domains {
            let domain = doc
                .domains
                .iter()
                .find(|d| d.name == domain_name)
                .ok_or_else(|| {
                    Self::err(
                        ErrorCode::InvalidConfig,
                        "remote service references unknown domain",
                    )
                })?;
            let uses_datagram = doc
                .remote_services
                .iter()
                .filter(|r| r.contract.domain == domain_name)
                .any(|r| {
                    r.contract.methods.iter().any(|m| {
                        matches!(
                            m.transport,
                            someipx_config::Transport::Udp | someipx_config::Transport::Dtls
                        ) && r
                            .contract
                            .member_e2e(m.id)
                            .is_some_and(|c| !c.protection.profile.method())
                    })
                });
            let quarantine = uses_datagram.then(|| {
                DATAGRAM_CLIENT_ID_QUARANTINE
                    .max(Duration::from_millis(domain.tp_reassembly_timeout_ms))
            });
            let lease = self
                .client_ids
                .allocate(domain.client_id_prefix, quarantine)
                .map_err(|io_err| {
                    table.rejections.record_rejection(
                        ResourceReason::IdSpaceExhausted,
                        RESOURCE_TARGET,
                        format_args!(
                            "boot={} app={name} domain={domain_name} stage=e2e_client_id reason={:?}",
                            self.boot,
                            io_err.kind()
                        ),
                    );
                    Self::err_resource(
                        ResourceReason::IdSpaceExhausted,
                        "E2E Client ID prefix exhausted",
                    )
                })?;
            e2e_client_ids.insert(domain_name.to_string(), lease);
        }
        Ok(e2e_client_ids)
    }

    fn allocate_local_client_id(
        &self,
        table: &mut SessionTable,
        name: &str,
        role: AppRole,
    ) -> Result<u16, Error> {
        if role == AppRole::NetworkIngress {
            return Ok(0);
        }
        let mut candidate = table.next_local_client_id;
        let mut tries = 0usize;
        loop {
            if candidate == 0 {
                candidate = 1;
            }
            if !table.apps.values().any(|a| a.local_client_id == candidate) {
                table.next_local_client_id = candidate.wrapping_add(1);
                if table.next_local_client_id == 0 {
                    table.next_local_client_id = 1;
                }
                return Ok(candidate);
            }
            candidate = candidate.wrapping_add(1);
            tries += 1;
            if tries >= usize::from(u16::MAX) {
                table.rejections.record_rejection(
                    ResourceReason::IdSpaceExhausted,
                    RESOURCE_TARGET,
                    format_args!(
                        "boot={} app={name} stage=local_client_id used={} limit={}",
                        self.boot,
                        u16::MAX,
                        u16::MAX
                    ),
                );
                return Err(Self::err_resource(
                    ResourceReason::IdSpaceExhausted,
                    "local Client ID space exhausted",
                ));
            }
        }
    }

    pub(crate) fn attach_session(
        &self,
        name: String,
        tx: RuntimeSender,
        role: AppRole,
        config: Option<someipx_config::ConfigDocument>,
        remote_interest: Option<(ServiceKey, u64)>,
    ) -> Result<SessionHandle, Error> {
        if self.is_stopping() {
            return Err(Self::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        if name.is_empty() || (role == AppRole::Local && name.len() > 128) {
            return Err(Self::err(ErrorCode::InvalidConfig, "application name"));
        }
        let mut table = self.sessions.write();
        if self.is_stopping() {
            return Err(Self::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        self.check_session_attach_quota(&mut table, &name, role)?;
        let e2e_client_ids =
            self.allocate_e2e_client_ids(&mut table, &name, role, config.as_ref())?;
        let local_client_id = self.allocate_local_client_id(&mut table, &name, role)?;

        let id = table.next_session_id;
        table.next_session_id = table
            .next_session_id
            .checked_add(1)
            .expect("session identity exhausted");
        let session = Session {
            boot: self.boot,
            id,
            generation: id,
        };
        if role == AppRole::NetworkIngress {
            table.network_sessions += 1;
        }
        let session_memory_limit = if role == AppRole::Local {
            self.max_session_memory_bytes
        } else {
            SESSION_QUEUE_BYTES
        };
        let session_memory = ByteBudget::new(session_memory_limit);
        let has_any_e2e = config.as_ref().is_some_and(document_has_any_e2e);
        let record = Arc::new(SessionRecord {
            role,
            remote_interest,
            retained_payloads: session_memory.clone(),
            session_quota: SessionQuota::new(session_memory, self.max_session_pending_calls),
            session,
            local_client_id,
            e2e_client_ids: RwLock::new(e2e_client_ids),
            name: Arc::from(name),
            has_any_e2e,
            tx: RwLock::new(Some(tx)),
            last_ipc_written_by_shard: std::array::from_fn(|_| AtomicU64::new(0)),
            require_service_tokens: AtomicBool::new(false),
            peer_identity: RwLock::new(None),
            callback_probes: Mutex::new(VecDeque::new()),
            admission: Mutex::new(AdmissionState::default()),
            cancel_epoch: AtomicU64::new(0),
            config: config.map(Arc::new),
            call_rejections: KindRejectionTracker::new(ResourceKind::DaemonCentralizedCalls),
            field_rejections: KindRejectionTracker::new(ResourceKind::DaemonRetainedField),
            queue_rejections: KindRejectionTracker::new(ResourceKind::DaemonSessionQueue),
            ipc_rejections: KindRejectionTracker::new(ResourceKind::DaemonIpcReceive),
            alive: AtomicBool::new(true),
            touched_shards: AtomicU16::new(0),
            marked_failed: AtomicBool::new(false),
            cleaned_up: AtomicBool::new(false),
            cleaning: AtomicU16::new(0),
            closed: tokio::sync::Notify::new(),
        });
        table.apps.insert(id, Arc::clone(&record));
        let app_count = table.apps.len();
        drop(table);
        if role == AppRole::Local {
            self.flight_recorder.record(
                "session",
                "attached",
                None,
                None,
                None,
                format!("session={} name={}", session.id, record.name),
            );
        }
        log::info!(
            target: "runtime.session",
            "application attached session={} applications={app_count} name={} role={} boot={}",
            session.id,
            record.name,
            file_diagnostics::app_role_str(role),
            self.boot
        );
        Ok(SessionHandle(record))
    }

    pub(crate) fn retain_payload(
        &self,
        application: &SessionRecord,
        payload: Payload,
    ) -> Result<Payload, Error> {
        if !application.is_alive() {
            return Err(Self::err(
                ErrorCode::Disconnected,
                "application unavailable",
            ));
        }
        // `retained_payloads` shares the exact same atomic `ByteBudget` with
        // `session_quota`, so Field retention, centralized calls, and queued
        // publications contend atomically on one ledger with zero TOCTOU.
        match application
            .retained_payloads
            .retain(payload.into_bytes(), 128)
        {
            Ok(bytes) => {
                if application.field_rejections.has_active() {
                    application.field_rejections.record_recovery(
                        ResourceReason::BytesExhausted,
                        RESOURCE_TARGET,
                        format_args!(""),
                    );
                    application.field_rejections.record_recovery(
                        ResourceReason::SingleItemTooLarge,
                        RESOURCE_TARGET,
                        format_args!(""),
                    );
                }
                Ok(Payload::from(bytes))
            }
            Err(rejection) => {
                let reason = if rejection.requested > rejection.limit {
                    ResourceReason::SingleItemTooLarge
                } else {
                    ResourceReason::BytesExhausted
                };
                application.field_rejections.record_rejection(
                    reason,
                    RESOURCE_TARGET,
                    format_args!(
                        "boot={} session={} app={} stage=field_retain used={} limit={} requested={}",
                        self.boot,
                        application.id(),
                        application.name,
                        rejection.used,
                        rejection.limit,
                        rejection.requested
                    ),
                );
                Err(Self::err_resource(reason, "retained Field byte budget"))
            }
        }
    }

    fn try_send_inner(
        &self,
        metric_shard: usize,
        application: &Arc<SessionRecord>,
        message: ServerMessage,
        snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<(), (Error, Option<Box<ServerMessage>>)> {
        if !application.is_alive_relaxed() {
            return Err((
                Self::err(ErrorCode::Disconnected, "application unavailable"),
                Some(Box::new(message)),
            ));
        }
        let app = application.id();
        let send_outcome = {
            let tx_guard = application.tx.read();
            let Some(tx) = tx_guard.as_ref() else {
                return Err((
                    Self::err(ErrorCode::Disconnected, "application unavailable"),
                    Some(Box::new(message)),
                ));
            };
            tx.try_send_detailed(message, snapshot_permit)
        };
        match send_outcome {
            Ok(cleared) => {
                record_queue_recovery(application, cleared);
                Ok(())
            }
            Err((reject, returned)) => {
                self.metrics
                    .inc_shard(metric_shard, Metric::SessionQueueFailure);
                let err = match reject {
                    QueueReject::Closed => {
                        Self::err(ErrorCode::Disconnected, "application receive queue closed")
                    }
                    QueueReject::Items { limit } => {
                        application.queue_rejections.record_rejection(
                            ResourceReason::ItemsExhausted,
                            RESOURCE_TARGET,
                            format_args!(
                                "boot={} session={app} app={} stage=handler_queue limit={limit} requested=1",
                                self.boot, application.name
                            ),
                        );
                        Self::err_resource(
                            ResourceReason::ItemsExhausted,
                            "application receive queue exhausted",
                        )
                    }
                    QueueReject::Bytes {
                        used,
                        limit,
                        requested,
                    } => {
                        application.queue_rejections.record_rejection(
                            ResourceReason::BytesExhausted,
                            RESOURCE_TARGET,
                            format_args!(
                                "boot={} session={app} app={} stage=handler_queue used={used} limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        Self::err_resource(
                            ResourceReason::BytesExhausted,
                            "application receive queue exhausted",
                        )
                    }
                    QueueReject::SingleItemTooLarge { limit, requested } => {
                        application.queue_rejections.record_rejection(
                            ResourceReason::SingleItemTooLarge,
                            RESOURCE_TARGET,
                            format_args!(
                                "boot={} session={app} app={} stage=handler_queue limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        Self::err_resource(
                            ResourceReason::SingleItemTooLarge,
                            "application receive queue exhausted",
                        )
                    }
                };
                Err((err, Some(returned)))
            }
        }
    }

    pub(crate) fn try_send_to(
        &self,
        metric_shard: usize,
        application: &Arc<SessionRecord>,
        message: ServerMessage,
    ) -> Result<(), Error> {
        self.try_send_inner(metric_shard, application, message, None)
            .map_err(|(err, _)| err)
    }

    pub(crate) fn try_send_to_recover(
        &self,
        metric_shard: usize,
        application: &Arc<SessionRecord>,
        message: ServerMessage,
    ) -> Result<(), (Error, Option<Box<ServerMessage>>)> {
        self.try_send_inner(metric_shard, application, message, None)
    }

    pub(crate) fn try_send_to_with_permit(
        &self,
        metric_shard: usize,
        application: &Arc<SessionRecord>,
        message: ServerMessage,
        snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<(), Error> {
        self.try_send_inner(metric_shard, application, message, snapshot_permit)
            .map_err(|(err, _)| err)
    }

    pub(crate) fn event_to(&self, metric_shard: usize, application: &Arc<SessionRecord>, e: Event) {
        if !application.is_alive_relaxed() {
            return;
        }
        let app = application.id();
        let sub_transition = match &e {
            Event::Subscription { handle, state } => Some((*handle, *state)),
            _ => None,
        };
        let send_result = {
            let tx_guard = application.tx.read();
            let Some(tx) = tx_guard.as_ref() else {
                return;
            };
            tx.try_send_detailed(ServerMessage::Event(e), None)
        };
        match send_result {
            Ok(cleared) => {
                if let Some((handle, state)) = sub_transition {
                    log::info!(
                        target: "runtime.subscription",
                        "boot={} app={app} handle={handle} state={}",
                        self.boot,
                        file_diagnostics::subscription_state_str(state)
                    );
                }
                record_queue_recovery(application, cleared);
            }
            Err((reject, message)) => {
                let cause = match reject {
                    QueueReject::Closed => "queue_closed",
                    QueueReject::Items { limit } => {
                        application.queue_rejections.record_rejection(
                            ResourceReason::ItemsExhausted,
                            RESOURCE_TARGET,
                            format_args!(
                                "boot={} session={app} app={} stage=event_delivery limit={limit} requested=1",
                                self.boot, application.name
                            ),
                        );
                        "queue_items_exhausted"
                    }
                    QueueReject::Bytes {
                        used,
                        limit,
                        requested,
                    } => {
                        application.queue_rejections.record_rejection(
                            ResourceReason::BytesExhausted,
                            RESOURCE_TARGET,
                            format_args!(
                                "boot={} session={app} app={} stage=event_delivery used={used} limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        "queue_bytes_exhausted"
                    }
                    QueueReject::SingleItemTooLarge { limit, requested } => {
                        application.queue_rejections.record_rejection(
                            ResourceReason::SingleItemTooLarge,
                            RESOURCE_TARGET,
                            format_args!(
                                "boot={} session={app} app={} stage=event_delivery limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        "single_item_too_large"
                    }
                };
                self.metrics
                    .inc_shard(metric_shard, Metric::SessionQueueFailure);
                if self.mark_session_failed(application)
                    && let ServerMessage::Event(event) = *message
                {
                    log::warn!(
                        target: "runtime.delivery",
                        "boot={} app={app} name={} action=disconnect reason={cause} {}",
                        self.boot,
                        application.name,
                        file_diagnostics::event_identity(&event)
                    );
                }
            }
        }
    }

    pub(crate) fn record_failure_on_shard(&self, metric_shard: usize, details: FailureDetails) {
        static FAILURE_RATE: someipx_observability::KeyedRateLimiter<8> =
            someipx_observability::KeyedRateLimiter::protocol();
        self.metrics.inc_shard(metric_shard, details.metric());
        let kind = details.kind();
        let slot = details.rate_slot();
        let record = FailureRecord {
            unix_millis: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            boot: self.boot,
            kind,
            details,
        };
        let formatted = FAILURE_RATE
            .check(slot)
            .map(|suppressed| (record.to_string(), suppressed));
        {
            let mut history = self.recent_failures.lock();
            if history.len() == 64 {
                history.pop_front();
            }
            history.push_back(record);
        }
        if let Some((formatted, suppressed)) = formatted {
            log::warn!(
                target: "runtime.failure",
                "{formatted}{}",
                someipx_observability::Suppressed(suppressed)
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_delivered_result_outcome(
        &self,
        metric_shard: usize,
        app: u64,
        id: u64,
        stage: &'static str,
        code: Option<&ErrorCode>,
        reason: Option<&'static str>,
        response: Option<u8>,
        site: Option<&CallSite>,
        registered_handler: Option<&RegisteredHandlerInfo>,
    ) {
        if let Some(site) = site
            && site.trace_id != 0
        {
            self.request_trace.local_result_enqueued(site.trace_id);
        }
        let counter = match (code, response) {
            (Some(ErrorCode::Timeout), _) => Some(Metric::Timeout),
            (Some(ErrorCode::Cancelled), _) => Some(Metric::Cancelled),
            (Some(_), _) => Some(Metric::OperationError),
            (None, Some(return_code::OK)) => Some(Metric::CallSuccess),
            (None, Some(_)) => Some(Metric::CallError),
            _ => None,
        };
        if let Some(metric) = counter {
            self.metrics.inc_shard(metric_shard, metric);
        }
        if code.is_some() || response.is_some_and(|rc| rc != return_code::OK) {
            if let Some(site) = site {
                self.record_failure_on_shard(
                    metric_shard,
                    FailureDetails::Call(CallFailureDetails {
                        app,
                        operation: id,
                        stage,
                        error: code.cloned(),
                        reason,
                        return_code: response,
                        call: site.clone(),
                        registered_handler: (reason == Some("no_handler"))
                            .then(|| registered_handler.cloned())
                            .flatten(),
                    }),
                );
            } else if stage != "dispatch" {
                static RESULT_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = RESULT_RATE.check() {
                    let mut msg =
                        format!("boot={} app={app} operation={id} stage={stage}", self.boot);
                    if let Some(c) = code {
                        let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" error={c:?}"));
                    }
                    if let Some(r) = reason {
                        let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" reason={r}"));
                    }
                    if let Some(rc) = response {
                        let _ =
                            std::fmt::Write::write_fmt(&mut msg, format_args!(" rc=0x{rc:02x}"));
                    }
                    log::warn!(
                        target: "runtime.result",
                        "{msg}{}",
                        someipx_observability::Suppressed(suppressed)
                    );
                }
            }
        } else {
            log::debug!(
                target: "runtime.result",
                "app={app} operation={id} result queued"
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn deliver_result_to_with_permit(
        &self,
        metric_shard: usize,
        application: &Arc<SessionRecord>,
        id: u64,
        mut result: Result<Reply, Error>,
        site: Option<&CallSite>,
        registered_handler: Option<RegisteredHandlerInfo>,
        mut stage: &'static str,
        mut snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) {
        let app = application.id();
        loop {
            let reason = result
                .as_ref()
                .err()
                .and_then(file_diagnostics::error_reason);
            let code = result.as_ref().err().map(|e| e.code.clone());
            let response = match &result {
                Ok(Reply::Response { return_code, .. }) => Some(*return_code),
                _ => None,
            };
            match self.try_send_to_with_permit(
                metric_shard,
                application,
                ServerMessage::Result { id, result },
                snapshot_permit.take(),
            ) {
                Ok(()) => {
                    self.record_delivered_result_outcome(
                        metric_shard,
                        app,
                        id,
                        stage,
                        code.as_ref(),
                        reason,
                        response,
                        site,
                        registered_handler.as_ref(),
                    );
                    return;
                }
                Err(error) if response.is_some() && error.code == ErrorCode::ResourceExhausted => {
                    stage = "response_queue";
                    result = Err(match error.resource_cause {
                        Some(cause) => {
                            Error::resource_exhausted(cause, "response queue byte/item budget")
                        }
                        None => Self::err(error.code, "response queue byte/item budget"),
                    });
                }
                Err(error) => {
                    self.record_failure_on_shard(
                        metric_shard,
                        FailureDetails::Undelivered(UndeliveredFailureDetails {
                            app,
                            operation: id,
                            stage: "result_delivery",
                            error: error.code,
                            attempted_stage: stage,
                            result_error: code,
                            reason,
                            return_code: response,
                            call: site.cloned(),
                        }),
                    );
                    self.mark_session_failed(application);
                    return;
                }
            }
        }
    }

    pub(crate) fn record_publish_remaining_rejected(
        &self,
        metric_shard: usize,
        app: u64,
        handle: u64,
        err: &Error,
    ) {
        self.metrics
            .inc_shard(metric_shard, Metric::PublishRemainingRejected);
        if let Some(suppressed) = self.publish_remaining_rate.check() {
            log::warn!(
                target: "runtime.event",
                "boot={} app={app} handle={handle} kind=publish_remaining reason=rejected error={:?} message={}{}",
                self.boot,
                err.code,
                err.message,
                someipx_observability::Suppressed(suppressed)
            );
        }
    }
}
