//! Consumer-side service discovery lanes, method calls, path queries, and subscriptions.
use super::super::{Client, Command, Error, ErrorCode, Payload, Reply, SubscriptionState};
use super::{
    Application, ControlState, E2eStatus, EventNotification, EventPathStatus, EventRoute, Inner,
    MethodCompletion, MethodPathStatus, MethodResponse, MethodResult, MethodRoute,
    RETIRED_SUBSCRIPTIONS, RequestId, RequestOutcome, ResponseKind, ResultHandler, ReturnCode,
    ServiceId, ServiceToken, ServiceWatch, Subscription, SubscriptionHandler, SubscriptionStatus,
    UnavailableReason, cleanup_handle, direct, e2e, err, key, local_cause, resource_result,
    validate_event_id, validate_method_id,
};
use parking_lot::Mutex;
use someipx_ipc::ResourceCause;
use someipx_observability as app_log;
use someipx_observability::resource::ResourceKind;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

type CentralizedE2ePrep = e2e::PreparedRequest;

impl Application {
    fn validate_path_token(&self, token: &ServiceToken) -> Result<(), UnavailableReason> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(UnavailableReason::AppClosed);
        }
        if token.0.owner != self.inner.identity {
            return Err(UnavailableReason::WrongTokenOwner);
        }
        if !token.0.alive.load(Ordering::Acquire) {
            return Err(UnavailableReason::TokenReleased);
        }
        Ok(())
    }

    pub fn method_path(&self, token: &ServiceToken, method: u16) -> MethodPathStatus {
        if let Err(reason) = self.validate_path_token(token) {
            return MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason,
            };
        }
        if validate_method_id(method).is_err() {
            return MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason: UnavailableReason::InvalidMethod,
            };
        }
        let control = self.control_state();
        if control == ControlState::Online && self.inner.direct.route_status(token.0.handle, method)
        {
            return MethodPathStatus {
                route: MethodRoute::DirectOnline,
                reason: UnavailableReason::None,
            };
        }
        match control {
            ControlState::Online => MethodPathStatus {
                route: MethodRoute::Centralized,
                reason: UnavailableReason::None,
            },
            ControlState::Reconciling => MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason: UnavailableReason::ControlReconciling,
            },
            ControlState::Offline => MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason: UnavailableReason::ControlOffline,
            },
        }
    }

    fn lookup_subscription_state(
        &self,
        local_id: u64,
        event: u16,
    ) -> Option<(u64, SubscriptionState)> {
        let book = self.inner.book.lock();
        match book.event_subscriptions.get(&(local_id, event)).copied() {
            None => None,
            Some(0) => Some((0, SubscriptionState::PendingAck)),
            Some(handle) => {
                let state = book
                    .subscriptions
                    .get(&handle)
                    .map(|(_, s)| *s)
                    .unwrap_or(SubscriptionState::PendingAck);
                Some((handle, state))
            }
        }
    }

    pub fn event_path(&self, token: &ServiceToken, event: u16) -> EventPathStatus {
        if let Err(reason) = self.validate_path_token(token) {
            return EventPathStatus {
                route: EventRoute::Unavailable,
                reason,
            };
        }
        if validate_event_id(event).is_err() {
            return EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::InvalidEvent,
            };
        }
        match self.control_state() {
            ControlState::Reconciling => EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::ControlReconciling,
            },
            ControlState::Offline => EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::ControlOffline,
            },
            ControlState::Online => match self.lookup_subscription_state(token.0.local_id, event) {
                None => EventPathStatus {
                    route: EventRoute::Unavailable,
                    reason: UnavailableReason::NotSubscribed,
                },
                Some((sub_handle, SubscriptionState::Active)) if sub_handle != 0 => {
                    if self
                        .inner
                        .direct
                        .event_route_status(token.0.handle, sub_handle, event)
                    {
                        EventPathStatus {
                            route: EventRoute::DirectOnline,
                            reason: UnavailableReason::None,
                        }
                    } else {
                        EventPathStatus {
                            route: EventRoute::Centralized,
                            reason: UnavailableReason::None,
                        }
                    }
                }
                Some(_) => EventPathStatus {
                    route: EventRoute::Unavailable,
                    reason: UnavailableReason::SubscriptionInactive,
                },
            },
        }
    }

    /// Register continuous discovery without waiting for any service or daemon response.
    /// Available callbacks carry a fresh, daemon-validated token for that availability epoch.
    pub(super) fn start_discovery_lane(&self, service: ServiceId) -> Result<u64, Error> {
        let (service, interface) = self.interface(service)?;
        let service_key = key(service, interface);
        static WATCH_IDS: AtomicU64 = AtomicU64::new(1);
        let serial = WATCH_IDS.fetch_add(1, Ordering::Relaxed);
        {
            let mut book = self.inner.book.lock();
            if book.watches.contains_key(&service) {
                return Err(err(
                    ErrorCode::Conflict,
                    "service discovery already registered",
                ));
            }
            book.watches.insert(
                service,
                ServiceWatch {
                    serial,
                    key: service_key.clone(),
                    find: None,
                    usage: None,
                    reported: None,
                    desired: None,
                    revision: 0,
                    wake: 0,
                    token: None,
                },
            );
        }
        let client = self.inner.client();
        let find = match client.submit(Command::Find {
            domain: service_key.domain.clone(),
            service_id: service.service_id,
            instance_id: Some(service.instance_id),
            major: Some(service_key.major),
            minor: None,
        }) {
            Ok(op) => op,
            Err(e) => {
                self.inner.book.lock().watches.remove(&service);
                return Err(e);
            }
        };
        let usage = client.submit(Command::Use {
            service: service_key,
        });
        let weak = Arc::downgrade(&self.inner);
        let find_client = client.clone();
        let timeout = self.inner.control_timeout;
        self.inner.pools.io.handle()?.spawn(async move {
            let result = resource_result(find, find_client.clone(), timeout).await;
            if let Some(inner) = weak.upgrade() {
                inner.watch_handle(service, serial, true, result)
            } else if let Ok(Reply::Handle { handle }) = result {
                cleanup_handle(&find_client, handle);
            }
        });
        match usage {
            Ok(operation) => {
                let weak = Arc::downgrade(&self.inner);
                let usage_client = client.clone();
                let timeout = self.inner.control_timeout;
                self.inner.pools.io.handle()?.spawn(async move {
                    let result = resource_result(operation, usage_client.clone(), timeout).await;
                    if let Some(inner) = weak.upgrade() {
                        inner.watch_handle(service, serial, false, result)
                    } else if let Ok(Reply::Handle { handle }) = result {
                        cleanup_handle(&usage_client, handle);
                    }
                });
                Ok(serial)
            }
            Err(e) => {
                self.stop_discovery_lane(service)?;
                Err(e)
            }
        }
    }

    /// Stop discovery and invalidate/release its automatically issued token and subscriptions.
    pub(super) fn stop_discovery_lane(&self, service: ServiceId) -> Result<(), Error> {
        let watch = self
            .inner
            .book
            .lock()
            .watches
            .remove(&service)
            .ok_or_else(|| {
                err(
                    ErrorCode::StaleHandle,
                    "service discovery is not registered",
                )
            })?;
        if let Some(token) = watch.token {
            self.inner.retire_token(&token);
        }
        let client = self.inner.client();
        for handle in [watch.find, watch.usage].into_iter().flatten() {
            cleanup_handle(&client, handle);
        }
        Ok(())
    }

    pub fn release_service(&self, token: &ServiceToken) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        if token.0.owner != self.inner.identity {
            return Err(err(ErrorCode::NotOwner, "token owner"));
        }
        if token.0.watched {
            return Err(err(
                ErrorCode::NotOwner,
                "discovery owns this token; use stop_watch_service",
            ));
        }
        let offline = !self.is_connected();
        if token.0.alive.load(Ordering::Acquire) {
            self.inner.forget_token(token);
            self.inner.direct.revoke_token_grants(token.0.handle);
        }
        if !offline && !token.0.daemon_released.load(Ordering::Acquire) {
            // Only release a handle that belongs to the currently online session.
            // If daemon release fails, local access remains closed and retry re-attempts release.
            if token.0.session == self.inner.client().session() {
                self.release_handle(token.0.handle)?;
            }
            token.0.daemon_released.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Wait for callbacks accepted under an invalidated service token. On success
    /// all associated handler captures can be released, without closing the app.
    pub fn drain_service_callbacks(
        &self,
        token: &ServiceToken,
        timeout: Duration,
    ) -> Result<(), Error> {
        if token.0.owner != self.inner.identity {
            return Err(err(ErrorCode::NotOwner, "token owner"));
        }
        if token.0.alive.load(Ordering::Acquire) {
            return Err(err(
                ErrorCode::Conflict,
                "stop service access before draining",
            ));
        }
        let end = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| err(ErrorCode::InvalidMessage, "deadline too large"))?;
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(err(
                ErrorCode::Disconnected,
                "use app shutdown to drain a closed connection",
            ));
        }
        token.0.callbacks.wait(end)
    }

    pub fn register_method_result_handler(
        &self,
        token: &ServiceToken,
        method: u16,
        handler: impl Fn(MethodResult) + Send + Sync + 'static,
    ) -> Result<(), Error> {
        validate_method_id(method)?;
        let interface = self.token(token)?;
        if !interface.methods.iter().any(|m| m.id == method)
            && !interface
                .fields
                .iter()
                .any(|f| f.getter == Some(method) || f.setter == Some(method))
        {
            return Err(err(
                ErrorCode::InvalidConfig,
                "method/accessor not declared",
            ));
        }
        let mut book = self.inner.book.lock();
        if !token.0.alive.load(Ordering::Acquire) {
            return Err(err(ErrorCode::StaleHandle, "service token was released"));
        }
        if book.results.contains_key(&(token.0.local_id, method)) {
            return Err(err(
                ErrorCode::Conflict,
                "result handler already registered",
            ));
        }
        book.results
            .insert((token.0.local_id, method), Arc::new(handler));
        Ok(())
    }

    pub fn unregister_method_result_handler(
        &self,
        token: &ServiceToken,
        method: u16,
    ) -> Result<(), Error> {
        validate_method_id(method)?;
        self.token(token)?;
        let mut book = self.inner.book.lock();
        let handler = book
            .results
            .get(&(token.0.local_id, method))
            .ok_or_else(|| err(ErrorCode::StaleHandle, "result handler missing"))?;
        if Arc::strong_count(handler) > 1 {
            return Err(err(ErrorCode::Conflict, "result handler busy"));
        }
        book.results.remove(&(token.0.local_id, method));
        Ok(())
    }

    /// Submit one call with its own completion, reserving terminal callback capacity.
    pub fn call_with(
        &self,
        token: &ServiceToken,
        method: u16,
        payload: Payload,
        timeout: Duration,
        context: u64,
        on_result: Option<impl FnOnce(MethodResult) + Send + 'static>,
    ) -> Result<RequestId, Error> {
        self.submit_method(token, method, payload, timeout, context, || {
            let handler: ResultHandler = if let Some(on_result) = on_result {
                let completion = Mutex::new(Some(on_result));
                Arc::new(move |result| {
                    let callback = completion.lock().take();
                    if let Some(callback) = callback {
                        callback(result);
                    }
                })
            } else {
                self.inner
                    .book
                    .lock()
                    .results
                    .get(&(token.0.local_id, method))
                    .cloned()
                    .ok_or_else(|| {
                        err(
                            ErrorCode::InvalidMessage,
                            "call needs a completion or an explicitly registered result handler",
                        )
                    })?
            };
            Ok(MethodCompletion::Callback(handler))
        })
        .inspect_err(|e| self.log_call_rejection(token, method, e))
    }

    pub(super) fn log_call_rejection(&self, token: &ServiceToken, method: u16, e: &Error) {
        let svc = token.service();
        self.inner.client().inner.warn(
            "sdk.call",
            format_args!(
                "stage=local_admission svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} handle={} error={:?} reason={}",
                svc.service_id,
                svc.instance_id,
                svc.major,
                token.0.handle,
                e.code,
                local_cause(e)
            ),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn submit_method(
        &self,
        token: &ServiceToken,
        method: u16,
        payload: Payload,
        timeout: Duration,
        context: u64,
        completion: impl FnOnce() -> Result<MethodCompletion, Error>,
    ) -> Result<RequestId, Error> {
        let service = token.service();
        validate_method_id(method)?;
        if token.0.owner != self.inner.identity {
            return Err(err(
                ErrorCode::NotOwner,
                "service token belongs to another application",
            ));
        }
        if !token.0.alive.load(Ordering::Acquire) {
            return Err(err(ErrorCode::StaleHandle, "service token was released"));
        }
        let completion = completion()?;
        // O(1) caller direct fast path: zero book lock, zero ServiceKey, zero E2E
        // lookup, zero daemon hop, and no replay after control loss.
        if self.control_state() == ControlState::Online {
            match self.inner.direct.try_submit_call(
                &self.inner,
                token.0.handle,
                token.0.session,
                &token.0.callbacks,
                service,
                &self.inner.interfaces[&token.0.interface],
                method,
                payload,
                timeout,
                context,
                completion,
            ) {
                Ok(id) => return Ok(id),
                Err(direct::DirectMiss::Err(e)) => return Err(e),
                Err(direct::DirectMiss::NoRoute(returned_payload, returned_completion)) => {
                    return self.submit_method_centralized(
                        token,
                        service,
                        method,
                        returned_payload,
                        timeout,
                        context,
                        returned_completion,
                    );
                }
            }
        }
        self.submit_method_centralized(
            token, service, method, payload, timeout, context, completion,
        )
    }

    fn prepare_centralized_request_e2e(
        &self,
        token: &ServiceToken,
        service: ServiceId,
        method: u16,
        payload: Payload,
    ) -> Result<CentralizedE2ePrep, Error> {
        let interface = &self.inner.interfaces[&token.0.interface];
        let is_ff = interface
            .methods
            .iter()
            .any(|m| m.id == method && m.fire_and_forget);
        let e2e_cfg = self.inner.e2e_configs.get(&(service, method));
        let tx_stream = e2e_cfg
            .map(|cfg| {
                e2e::prepare_tx_stream(
                    &self.inner.e2e,
                    service,
                    cfg,
                    &interface.domain,
                    method,
                    false,
                )
            })
            .transpose()?;
        let mut tx_guard = tx_stream.as_ref().map(|tx| tx.lock());
        if let (Some(cfg), Some(guard)) = (e2e_cfg, tx_guard.as_mut()) {
            guard.prepare_request(token.0.handle, service, cfg, method, is_ff, payload)
        } else {
            Ok((None, payload, None))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_method_centralized(
        &self,
        token: &ServiceToken,
        service: ServiceId,
        method: u16,
        payload: Payload,
        timeout: Duration,
        context: u64,
        completion: MethodCompletion,
    ) -> Result<RequestId, Error> {
        if self.inner.control_offline() {
            return Err(err(ErrorCode::Disconnected, "daemon control disconnected"));
        }
        self.token(token)?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| err(ErrorCode::InvalidMessage, "deadline too large"))?;
        let timeout_ms = u64::try_from(timeout.as_millis())
            .map_err(|_| err(ErrorCode::InvalidMessage, "deadline too large"))?;
        let _book = self.inner.book.lock();
        if !token.0.alive.load(Ordering::Acquire) {
            return Err(err(ErrorCode::StaleHandle, "service token was released"));
        }
        let accepted_work = token.0.callbacks.acquire();
        let pool = self.inner.pools.results.clone();
        let reservation = pool.reserve(256)?;
        let (wire_prefix, protected_payload, reply_check) =
            self.prepare_centralized_request_e2e(token, service, method, payload)?;
        let timeout_check = reply_check.clone();
        let timeout_inner = self.inner.clone();
        let on_timeout = timeout_check.map(|check| -> Box<dyn FnOnce() -> E2eStatus + Send> {
            Box::new(move || timeout_inner.e2e.lock().record_reply_timeout(&check))
        });
        let verify_inner = self.inner.clone();
        let client = self.inner.client();
        let report_client = client.clone();
        let session = client.session();
        client.submit_method(
            Command::CallWithToken {
                handle: token.0.handle,
                method,
                payload: protected_payload,
                timeout_ms,
                wire_prefix,
            },
            deadline,
            on_timeout,
            Box::new(move |request_id, result| {
                let (result, response_reservation, limit) = pool.charge_result_bytes(result);
                if let Some(limit) = limit {
                    report_client.inner.report_rejection(
                        limit.kind,
                        limit.cause,
                        format_args!(
                            "stage=commit_result_bytes operation={request_id} used={} limit={} requested={}",
                            limit.used, limit.limit, limit.requested
                        ),
                    );
                } else if response_reservation.is_some() {
                    report_client.inner.maybe_recover(
                        ResourceKind::CallbackResultBytes,
                        ResourceCause::BytesExhausted,
                    );
                }
                let (e2e, outcome) =
                    decode_centralized_reply(&verify_inner, service, reply_check.as_ref(), result);
                log_call_outcome(session, request_id, service, method, &outcome);
                completion.deliver(
                    MethodResult {
                        e2e,
                        request_id,
                        context,
                        outcome,
                    },
                    &pool,
                    reservation,
                    response_reservation,
                    accepted_work,
                );
            }),
        )
    }

    pub fn cancel(&self, request: RequestId) -> Result<(), Error> {
        if request & super::super::methods::DIRECT_OP_BIT != 0 {
            return self.inner.direct.cancel(request);
        }
        let client = self.inner.client();
        if !client.method_pending(request) {
            return Err(err(ErrorCode::StaleHandle, "request is not pending"));
        }
        client.submit(Command::Cancel {
            operation: request,
            deadline_elapsed: false,
        })?;
        Ok(())
    }

    /// Atomically register event/state callbacks and enqueue a token-scoped subscription.
    /// This does not wait for SD acknowledgement and is safe in an Available callback.
    pub fn subscribe(
        &self,
        token: &ServiceToken,
        event: u16,
        on_event: impl Fn(EventNotification) + Send + Sync + 'static,
        on_state: impl Fn(SubscriptionStatus) + Send + Sync + 'static,
    ) -> Result<Subscription, Error> {
        self.submit_subscription(token, event, on_event, on_state)
            .inspect_err(|e| {
                let svc = token.service();
                self.inner.client().inner.warn(
                    "sdk.subscription",
                    format_args!(
                        "stage=local_admission svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x} token={} error={:?} reason={}",
                        svc.service_id,
                        svc.instance_id,
                        svc.major,
                        token.0.handle,
                        e.code,
                        local_cause(e)
                    ),
                );
            })
    }

    fn submit_subscription(
        &self,
        token: &ServiceToken,
        event: u16,
        on_event: impl Fn(EventNotification) + Send + Sync + 'static,
        on_state: impl Fn(SubscriptionStatus) + Send + Sync + 'static,
    ) -> Result<Subscription, Error> {
        let (state_tx, state) =
            tokio::sync::watch::channel(SubscriptionStatus::State(SubscriptionState::PendingAck));
        let on_state = move |status: SubscriptionStatus| {
            state_tx.send_replace(status.clone());
            on_state(status);
        };
        validate_event_id(event)?;
        let interface = self.token(token)?;
        if self.inner.control_offline() {
            return Err(err(ErrorCode::Disconnected, "daemon control offline"));
        }
        if !interface.events.iter().any(|e| e.id == event) {
            return Err(err(ErrorCode::InvalidConfig, "event not declared"));
        }
        static CREATIONS: AtomicU64 = AtomicU64::new(1);
        let creation = CREATIONS.fetch_add(1, Ordering::Relaxed);
        let owner = token.0.local_id;
        let daemon_token = token.0.handle;
        // Start subscription workers on first subscription before registering or contacting the daemon.
        self.inner.pools.start_subscriptions()?;
        let state_handler: SubscriptionHandler = Arc::new(on_state);
        let creation_work = {
            let mut book = self.inner.book.lock();
            if !token.0.alive.load(Ordering::Acquire) {
                return Err(err(ErrorCode::StaleHandle, "service token was released"));
            }
            if book.events.contains_key(&(owner, event))
                || book.event_subscriptions.contains_key(&(owner, event))
            {
                return Err(err(
                    ErrorCode::Conflict,
                    "event already registered or subscribed",
                ));
            }
            book.events.insert((owner, event), Arc::new(on_event));
            book.subscription_handlers
                .insert((owner, event), state_handler.clone());
            book.event_subscriptions.insert((owner, event), 0);
            book.subscription_creations.insert((owner, event), creation);
            token.0.callbacks.acquire()
        };
        let client = self.inner.client();
        let operation = match client.submit(Command::SubscribeWithToken {
            handle: daemon_token,
            events: vec![event],
        }) {
            Ok(op) => op,
            Err(e) => {
                let mut book = self.inner.book.lock();
                book.events.remove(&(owner, event));
                book.subscription_handlers.remove(&(owner, event));
                book.event_subscriptions.remove(&(owner, event));
                book.subscription_creations.remove(&(owner, event));
                return Err(e);
            }
        };
        let weak = Arc::downgrade(&self.inner);
        let subscription_token = token.clone();
        let token = token.clone();
        let timeout = self.inner.control_timeout;
        self.inner.pools.io.handle()?.spawn(async move {
            let _creation_work = creation_work;
            let result = resource_result(operation, client.clone(), timeout).await;
            let Some(inner) = weak.upgrade() else {
                if let Ok(Reply::Handle { handle }) = result {
                    cleanup_handle(&client, handle);
                }
                return;
            };
            finish_subscription_creation(
                &inner,
                &client,
                &token,
                owner,
                event,
                creation,
                daemon_token,
                state_handler,
                result,
            );
        });
        Ok(Subscription {
            state,
            token: subscription_token,
            io: self.inner.pools.io.clone(),
        })
    }

    fn remove_subscription(&self, token: &ServiceToken, event: u16, handle: u64) {
        let mut book = self.inner.book.lock();
        book.event_subscriptions.remove(&(token.0.local_id, event));
        book.subscription_creations
            .remove(&(token.0.local_id, event));
        if book
            .subscription_handlers
            .remove(&(token.0.local_id, event))
            .is_some()
        {
            book.events.remove(&(token.0.local_id, event));
        }
        book.subscription_reported.remove(&handle);
        book.subscriptions.remove(&handle);
        book.early_notifications.remove(&handle);
        book.retired_subscriptions.push_back(handle);
        if book.retired_subscriptions.len() > RETIRED_SUBSCRIPTIONS {
            book.retired_subscriptions.pop_front();
        }
        drop(book);
        self.inner.e2e.lock().release_subscription(handle);
        if handle != 0 {
            self.inner.direct.revoke_subscription_grants(handle);
            cleanup_handle(&self.inner.client(), handle);
        }
    }

    pub fn unsubscribe(&self, token: &ServiceToken, event: u16) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        validate_event_id(event)?;
        self.token(token)?;
        let handle = self
            .inner
            .book
            .lock()
            .event_subscriptions
            .get(&(token.0.local_id, event))
            .copied()
            .ok_or_else(|| err(ErrorCode::StaleHandle, "event is not subscribed"))?;
        self.remove_subscription(token, event, handle);
        Ok(())
    }
}

fn decode_centralized_reply(
    verify_inner: &Arc<Inner>,
    service: ServiceId,
    reply_check: Option<&e2e::PendingReplyCheck>,
    result: Result<Reply, Error>,
) -> (Option<E2eStatus>, RequestOutcome) {
    let mut e2e = None;
    let outcome = match result {
        Ok(Reply::Response {
            message_type,
            return_code,
            payload,
            wire_prefix,
        }) => match someipx_protocol::call::validate_reply_header(message_type, return_code) {
            Ok(reply_kind) => {
                let payload = if let Some(check) = reply_check {
                    let (body, status) = e2e::verify_reply(
                        &verify_inner.e2e,
                        check,
                        service,
                        message_type,
                        return_code,
                        wire_prefix,
                        payload,
                    );
                    e2e = Some(status);
                    body
                } else {
                    payload
                };
                RequestOutcome::Response(MethodResponse {
                    kind: match reply_kind {
                        someipx_protocol::call::ReplyKind::Response => ResponseKind::Response,
                        someipx_protocol::call::ReplyKind::Error => ResponseKind::Error,
                    },
                    return_code: ReturnCode::from(return_code),
                    payload,
                })
            }
            Err(_) => RequestOutcome::Failed(err(ErrorCode::InvalidMessage, "invalid reply type")),
        },
        Ok(Reply::Accepted) => RequestOutcome::Sent,
        Err(e) => {
            if e.code == ErrorCode::Timeout {
                e2e = e.e2e;
            }
            RequestOutcome::Failed(e)
        }
        _ => RequestOutcome::Failed(err(ErrorCode::InvalidMessage, "unexpected call result")),
    };
    (e2e, outcome)
}

fn log_call_outcome(
    session: someipx_ipc::Session,
    request_id: u64,
    service: ServiceId,
    method: u16,
    outcome: &RequestOutcome,
) {
    static CALL_RESULT_RATE: someipx_observability::KeyedRateLimiter<2> =
        someipx_observability::KeyedRateLimiter::data_path();
    match outcome {
        RequestOutcome::Failed(e) => {
            if let Some(suppressed) = CALL_RESULT_RATE.check(0) {
                app_log::warn(
                    "sdk.call",
                    format_args!(
                        "boot={} session={} operation={request_id} svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} stage=result error={:?} reason={}{}",
                        session.boot,
                        session.id,
                        service.service_id,
                        service.instance_id,
                        service.major,
                        e.code,
                        local_cause(e),
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }
        RequestOutcome::Response(r) if r.wire_return_code() != 0 => {
            if let Some(suppressed) = CALL_RESULT_RATE.check(1) {
                app_log::warn(
                    "sdk.call",
                    format_args!(
                        "boot={} session={} operation={request_id} svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} stage=response rc=0x{:02x}{}",
                        session.boot,
                        session.id,
                        service.service_id,
                        service.instance_id,
                        service.major,
                        r.wire_return_code(),
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_subscription_creation(
    inner: &Arc<Inner>,
    client: &Arc<Client>,
    token: &ServiceToken,
    owner: u64,
    event: u16,
    creation: u64,
    daemon_token: u64,
    state_handler: SubscriptionHandler,
    result: Result<Reply, Error>,
) {
    match result {
        Ok(Reply::Handle { handle }) => {
            let mut book = inner.book.lock();
            if !token.0.alive.load(Ordering::Acquire)
                || book.event_subscriptions.get(&(owner, event)) != Some(&0)
                || book.subscription_creations.get(&(owner, event)) != Some(&creation)
            {
                drop(book);
                cleanup_handle(client, handle);
                return;
            }
            book.subscription_creations.remove(&(owner, event));
            book.retired_subscriptions
                .retain(|&retired| retired != handle);
            book.event_subscriptions.insert((owner, event), handle);
            book.subscriptions
                .entry(handle)
                .or_insert((owner, SubscriptionState::PendingAck))
                .0 = owner;
            let state = book.subscriptions[&handle].1;
            let early = book.early_notifications.remove(&handle).unwrap_or_default();
            inner.queue_subscription_status(book, handle, state);
            for notification in early {
                inner.dispatch(&client.inner, notification);
            }
        }
        result => {
            let error = match result {
                Err(error) => error,
                _ => err(ErrorCode::InvalidMessage, "expected subscription handle"),
            };
            let mut book = inner.book.lock();
            if book.subscription_creations.get(&(owner, event)) != Some(&creation) {
                return;
            }
            book.subscription_creations.remove(&(owner, event));
            let present = book.event_subscriptions.remove(&(owner, event)).is_some();
            book.events.remove(&(owner, event));
            book.subscription_handlers.remove(&(owner, event));
            drop(book);
            if present {
                let svc = token.service();
                client.inner.warn(
                    "sdk.subscription",
                    format_args!(
                        "stage=create svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x} token={daemon_token} error={:?}",
                        svc.service_id, svc.instance_id, svc.major, error.code
                    ),
                );
                inner.deliver_subscription(
                    state_handler,
                    SubscriptionStatus::Failed(error),
                    token.0.callbacks.acquire(),
                );
            }
        }
    }
}
