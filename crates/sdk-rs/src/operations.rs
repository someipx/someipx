use super::*;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

type PublishCallback = Box<dyn FnOnce(Result<(), Error>) + Send>;
pub(super) struct PublishInner {
    state: Mutex<PublishState>,
    changed: Condvar,
}
pub(super) struct PublishState {
    result: Option<Result<(), Error>>,
    callback: Option<PublishCallback>,
    waker: Option<std::task::Waker>,
    reservation: Option<CallbackReservation>,
}
/// One accepted publication. Drop discards acknowledgement, not the submission.
pub struct Publish {
    pub(super) completion: Arc<PublishInner>,
    pub(super) results: Arc<Callbacks>,
}
impl Publish {
    pub(super) fn new(reservation: CallbackReservation, results: Arc<Callbacks>) -> Self {
        Self {
            completion: Arc::new(PublishInner {
                state: Mutex::new(PublishState {
                    result: None,
                    callback: None,
                    waker: None,
                    reservation: Some(reservation),
                }),
                changed: Condvar::new(),
            }),
            results,
        }
    }
    pub(super) fn finish(
        completion: Arc<PublishInner>,
        results: &Arc<Callbacks>,
        result: Result<(), Error>,
    ) {
        let (waker, ready_cb) = {
            let mut state = completion.state.lock();
            state.result = Some(result);
            let waker = state.waker.take();
            let ready_cb = if state.callback.is_some() {
                Some((
                    state.result.take().unwrap(),
                    state.callback.take().unwrap(),
                    state.reservation.take().unwrap(),
                ))
            } else {
                None
            };
            (waker, ready_cb)
        };
        completion.changed.notify_all();
        if let Some(waker) = waker {
            waker.wake();
        }
        if let Some((result, callback, reservation)) = ready_cb {
            let retained = completion.clone();
            results.enqueue(Arc::as_ptr(&completion) as usize, reservation, move || {
                let _retained = retained;
                callback(result);
            });
        }
    }
    /// Select callback completion instead of awaiting. Capacity was reserved at submission.
    pub fn on_complete(self, callback: impl FnOnce(Result<(), Error>) + Send + 'static) {
        let mut callback = Some(callback);
        let ready = {
            let mut state = self.completion.state.lock();
            if let Some(result) = state.result.take() {
                Some((result, state.reservation.take().unwrap()))
            } else {
                state.callback = Some(Box::new(callback.take().unwrap()));
                None
            }
        };
        if let Some((result, reservation)) = ready {
            let callback = callback.unwrap();
            let retained = self.completion.clone();
            self.results.enqueue(
                Arc::as_ptr(&self.completion) as usize,
                reservation,
                move || {
                    let _retained = retained;
                    callback(result);
                },
            );
        }
    }
    pub fn wait_blocking(self, timeout: Duration) -> Result<(), Error> {
        let end = Instant::now().checked_add(timeout).ok_or_else(|| {
            err(
                ErrorCode::Timeout,
                "local wait expired; execution may have occurred",
            )
        })?;
        let mut state = self.completion.state.lock();
        loop {
            if let Some(result) = state.result.take() {
                state.reservation.take();
                return result;
            }
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(err(
                    ErrorCode::Timeout,
                    "local wait expired; execution may have occurred",
                ));
            }
            self.completion.changed.wait_for(&mut state, remaining);
        }
    }
}
impl Future for Publish {
    type Output = Result<(), Error>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.completion.state.lock();
        if let Some(result) = state.result.take() {
            state.reservation.take();
            Poll::Ready(result)
        } else {
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl Application {
    pub fn check_call_kind(
        &self,
        token: &ServiceToken,
        method: u16,
        ff: bool,
    ) -> Result<(), Error> {
        self.validate_call_kind(token, method, ff).inspect_err(|e| {
            self.log_call_rejection(token, method, e);
        })
    }
    fn validate_call_kind(&self, token: &ServiceToken, method: u16, ff: bool) -> Result<(), Error> {
        validate_method_id(method)?;
        let interface = self.token(token)?;
        let actual = interface
            .methods
            .iter()
            .find(|m| m.id == method)
            .map(|m| m.fire_and_forget)
            .or_else(|| {
                interface
                    .fields
                    .iter()
                    .any(|f| f.getter == Some(method) || f.setter == Some(method))
                    .then_some(false)
            })
            .ok_or_else(|| err(ErrorCode::InvalidConfig, "method not declared"))?;
        if actual != ff {
            return Err(err(
                ErrorCode::InvalidMessage,
                "use call for RR and post for FF",
            ));
        }
        Ok(())
    }
    pub async fn call(
        &self,
        token: &ServiceToken,
        method: u16,
        payload: Payload,
        timeout: Duration,
    ) -> Result<ReceivedResponse, Error> {
        self.check_call_kind(token, method, false)?;
        let r = self
            .wait_for_method(token, method, payload, timeout)
            .await?;
        match r.outcome {
            RequestOutcome::Response(reply) => Ok(ReceivedResponse {
                kind: reply.kind,
                return_code: reply.return_code,
                payload: reply.payload,
                e2e: r.e2e,
            }),
            RequestOutcome::Failed(e) => Err(e),
            RequestOutcome::Sent => Err(err(
                ErrorCode::InvalidMessage,
                "RR call completed without response",
            )),
        }
    }
    pub async fn post(
        &self,
        token: &ServiceToken,
        method: u16,
        payload: Payload,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.check_call_kind(token, method, true)?;
        if self.inner.control_offline() {
            return Err(err(
                ErrorCode::Disconnected,
                "daemon offline; fire-and-forget post requires control plane",
            ));
        }
        match self
            .wait_for_method(token, method, payload, timeout)
            .await?
            .outcome
        {
            RequestOutcome::Sent => Ok(()),
            RequestOutcome::Failed(e) => Err(e),
            _ => Err(err(
                ErrorCode::InvalidMessage,
                "FF unexpectedly returned response",
            )),
        }
    }
    async fn wait_for_method(
        &self,
        token: &ServiceToken,
        method: u16,
        payload: Payload,
        timeout: Duration,
    ) -> Result<MethodResult, Error> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.submit_method(token, method, payload, timeout, 0, || {
            Ok(MethodCompletion::Awaited(tx))
        })
        .inspect_err(|e| self.log_call_rejection(token, method, e))?;
        rx.await
            .map(|completion| completion.result)
            .map_err(|_| err(ErrorCode::Disconnected, "method completion closed"))
    }

    pub fn publish_event(
        &self,
        service: ServiceId,
        event: u16,
        payload: Payload,
    ) -> Result<Publish, Error> {
        self.submit_event(service, event, payload).inspect_err(|e| {
            self.inner.client().inner.warn(
                "sdk.publish",
                format_args!(
                    "stage=local_admission svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x} error={:?} reason={}",
                    service.service_id,
                    service.instance_id,
                    service.major,
                    e.code,
                    local_cause(e)
                ),
            );
        })
    }
    fn submit_event(
        &self,
        service: ServiceId,
        event: u16,
        payload: Payload,
    ) -> Result<Publish, Error> {
        validate_event_id(event)?;
        let (service, _) = self.interface(service)?;
        // Hold administration from reading the offer through the direct send.
        // A queued publication has priority, even between async task polls.
        let administration = self
            .inner
            .administration
            .try_lock()
            .filter(|_| !self.inner.publications.is_busy());
        let client = self.inner.client();
        let (offer, handle) = {
            let book = self.inner.book.lock();
            let offer = *book
                .offers
                .get(&service)
                .ok_or_else(|| err(ErrorCode::Unavailable, "service is not offered"))?;
            (offer, book.publications.get(&(service, event)).copied())
        };
        let publish = self.reserve_publication()?;
        let log_error = move |app: &Application, e: &Error| {
            app.inner.client().inner.warn(
                "sdk.publish",
                format_args!(
                    "stage=execute svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x} offer={} error={:?} reason={}",
                    service.service_id,
                    service.instance_id,
                    service.major,
                    offer.handle,
                    e.code,
                    local_cause(e)
                ),
            );
        };
        let e2e_cfg = self.inner.e2e_configs.get(&(service, event));
        let tx_stream =
            e2e_cfg.map(|_| super::e2e::prepare_notification_tx(&self.inner.e2e, service, event));
        let direct_eligible = administration.is_some()
            && !client.is_closed()
            && Arc::ptr_eq(&self.inner.client(), &client)
            && handle.is_some();
        let payload_len = payload.len();
        // When not taking the inline direct path, reserve publication queue
        // capacity BEFORE consuming an E2E counter.
        let mut reserved_queue = if direct_eligible {
            None
        } else {
            Some(self.inner.publications.reserve(payload_len)?)
        };
        // Keep E2E CRC protection on the calling thread under the per-stream
        // TX lock, holding it across direct delivery / queue enqueue so
        // concurrent publishers preserve counter order and `pools.io` stays CPU-light.
        let mut tx_guard = tx_stream.as_ref().map(|tx| tx.lock());
        let (wire_prefix, protected) =
            if let (Some(cfg), Some(guard)) = (e2e_cfg, tx_guard.as_mut()) {
                guard.prepare_notification(service, cfg, payload)?
            } else {
                (None, payload)
            };
        if direct_eligible {
            let handle = handle.unwrap();
            match self.publish_direct(service, event, wire_prefix, &protected, handle) {
                // Only a send with no recipients and no failure may fall back to
                // the queued centralized path, reusing the already-protected payload.
                Ok(false) => {
                    reserved_queue = Some(self.inner.publications.reserve(payload_len)?);
                }
                outcome => {
                    drop(tx_guard);
                    drop(administration);
                    let result = outcome.map(|_| ()).inspect_err(|e| log_error(self, e));
                    Publish::finish(
                        publish.completion.clone(),
                        &self.inner.pools.results,
                        result,
                    );
                    return Ok(publish);
                }
            }
        }
        drop(administration);
        let app = self.clone();
        let queued = self.inner.publications.enqueue_reserved(
            &self.inner.pools,
            &self.inner.shutdown_tx,
            reserved_queue.expect("publication queue reservation"),
            publish,
            async move {
                app.publish_in_generation_async(
                    client,
                    service,
                    event,
                    wire_prefix,
                    protected,
                    offer,
                )
                .await
                .inspect_err(|e| log_error(&app, e))
            },
        );
        drop(tx_guard);
        queued
    }
    pub fn publish_field(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
        payload: Payload,
    ) -> Result<Publish, Error> {
        self.submit_field(service, accessors, payload).inspect_err(|e| {
            self.inner.client().inner.warn(
                "sdk.publish",
                format_args!(
                    "stage=local_admission svc=0x{:04x} inst=0x{:04x} major={} error={:?} reason={}",
                    service.service_id,
                    service.instance_id,
                    service.major,
                    e.code,
                    local_cause(e)
                ),
            );
        })
    }
    fn submit_field(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
        payload: Payload,
    ) -> Result<Publish, Error> {
        accessors.validate()?;
        let (service, _) = self.interface(service)?;
        let client = self.inner.client();
        let (field_binding, offer) = {
            let book = self.inner.book.lock();
            let field_binding = book
                .fields
                .active_publish_binding(service, accessors)
                .ok_or_else(|| err(ErrorCode::StaleHandle, "field not registered"))?;
            (field_binding, book.offers.get(&service).copied())
        };
        let publish = self.reserve_publication()?;
        let queue_res = self.inner.publications.reserve(payload.len())?;
        let notifier_e2e = accessors
            .notifier
            .and_then(|n| self.inner.e2e_configs.get(&(service, n)));
        // When no Setter shares this Field's Notifier E2E counter, protect on
        // the calling thread under the per-stream TX lock so `pools.io` stays
        // CPU-light. When a Setter also emits notifications under `field_serial`,
        // validate length eagerly here and protect under `field_serial` at submit
        // so Setter and `publish_field` never invert notifier E2E counters.
        let tx_stream = (accessors.setter.is_none() && notifier_e2e.is_some()).then(|| {
            super::e2e::prepare_notification_tx(
                &self.inner.e2e,
                service,
                accessors.notifier.unwrap(),
            )
        });
        let mut tx_guard = tx_stream.as_ref().map(|tx| tx.lock());
        let pre_protected = if let (Some(cfg), Some(guard)) = (notifier_e2e, tx_guard.as_mut()) {
            Some(guard.prepare_notification(service, cfg, payload.clone())?)
        } else {
            if let Some(cfg) = notifier_e2e {
                cfg.protection
                    .validate_business_length(payload.len())
                    .map_err(|_| {
                        err(
                            ErrorCode::InvalidMessage,
                            "payload outside configured E2E length",
                        )
                    })?;
            }
            None
        };
        let app = self.clone();
        let queued = self.inner.publications.enqueue_reserved(
            &self.inner.pools,
            &self.inner.shutdown_tx,
            queue_res,
            publish,
            async move {
                let administration = app.inner.administration.lock_async().await;
                if client.is_closed() || !Arc::ptr_eq(&app.inner.client(), &client) {
                    app.inner.client().inner.warn(
                        "sdk.publish",
                        format_args!(
                            "stage=execute svc=0x{:04x} inst=0x{:04x} major={} field={} reason=session_disconnected",
                            service.service_id,
                            service.instance_id,
                            service.major,
                            field_binding.handle
                        ),
                    );
                    return Err(err(ErrorCode::StaleHandle, "publication session disconnected"));
                }
                {
                    let book = app.inner.book.lock();
                    if book.offers.get(&service).copied() != offer
                        || book.fields.active_publish_binding(service, accessors)
                            != Some(field_binding)
                    {
                        app.inner.client().inner.warn(
                            "sdk.publish",
                            format_args!(
                                "stage=execute svc=0x{:04x} inst=0x{:04x} major={} field={} reason=registration_changed",
                                service.service_id,
                                service.instance_id,
                                service.major,
                                field_binding.handle
                            ),
                        );
                        return Err(err(ErrorCode::StaleHandle, "publication incarnation changed"));
                    }
                }
                let result: Result<(), Error> = async {
                    let (token, operation) = {
                        // Hold `field_serial` strictly for non-blocking E2E numbering
                        // and FIFO enqueue; never hold it while awaiting daemon ack.
                        let _serial = app.inner.field_serial.lock();
                        let (wire_prefix, protected) = match pre_protected {
                            Some(pair) => pair,
                            None => match accessors
                                .notifier
                                .and_then(|n| app.inner.e2e_configs.get(&(service, n)))
                            {
                                Some(cfg) => super::e2e::prepare_notification(
                                    &app.inner.e2e,
                                    service,
                                    cfg,
                                    accessors.notifier.unwrap(),
                                    payload.clone(),
                                )?,
                                None => (None, payload.clone()),
                            },
                        };
                        let token = app
                            .inner
                            .book
                            .lock()
                            .fields
                            .begin_commit(
                                service,
                                accessors,
                                field_binding.reg_id,
                                field_binding.binding_id,
                                field_binding.handle,
                            )
                            .ok_or_else(|| {
                                err(ErrorCode::StaleHandle, "field registration changed")
                            })?;
                        // Submit strictly on the captured session `client` so a concurrent
                        // reconnect can never transmit this pre-disconnect update to a new daemon.
                        let op = client.submit(Command::UpdateField {
                            handle: field_binding.handle,
                            payload: protected,
                            notify: true,
                            wire_prefix,
                        })?;
                        app.inner.book.lock().fields.record_submitted(token);
                        (token, op)
                    };
                    drop(administration);
                    tokio::time::timeout(app.inner.control_timeout, operation)
                        .await
                        .map_err(|_| {
                            err(
                                ErrorCode::Timeout,
                                "local wait expired; execution may have occurred",
                            )
                        })?
                        .map(|_| ())?;
                    app.inner.book.lock().fields.confirm_value(token, payload);
                    Ok(())
                }
                .await;
                result.inspect_err(|e| {
                    static FIELD_PUB_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::data_path();
                    if let Some(suppressed) = FIELD_PUB_RATE.check() {
                        app.inner.client().inner.warn(
                            "sdk.publish",
                            format_args!(
                                "stage=execute svc=0x{:04x} inst=0x{:04x} major={} field={} error={:?} reason={}{}",
                                service.service_id,
                                service.instance_id,
                                service.major,
                                field_binding.handle,
                                e.code,
                                local_cause(e),
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                })
            },
        );
        drop(tx_guard);
        queued
    }
}

/// State observer for an accepted subscription. Waiting does not resubmit it.
pub struct Subscription {
    pub(super) state: tokio::sync::watch::Receiver<SubscriptionStatus>,
    pub(super) token: ServiceToken,
    pub(super) io: Arc<IoPool>,
}
impl Subscription {
    async fn wait_active_inner(
        mut state: tokio::sync::watch::Receiver<SubscriptionStatus>,
        token: ServiceToken,
        timeout: Duration,
    ) -> Result<(), Error> {
        tokio::time::timeout(timeout, async {
            loop {
                if !token.0.alive.load(Ordering::Acquire) {
                    return Err(err(ErrorCode::StaleHandle, "service token expired"));
                }
                match state.borrow_and_update().clone() {
                    SubscriptionStatus::State(SubscriptionState::Active) => return Ok(()),
                    SubscriptionStatus::State(
                        SubscriptionState::Rejected | SubscriptionState::Closed,
                    ) => {
                        return Err(err(
                            ErrorCode::Unavailable,
                            "subscription closed or rejected",
                        ));
                    }
                    SubscriptionStatus::Failed(e) => return Err(e),
                    _ => {}
                }
                state
                    .changed()
                    .await
                    .map_err(|_| err(ErrorCode::Disconnected, "subscription observer closed"))?;
            }
        })
        .await
        .map_err(|_| err(ErrorCode::Timeout, "subscription deadline elapsed"))?
    }

    pub fn wait_active_blocking(&self, timeout: Duration) -> Result<(), Error> {
        let state = self.state.clone();
        let token = self.token.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.io.handle()?.spawn(async move {
            let _ = tx.send(Self::wait_active_inner(state, token, timeout).await);
        });
        rx.recv_timeout(timeout)
            .map_err(|_| err(ErrorCode::Timeout, "subscription deadline elapsed"))?
    }

    pub async fn wait_active(&self, timeout: Duration) -> Result<(), Error> {
        let state = self.state.clone();
        let token = self.token.clone();
        self.io
            .handle()?
            .spawn(Self::wait_active_inner(state, token, timeout))
            .await
            .map_err(|_| err(ErrorCode::Disconnected, "subscription wait stopped"))?
    }
}
#[cfg(test)]
mod configuration_tests {
    use super::*;
    #[test]
    fn sdk_deadline_is_validated_and_not_sent_to_daemon() {
        let config = Config::from_toml("schema_version=1\n[sdk]\ncontrol_timeout_ms=25\n").unwrap();
        assert_eq!(config.control_timeout, Duration::from_millis(25));
        let doc = ConfigDocument::parse("daemon", &config.into_text()).unwrap();
        assert_eq!(doc.schema_version, 1);
        for option in [
            "control_timeout_ms=0",
            "control_timeout_ms=-1",
            "control_timeout_ms='x'",
            "unknown=1",
        ] {
            assert_eq!(
                Config::from_toml(format!("schema_version=1\n[sdk]\n{option}\n"))
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidConfig
            );
        }
    }
    #[test]
    fn response_kinds_are_independent_of_return_code_and_error_ok_is_rejected() {
        for code in [ReturnCode::Ok, ReturnCode::Reserved(0), ReturnCode::NotOk] {
            let response = MethodResponse::error(code, Payload::new());
            assert_eq!(response.message_type(), 0x81);
            assert_eq!(response.wire_return_code(), u8::from(code));
            assert_eq!(response.validate().is_ok(), code == ReturnCode::NotOk);
            let normal = MethodResponse::response(code, Payload::new());
            assert_eq!(normal.message_type(), 0x80);
            assert!(normal.validate().is_ok());
        }
        for byte in 0..=255 {
            assert_eq!(u8::from(ReturnCode::from(byte)), byte);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_callbacks_run_on_result_workers_before_or_after_completion() {
        let pools = SdkPools::new(WorkerCounts::default(), None).unwrap();
        let caller = std::thread::current().id();
        for late_observer in [false, true] {
            let publication =
                Publish::new(pools.results.reserve(256).unwrap(), pools.results.clone());
            let completion = publication.completion.clone();
            let results = pools.results.clone();
            if late_observer {
                Publish::finish(completion.clone(), &results, Ok(()));
            }
            let (tx, rx) = std::sync::mpsc::channel();
            publication.on_complete(move |result| {
                tx.send((std::thread::current().id(), result)).unwrap();
            });
            if !late_observer {
                Publish::finish(completion, &results, Ok(()));
            }
            let (worker, result) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_ne!(worker, caller);
            assert!(result.is_ok());
            assert!(rx.recv_timeout(Duration::from_millis(20)).is_err());
        }
        pools.shutdown();
    }
}
