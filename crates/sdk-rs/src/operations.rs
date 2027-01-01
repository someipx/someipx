use super::*;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

type Reservation = (
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
);
type PublishCallback = Box<dyn FnOnce(Result<(), Error>) + Send>;
pub(super) struct PublishState {
    result: Option<Result<(), Error>>,
    callback: Option<PublishCallback>,
    waker: Option<std::task::Waker>,
    reservation: Option<Reservation>,
}
/// One accepted publication. Drop discards acknowledgement, not the submission.
pub struct Publish {
    pub(super) completion: Arc<Mutex<PublishState>>,
    pub(super) results: Arc<Callbacks>,
    pub(super) io: Arc<IoPool>,
}
impl Publish {
    pub(super) fn new(reservation: Reservation, results: Arc<Callbacks>, io: Arc<IoPool>) -> Self {
        Self {
            completion: Arc::new(Mutex::new(PublishState {
                result: None,
                callback: None,
                waker: None,
                reservation: Some(reservation),
            })),
            results,
            io,
        }
    }
    pub(super) fn finish(
        completion: Arc<Mutex<PublishState>>,
        results: &Arc<Callbacks>,
        result: Result<(), Error>,
    ) {
        let mut state = completion.lock();
        state.result = Some(result);
        let waker = state.waker.take();
        drop(state);
        Self::deliver(&completion, results);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
    fn deliver(completion: &Arc<Mutex<PublishState>>, results: &Arc<Callbacks>) {
        let mut state = completion.lock();
        if state.result.is_none() || state.callback.is_none() {
            return;
        }
        let result = state.result.take().unwrap();
        let callback = state.callback.take().unwrap();
        let reservation = state.reservation.take().unwrap();
        drop(state);
        let retained = completion.clone();
        results.enqueue(Arc::as_ptr(completion) as usize, reservation, move || {
            let _retained = retained;
            callback(result);
        });
    }
    /// Select callback completion instead of awaiting. Capacity was reserved at submission.
    pub fn on_complete(self, callback: impl FnOnce(Result<(), Error>) + Send + 'static) {
        self.completion.lock().callback = Some(Box::new(callback));
        Self::deliver(&self.completion, &self.results);
    }
    pub fn wait_blocking(self, timeout: Duration) -> Result<(), Error> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.io.handle()?.spawn(async move {
            let _ = tx.send(self.await);
        });
        rx.recv_timeout(timeout).map_err(|_| {
            err(
                ErrorCode::Timeout,
                "local wait expired; execution may have occurred",
            )
        })?
    }
}
impl Future for Publish {
    type Output = Result<(), Error>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.completion.lock();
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
        // A queued publication has priority, even between worker executions.
        let administration = self.inner.administration.try_lock().filter(|_| {
            !self
                .inner
                .pools
                .business
                .serial_busy(Arc::as_ptr(&self.inner) as usize)
        });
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
        let mut pre_protected = None;
        if administration.is_some()
            && !client.is_closed()
            && Arc::ptr_eq(&self.inner.client(), &client)
            && let Some(handle) = handle
        {
            let (wire_prefix, protected) =
                if let Some(cfg) = self.inner.e2e_configs.get(&(service, event)) {
                    super::e2e::prepare_notification(
                        &self.inner.e2e,
                        service,
                        cfg,
                        event,
                        payload.clone(),
                    )?
                } else {
                    (None, payload.clone())
                };
            match self.publish_direct(service, event, wire_prefix, &protected, handle) {
                // Only a send with no recipients and no failure may be queued.
                // Reuse the already-protected payload so we do not skip a counter.
                Ok(false) => pre_protected = Some((wire_prefix, protected)),
                outcome => {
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
        self.queue_publication(publish, payload.len(), move |app| {
            app.publish_in_generation(client, service, event, payload, offer, pre_protected)
                .inspect_err(|e| log_error(app, e))
        })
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
        let book = self.inner.book.lock();
        let field_binding = *book
            .fields
            .get(&(service, accessors))
            .ok_or_else(|| err(ErrorCode::StaleHandle, "field not registered"))?;
        let offer = book.offers.get(&service).copied();
        drop(book);
        let publish = self.reserve_publication()?;
        self.queue_publication(publish, payload.len(), move |app| {
            let _administration = app.inner.administration.lock();
            if client.is_closed() || !Arc::ptr_eq(&app.inner.client(), &client) {
                app.inner.client().inner.warn(
                    "sdk.publish",
                    format_args!(
                        "stage=execute svc=0x{:04x} inst=0x{:04x} major={} field={} reason=session_disconnected",
                        service.service_id, service.instance_id, service.major, field_binding.handle
                    ),
                );
                return Err(err(ErrorCode::StaleHandle, "publication session disconnected"));
            }
            let book = app.inner.book.lock();
            if book.offers.get(&service).copied() != offer
                || book.fields.get(&(service, accessors)) != Some(&field_binding)
            {
                app.inner.client().inner.warn(
                    "sdk.publish",
                    format_args!(
                        "stage=execute svc=0x{:04x} inst=0x{:04x} major={} field={} reason=registration_changed",
                        service.service_id, service.instance_id, service.major, field_binding.handle
                    ),
                );
                return Err(err(ErrorCode::StaleHandle, "publication incarnation changed"));
            }
            drop(book);
            let result = (|| -> Result<(), Error> {
                let (token, operation) = {
                    // Hold `field_serial` strictly for non-blocking E2E numbering
                    // and FIFO enqueue; never hold it while waiting for daemon ack.
                    let _serial = app.inner.field_serial.lock();
                    let (wire_prefix, protected) = if let Some(cfg) = accessors
                        .notifier
                        .and_then(|n| app.inner.e2e_configs.get(&(service, n)))
                    {
                        let notifier = accessors.notifier.unwrap();
                        super::e2e::prepare_notification(
                            &app.inner.e2e,
                            service,
                            cfg,
                            notifier,
                            payload.clone(),
                        )?
                    } else {
                        (None, payload.clone())
                    };
                    let token = app
                        .inner
                        .e2e
                        .lock()
                        .begin_field_commit(
                            service,
                            accessors,
                            field_binding.reg_id,
                            field_binding.binding_id,
                            field_binding.handle,
                        )
                        .ok_or_else(|| err(ErrorCode::StaleHandle, "field registration changed"))?;
                    // Submit strictly on the captured session `client` so a concurrent
                    // reconnect can never transmit this pre-disconnect update to a new daemon.
                    let op = client.submit(Command::UpdateField {
                        handle: field_binding.handle,
                        payload: protected,
                        notify: true,
                        wire_prefix,
                    })?;
                    app.inner.e2e.lock().record_field_submitted(token);
                    (token, op)
                };
                drop(_administration);
                operation.wait(app.inner.control_timeout).map(|_| ())?;
                app.inner.e2e.lock().confirm_field_value(token, payload);
                Ok(())
            })();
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
        })
    }
}

/// State observer for an accepted subscription. Waiting does not resubmit it.
pub struct Subscription {
    pub(super) state: tokio::sync::watch::Receiver<SubscriptionStatus>,
    pub(super) token: ServiceToken,
    pub(super) io: Arc<IoPool>,
}
impl Subscription {
    pub fn wait_active_blocking(&self, timeout: Duration) -> Result<(), Error> {
        let subscription = Self {
            state: self.state.clone(),
            token: self.token.clone(),
            io: self.io.clone(),
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.io.handle()?.spawn(async move {
            let _ = tx.send(subscription.wait_active(timeout).await);
        });
        rx.recv_timeout(timeout)
            .map_err(|_| err(ErrorCode::Timeout, "subscription deadline elapsed"))?
    }

    pub async fn wait_active(&self, timeout: Duration) -> Result<(), Error> {
        let mut state = self.state.clone();
        let token = self.token.clone();
        self.io
            .handle()?
            .spawn(async move {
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
                        state.changed().await.map_err(|_| {
                            err(ErrorCode::Disconnected, "subscription observer closed")
                        })?;
                    }
                })
                .await
                .map_err(|_| err(ErrorCode::Timeout, "subscription deadline elapsed"))?
            })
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
            let publication = Publish::new(
                pools.results.reserve(256).unwrap(),
                pools.results.clone(),
                pools.io.clone(),
            );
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
