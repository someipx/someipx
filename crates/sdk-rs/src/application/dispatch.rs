//! Inbound daemon event dispatch, discovery/subscription delivery, and callback admission.
use super::super::{
    Client, Command, Error, ErrorCode, Event, Payload, Reply, ServiceKey, SubscriptionState,
};
use super::{
    ApplicationRequest, AvailabilityHandler, Book, CALLBACK_PAYLOAD_OVERHEAD, CallbackGuard,
    EventHandler, EventNotification, FieldAccessors, Inner, MethodResponse, RETIRED_SUBSCRIPTIONS,
    ResponseSender, ReturnCode, ServiceAvailability, ServiceId, SubscriptionHandler,
    SubscriptionStatus, cleanup_handle, discovery, e2e, err, handlers, key,
};
use someipx_ipc::ResourceCause;
use someipx_ipc::protocol::{message_type, return_code};
use someipx_observability::resource::ResourceKind;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

struct InvocationEvent {
    timing_ns: Option<u64>,
    context: Box<someipx_ipc::RequestContext>,
    token: u64,
    service: ServiceKey,
    method: u16,
    payload: Payload,
    fire_and_forget: bool,
    wire_prefix: Option<[u8; 8]>,
}

enum NotificationLookup {
    Ignore,
    Ready(EventHandler, CallbackGuard, ServiceId),
}

impl Inner {
    pub(super) fn deliver_availability(
        self: &Arc<Self>,
        handler: AvailabilityHandler,
        active: Arc<AtomicBool>,
        value: ServiceAvailability,
    ) {
        match &value {
            ServiceAvailability::Available(t) => {
                let s = t.service();
                self.client().inner.info(
                    "sdk.discovery",
                    format_args!(
                        "available svc=0x{:04x} inst=0x{:04x} major={} handle={}",
                        s.service_id, s.instance_id, s.major, t.0.handle
                    ),
                );
            }
            ServiceAvailability::Unavailable(s) => self.client().inner.info(
                "sdk.discovery",
                format_args!(
                    "unavailable svc=0x{:04x} inst=0x{:04x} major={}",
                    s.service_id, s.instance_id, s.major
                ),
            ),
            ServiceAvailability::Failed(e) => self.client().inner.warn(
                "sdk.discovery",
                format_args!("discovery_failed error={:?}", e.code),
            ),
        }
        let weak = Arc::downgrade(self);
        let pool = &self.pools.discovery;
        match pool.reserve_incoming(512) {
            Ok(reservation) => {
                pool.enqueue(
                    Arc::as_ptr(&handler) as *const () as usize,
                    reservation,
                    move || {
                        if !active.load(Ordering::Acquire) {
                            return;
                        }
                        if !matches!(&value, ServiceAvailability::Failed(_))
                            && weak
                                .upgrade()
                                .is_none_or(|inner| inner.closed.load(Ordering::Acquire))
                        {
                            return;
                        }
                        if let ServiceAvailability::Available(token) = &value
                            && !token.0.alive.load(Ordering::Acquire)
                        {
                            return;
                        }
                        handler(value);
                    },
                );
            }
            Err(_) => {
                // A discovery observer may hold the registry lock here. Claim the
                // disconnect now, retire observers after this frame releases the lock.
                if let Some(finish) =
                    self.begin_loss(1, format_args!("reason=availability_callback_capacity"))
                    && let Ok(handle) = self.pools.io.handle()
                {
                    handle.spawn(async move { finish() });
                }
            }
        }
    }

    pub(super) fn deliver_subscription(
        self: &Arc<Self>,
        handler: SubscriptionHandler,
        value: SubscriptionStatus,
        work: CallbackGuard,
    ) {
        let pool = &self.pools.subscriptions;
        match pool.reserve_incoming(512) {
            Ok(reservation) => {
                pool.enqueue(
                    Arc::as_ptr(&handler) as *const () as usize,
                    reservation,
                    move || {
                        let _work = work;
                        handler(value)
                    },
                );
            }
            Err(_) => self.report_loss(1, format_args!("reason=subscription_callback_capacity")),
        }
    }

    // Bind the handle / update its state and enqueue the callback under the same
    // lock. Otherwise a late registration reply can enqueue PendingAck after Active.
    pub(super) fn queue_subscription_status(
        self: &Arc<Self>,
        mut book: parking_lot::MutexGuard<'_, Book>,
        handle: u64,
        state: SubscriptionState,
    ) {
        let handler = {
            if book.subscription_reported.get(&handle) == Some(&state) {
                return;
            }
            let key = book
                .event_subscriptions
                .iter()
                .find(|(_, h)| **h == handle)
                .map(|(key, _)| *key);
            let handler = key.and_then(|key| {
                book.subscription_handlers.get(&key).cloned().zip(
                    book.tokens
                        .get(&key.0)
                        .map(|token| token.0.callbacks.acquire()),
                )
            });
            if handler.is_some() {
                book.subscription_reported.insert(handle, state);
            }
            handler
        };
        if let Some((handler, work)) = handler {
            let pool = &self.pools.subscriptions;
            let weak = Arc::downgrade(self);
            match pool.reserve_incoming(512) {
                Ok(reservation) => {
                    pool.enqueue(
                        Arc::as_ptr(&handler) as *const () as usize,
                        reservation,
                        move || {
                            let _work = work;
                            let valid = weak.upgrade().is_some_and(|inner| {
                                let book = inner.book.lock();
                                book.event_subscriptions.iter().any(|(key, h)| {
                                    *h == handle
                                        && book
                                            .subscription_handlers
                                            .get(key)
                                            .is_some_and(|current| Arc::ptr_eq(current, &handler))
                                })
                            });
                            if valid {
                                handler(SubscriptionStatus::State(state));
                            }
                        },
                    );
                }
                Err(_) => {
                    drop(book);
                    self.report_loss(
                        1,
                        format_args!("reason=subscription_callback_capacity handle={handle}"),
                    );
                }
            }
        }
    }

    pub(super) fn watch_handle(
        self: &Arc<Self>,
        service: ServiceId,
        serial: u64,
        find: bool,
        result: Result<Reply, Error>,
    ) {
        match result {
            Ok(Reply::Handle { handle }) => {
                let mut book = self.book.lock();
                if let Some(watch) = book
                    .watches
                    .get_mut(&service)
                    .filter(|w| w.serial == serial)
                {
                    if find {
                        watch.find = Some(handle)
                    } else {
                        watch.usage = Some(handle)
                    }
                } else {
                    drop(book);
                    cleanup_handle(&self.client(), handle);
                }
            }
            result => {
                let error = match result {
                    Err(e) => e,
                    _ => err(ErrorCode::InvalidMessage, "expected discovery handle"),
                };
                self.fail_watch(service, serial, error);
            }
        }
    }

    pub(super) fn fail_watch(self: &Arc<Self>, service: ServiceId, serial: u64, error: Error) {
        let watch = {
            let mut book = self.book.lock();
            if book
                .watches
                .get(&service)
                .is_some_and(|w| w.serial == serial)
            {
                book.watches.remove(&service)
            } else {
                None
            }
        };
        if let Some(watch) = watch {
            let client = self.client();
            client.inner.warn(
                "sdk.discovery",
                format_args!(
                    "svc=0x{:04x} inst=0x{:04x} major={} watch={serial} error={:?}",
                    service.service_id, service.instance_id, service.major, error.code
                ),
            );
            if let Some(token) = watch.token {
                self.retire_token(&token);
            }
            for handle in [watch.find, watch.usage].into_iter().flatten() {
                cleanup_handle(&client, handle);
            }
            self.discovery_changed(service, serial, discovery::DiscoveryNotice::Failed(error));
        }
    }

    fn service_changed(self: &Arc<Self>, service: &ServiceKey, minor: Option<u32>) {
        if !self
            .interfaces
            .iter()
            .any(|(id, config)| key(*id, config) == *service)
        {
            return;
        }
        let minor = minor.filter(|minor| {
            self.interfaces
                .get(&self.ident(service))
                .is_some_and(|interface| *minor >= interface.minor)
        });
        let available = minor.is_some();
        let service_id = self.ident(service);
        {
            let tokens: Vec<_> = self
                .book
                .lock()
                .tokens
                .values()
                .filter(|t| {
                    t.0.interface == service_id && minor != Some(t.0.service.minor) && !t.0.watched
                })
                .cloned()
                .collect();
            for token in tokens {
                self.retire_token(&token);
            }
        }

        let notice = {
            let mut book = self.book.lock();
            let Some(watch) = book
                .watches
                .get_mut(&service_id)
                .filter(|w| w.key == *service)
            else {
                return;
            };
            watch.wake = watch.wake.wrapping_add(1);
            let changed = watch.desired != minor;
            if changed {
                watch.revision = watch.revision.wrapping_add(1);
            }
            watch.desired = minor;
            if available {
                if changed || watch.reported != Some(true) {
                    watch.reported = Some(true);
                    Some((
                        watch.serial,
                        discovery::DiscoveryNotice::Available(ServiceId {
                            minor: minor.unwrap(),
                            ..service_id
                        }),
                    ))
                } else {
                    None
                }
            } else if watch.reported != Some(false) {
                watch.reported = Some(false);
                Some((
                    watch.serial,
                    discovery::DiscoveryNotice::Unavailable(service_id),
                ))
            } else {
                None
            }
        };
        if let Some((serial, notice)) = notice {
            self.discovery_changed(service_id, serial, notice);
        }
    }

    pub(in crate::engine) fn dispatch(
        self: &Arc<Self>,
        source: &Arc<super::super::Inner>,
        event: Event,
    ) {
        let client = self.client();
        // Reject stale control/data events delivered by an older daemon session.
        if !Arc::ptr_eq(&client.inner, source) {
            return;
        }
        if matches!(event, Event::Invocation { .. })
            && (self.closed.load(Ordering::Acquire) || client.is_closed())
        {
            return;
        }
        match event {
            #[cfg(unix)]
            Event::DirectAttach { grant, endpoint } => {
                self.direct.attach(self, *grant, endpoint);
            }
            #[cfg(not(unix))]
            Event::DirectAttach { .. } => {}
            Event::DirectDetach {
                key,
                generation,
                reason,
                drain,
            } => {
                self.direct
                    .handle_direct_revoke(key, generation, reason.into(), drain);
            }
            Event::InspectCallback { token } => self.dispatch_inspect_callback(&client, token),
            Event::Service {
                service,
                discovered,
                minor,
                ..
            } => self.service_changed(&service, minor.filter(|_| discovered)),
            Event::Subscription { handle, state } => {
                self.dispatch_subscription_state(&client, handle, state);
            }
            Event::Invocation {
                timing_ns,
                context,
                token,
                service,
                method,
                payload,
                fire_and_forget,
                wire_prefix,
            } => self.dispatch_invocation(
                &client,
                InvocationEvent {
                    timing_ns,
                    context,
                    token,
                    service,
                    method,
                    payload,
                    fire_and_forget,
                    wire_prefix,
                },
            ),
            Event::Notification {
                service,
                event,
                payload,
                subscription,
                wire_prefix,
            } => self.dispatch_notification(service, event, payload, subscription, wire_prefix),
            Event::Gap { dropped } => self.report_loss(dropped, format_args!("reason=receive_gap")),
            Event::Closed { reason } => self.connection_closed(&client, reason.into()),
            _ => {}
        }
    }

    fn dispatch_inspect_callback(&self, client: &Arc<Client>, token: u64) {
        use handlers::ActiveCallback;
        use someipx_ipc::CallbackState;
        let active = self.book.lock().active_callbacks.get(&token).copied();
        let (state, worker_tid) = match active {
            Some(ActiveCallback::Queued) => (CallbackState::Queued, None),
            Some(ActiveCallback::Running(tid)) => (CallbackState::Running, tid),
            Some(ActiveCallback::Deferred) => (CallbackState::Deferred, None),
            None => (CallbackState::NotTracked, None),
        };
        if let Some(tid) = worker_tid {
            client.inner.info(
                "sdk.callback",
                format_args!("trace_id={token} observed={state:?} callback_tid={tid}"),
            );
        } else {
            client.inner.info(
                "sdk.callback",
                format_args!("trace_id={token} observed={state:?}"),
            );
        }
        // A full report queue must not affect a business session.
        let _ = client.submit(Command::CallbackObservation { token, state });
    }

    fn dispatch_subscription_state(
        self: &Arc<Self>,
        client: &Arc<Client>,
        handle: u64,
        state: SubscriptionState,
    ) {
        client.inner.info(
            "sdk.subscription",
            format_args!("handle={handle} state={state:?}"),
        );
        let mut book = self.book.lock();
        if state == SubscriptionState::Closed {
            book.early_notifications.remove(&handle);
            book.retired_subscriptions.push_back(handle);
            if book.retired_subscriptions.len() > RETIRED_SUBSCRIPTIONS {
                book.retired_subscriptions.pop_front();
            }
            if let Some(value) = book.subscriptions.get_mut(&handle) {
                value.1 = state;
            }
        } else {
            book.subscriptions.entry(handle).or_insert((0, state)).1 = state;
        }
        self.queue_subscription_status(book, handle, state);
        self.changed.notify_all();
    }

    fn verify_invocation_e2e(
        &self,
        client: &Arc<Client>,
        service_id: ServiceId,
        inv: &InvocationEvent,
        payload: Payload,
    ) -> Option<(
        Payload,
        Option<super::E2eStatus>,
        Option<Box<e2e::ReplyProtection>>,
    )> {
        let Some(cfg) = self.e2e_configs.get(&(service_id, inv.method)) else {
            return Some((payload, None, None));
        };
        let origin = e2e::origin_key(&inv.context.origin);
        match e2e::verify_request(
            &self.e2e,
            service_id,
            cfg,
            inv.method,
            inv.fire_and_forget,
            origin,
            inv.wire_prefix,
            payload,
        ) {
            e2e::ServerRxOutcome::Drop => None,
            e2e::ServerRxOutcome::Reject {
                message_type,
                return_code,
                wire_prefix,
                payload,
            } => {
                if !inv.fire_and_forget
                    && let Err(e) = client.submit(Command::Reply {
                        confirm: false,
                        sdk_failure: None,
                        timing: None,
                        token: inv.token,
                        message_type,
                        return_code,
                        payload,
                        wire_prefix,
                    })
                {
                    client.inner.warn(
                        "sdk.reply",
                        format_args!(
                            "stage=e2e_reject_reply trace_id={} error={:?} action=disconnect",
                            inv.token, e.code
                        ),
                    );
                    client.inner.fail();
                }
                None
            }
            e2e::ServerRxOutcome::Deliver {
                payload,
                e2e,
                reply_ctx,
            } => Some((payload, e2e, reply_ctx)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_field_getter(
        &self,
        client: &Arc<Client>,
        service_id: ServiceId,
        accessors: FieldAccessors,
        token: u64,
        fire_and_forget: bool,
        payload: &Payload,
        reply_protection: Option<&e2e::ReplyProtection>,
    ) {
        let (mt, rc, reply_prefix, reply_payload) = if !payload.is_empty() {
            if let Some(rp) = reply_protection {
                let p = rp.reject_code(return_code::MALFORMED_MESSAGE);
                (p.message_type, p.return_code, p.wire_prefix, p.payload)
            } else {
                (
                    message_type::ERROR,
                    return_code::MALFORMED_MESSAGE,
                    None,
                    Payload::new(),
                )
            }
        } else if let Some(val) = self.e2e.lock().get_field_value(service_id, accessors) {
            let resp = MethodResponse::response(ReturnCode::Ok, val);
            if let Some(rp) = reply_protection {
                let p = rp.protect(resp);
                (p.message_type, p.return_code, p.wire_prefix, p.payload)
            } else {
                (message_type::RESPONSE, return_code::OK, None, resp.payload)
            }
        } else if let Some(rp) = reply_protection {
            let p = rp.reject_code(return_code::NOT_READY);
            (p.message_type, p.return_code, p.wire_prefix, p.payload)
        } else {
            (
                message_type::ERROR,
                return_code::NOT_READY,
                None,
                Payload::new(),
            )
        };
        if !fire_and_forget
            && let Err(e) = client.submit(Command::Reply {
                confirm: false,
                sdk_failure: None,
                timing: None,
                token,
                message_type: mt,
                return_code: rc,
                payload: reply_payload,
                wire_prefix: reply_prefix,
            })
        {
            client.inner.warn(
                "sdk.reply",
                format_args!(
                    "stage=e2e_getter_reply trace_id={token} error={:?} action=disconnect",
                    e.code
                ),
            );
            client.inner.fail();
        }
    }

    fn dispatch_invocation(self: &Arc<Self>, client: &Arc<Client>, inv: InvocationEvent) {
        // The data reader only admits work. User code runs on the
        // bounded business lane even when the callback could reply inline.
        let service_id = self.ident(&inv.service);
        let (getter_accessors, setter_info) = {
            let book = self.book.lock();
            (
                book.field_getters.get(&(service_id, inv.method)).copied(),
                book.field_setters.get(&(service_id, inv.method)).copied(),
            )
        };
        // Verify E2E inside the provider SDK before invoking any handler
        // or reading the local E2E Field cache. Skip locking on non-E2E methods.
        let payload = inv.payload.clone();
        let Some((payload, e2e, mut reply_protection)) =
            self.verify_invocation_e2e(client, service_id, &inv, payload)
        else {
            return;
        };
        // E2E Field Getter: reply directly from the provider SDK's pure
        // business cache without requiring any user callback.
        if let Some(accessors) = getter_accessors {
            self.dispatch_field_getter(
                client,
                service_id,
                accessors,
                inv.token,
                inv.fire_and_forget,
                &payload,
                reply_protection.as_deref(),
            );
            return;
        }
        let field_commit = setter_info.map(
            |(accessors, registration_id, binding_id, field_handle, notifier)| {
                let is_e2e_field = [accessors.getter, accessors.setter, accessors.notifier]
                    .into_iter()
                    .flatten()
                    .any(|id| self.e2e_configs.contains_key(&(service_id, id)));
                Box::new(e2e::FieldReplyInfo {
                    service: service_id,
                    accessors,
                    registration_id,
                    binding_id,
                    handle: field_handle,
                    notifier,
                    notifier_e2e: notifier
                        .and_then(|n| self.e2e_configs.get(&(service_id, n)).cloned()),
                    is_e2e_field,
                })
            },
        );
        if let (Some(rp), Some(info)) = (&mut reply_protection, &field_commit) {
            rp.field = Some((**info).clone());
        }
        self.admit_or_reject_invocation(
            client,
            service_id,
            inv,
            payload,
            e2e,
            reply_protection,
            field_commit,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_or_reject_invocation(
        self: &Arc<Self>,
        client: &Arc<Client>,
        service_id: ServiceId,
        inv: InvocationEvent,
        payload: Payload,
        e2e: Option<super::E2eStatus>,
        reply_protection: Option<Box<e2e::ReplyProtection>>,
        field_commit: Option<Box<e2e::FieldReplyInfo>>,
    ) {
        let pool = &self.pools.business;
        let mut book = self.book.lock();
        let handler = book
            .requests
            .get(&(service_id, inv.method))
            .map(|(_, handler)| handler.clone());
        // A request admitted under one Offer belongs to that Offer only.
        let offer_generation = book.admitted_offer_generation(service_id);
        let not_offered = offer_generation.is_none();
        let handler_missing = handler.is_none() || not_offered;
        let admitted = handler
            .zip(offer_generation)
            .and_then(
                |(handler, offer_generation)| match pool.reserve_invocation(payload.len()) {
                    Ok((reservation, budget)) => {
                        client.inner.maybe_recover(
                            ResourceKind::CallbackIncomingSlots,
                            ResourceCause::ItemsExhausted,
                        );
                        client.inner.maybe_recover(
                            ResourceKind::CallbackIncomingBytes,
                            ResourceCause::BytesExhausted,
                        );
                        let observation = (!inv.fire_and_forget).then(|| {
                            book.active_callbacks
                                .insert(inv.token, handlers::ActiveCallback::Queued);
                            handlers::CallbackObservation {
                                owner: Arc::downgrade(self),
                                token: inv.token,
                            }
                        });
                        Some((handler, offer_generation, reservation, budget, observation))
                    }
                    Err(limit) => {
                        client.inner.report_rejection(
                            limit.kind,
                            limit.cause,
                            format_args!(
                                "stage=admit_callback operation={} used={} limit={} requested={}",
                                inv.token, limit.used, limit.limit, limit.requested
                            ),
                        );
                        None
                    }
                },
            );
        drop(book);
        if let Some((handler, offer_generation, reservation, budget, observation)) = admitted {
            let reply_client = client.clone();
            let control_timeout = self.control_timeout;
            let owner = Arc::downgrade(self);
            let e2e_owner = owner.clone();
            let method = inv.method;
            let token = inv.token;
            let fire_and_forget = inv.fire_and_forget;
            let timing_ns = inv.timing_ns;
            let context = inv.context;
            pool.enqueue(
                Arc::as_ptr(&handler) as *const () as usize,
                reservation,
                move || {
                    let response = ResponseSender {
                        reply_protection,
                        field_commit,
                        e2e_owner: Some(e2e_owner),
                        observation,
                        timing: None,
                        control_timeout,
                        target: (!fire_and_forget).then_some(handlers::ReplyTarget::Centralized {
                            client: reply_client,
                            token,
                        }),
                        _handler: Some(handler.clone()),
                        _budget: Some(budget),
                    };
                    // StopOffer, re-Offer or handler replacement while this
                    // request waited in the queue closes its business entry.
                    // The daemon has already failed the call; the late error
                    // reply is only a local cleanup and cannot complete it twice.
                    let admitted = owner.upgrade().is_some_and(|inner| {
                        inner.book.lock().request_still_admitted(
                            service_id,
                            method,
                            offer_generation,
                            &handler,
                        )
                    });
                    if !admitted {
                        response.reject_not_ready();
                        return;
                    }
                    let mut response = response;
                    if let Some(o) = &response.observation {
                        o.set(handlers::ActiveCallback::running());
                    }
                    response.timing = timing_ns.map(|sdk_received| someipx_ipc::ReplyTiming {
                        sdk_received,
                        callback_started: someipx_ipc::monotonic_ns(),
                        ..Default::default()
                    });
                    handler(
                        ApplicationRequest {
                            e2e,
                            response: None,
                            context: *context,
                            service: service_id,
                            method,
                            payload,
                        },
                        response,
                    );
                },
            );
        } else {
            self.reject_unadmitted_invocation(client, &inv, not_offered, handler_missing);
        }
    }

    fn reject_unadmitted_invocation(
        self: &Arc<Self>,
        client: &Arc<Client>,
        inv: &InvocationEvent,
        not_offered: bool,
        handler_missing: bool,
    ) {
        if !inv.fire_and_forget {
            if let Err(e) = client.submit(Command::Reply {
                confirm: true,
                sdk_failure: Some(if handler_missing {
                    someipx_ipc::SdkReplyFailure::HandlerMissing
                } else {
                    someipx_ipc::SdkReplyFailure::CallbackCapacity
                }),
                timing: None,
                token: inv.token,
                message_type: message_type::ERROR,
                // PRS_SOMEIP_00191: callback admission failure is not ready;
                // E_TIMEOUT is an internal code, never a wire response.
                return_code: return_code::NOT_READY,
                payload: Payload::new(),
                wire_prefix: None,
            }) {
                client.inner.warn(
                    "sdk.reply",
                    format_args!(
                        "stage=admission_reject_reply trace_id={} error={:?} action=disconnect",
                        inv.token, e.code
                    ),
                );
                client.inner.fail();
            }
        } else {
            let reason = if not_offered {
                "service_not_offered"
            } else if handler_missing {
                "handler_missing"
            } else {
                "ff_callback_capacity"
            };
            self.report_loss(
                1,
                format_args!(
                    "reason={reason} domain={} svc=0x{:04x} inst=0x{:04x} major={} method=0x{:04x} trace_id={}",
                    inv.service.domain,
                    inv.service.service_id,
                    inv.service.instance_id,
                    inv.service.major,
                    inv.method,
                    inv.token
                ),
            );
        }
    }

    fn lookup_or_buffer_notification(
        self: &Arc<Self>,
        service: ServiceKey,
        event: u16,
        payload: &Payload,
        subscription: Option<u64>,
        wire_prefix: Option<[u8; 8]>,
    ) -> NotificationLookup {
        let mut book = self.book.lock();
        if subscription.is_some_and(|h| book.retired_subscriptions.contains(&h)) {
            return NotificationLookup::Ignore;
        }
        if let Some(handle) = subscription
            && book
                .subscriptions
                .get(&handle)
                .is_none_or(|(owner, _)| *owner == 0)
        {
            if book
                .early_notifications
                .values()
                .map(Vec::len)
                .sum::<usize>()
                >= 8
            {
                drop(book);
                self.report_loss(
                    1,
                    format_args!(
                        "reason=early_notification_limit subscription={handle} domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x}",
                        service.domain, service.service_id, service.instance_id, service.major
                    ),
                );
                return NotificationLookup::Ignore;
            }
            book.early_notifications
                .entry(handle)
                .or_default()
                .push(Event::Notification {
                    service,
                    event,
                    payload: payload.clone(),
                    subscription,
                    wire_prefix,
                });
            return NotificationLookup::Ignore;
        }
        match subscription
            .and_then(|h| book.subscriptions.get(&h))
            .and_then(|(owner, _)| {
                book.events.get(&(*owner, event)).cloned().zip(
                    book.tokens
                        .get(owner)
                        .map(|t| (t.0.callbacks.acquire(), t.service())),
                )
            }) {
            Some((handler, (work, service_id))) => {
                NotificationLookup::Ready(handler, work, service_id)
            }
            None => NotificationLookup::Ignore,
        }
    }

    fn dispatch_notification(
        self: &Arc<Self>,
        service: ServiceKey,
        event: u16,
        payload: Payload,
        subscription: Option<u64>,
        wire_prefix: Option<[u8; 8]>,
    ) {
        let NotificationLookup::Ready(handler, work, service_id) = self
            .lookup_or_buffer_notification(
                service.clone(),
                event,
                &payload,
                subscription,
                wire_prefix,
            )
        else {
            return;
        };
        let pool = &self.pools.business;
        if let Ok(reservation) =
            pool.reserve_incoming(payload.len() * 2 + CALLBACK_PAYLOAD_OVERHEAD)
        {
            let (payload, e2e) = if let (Some(sub_handle), Some(cfg)) =
                (subscription, self.e2e_configs.get(&(service_id, event)))
            {
                e2e::verify_notification(
                    &self.e2e,
                    sub_handle,
                    service_id,
                    cfg,
                    event,
                    wire_prefix,
                    payload,
                )
            } else {
                (payload, None)
            };
            let weak = Arc::downgrade(self);
            pool.enqueue(
                Arc::as_ptr(&handler) as *const () as usize,
                reservation,
                move || {
                    let _work = work;
                    let valid = weak.upgrade().is_some_and(|inner| {
                        let book = inner.book.lock();
                        subscription
                            .and_then(|h| book.subscriptions.get(&h).map(|(owner, _)| (h, *owner)))
                            .is_some_and(|(h, owner)| {
                                book.tokens
                                    .get(&owner)
                                    .is_some_and(|t| t.0.alive.load(Ordering::Acquire))
                                    && book.event_subscriptions.get(&(owner, event)) == Some(&h)
                            })
                    });
                    if !valid {
                        return;
                    }
                    handler(EventNotification {
                        e2e,
                        service: service_id,
                        event,
                        payload,
                    })
                },
            );
        } else if let Some(sub) = subscription {
            self.report_loss(
                1,
                format_args!(
                    "reason=event_callback_capacity subscription={sub} domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x}",
                    service.domain, service.service_id, service.instance_id, service.major
                ),
            );
        } else {
            self.report_loss(
                1,
                format_args!(
                    "reason=event_callback_capacity domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x}",
                    service.domain, service.service_id, service.instance_id, service.major
                ),
            );
        }
    }
}
