//! Control-plane disconnect handling, reconnect/reconcile loop, token retirement, and data loss.
use super::super::{Client, Command, Error, ErrorCode, Reply, ServiceKey};
use super::{
    Application, ControlState, FieldAccessors, FieldBinding, Inner, OfferBinding,
    RECONNECT_BACKOFF, RETIRED_SUBSCRIPTIONS, ReconnectEnd, ServiceId, ServiceToken,
    SubscriptionStatus, cleanup_handle, err, key, local_cause,
};
use someipx_observability as app_log;
use someipx_protocol::field::FieldRegistrationId;
use someipx_protocol::id::SessionBindingId;
use std::{
    collections::HashMap,
    sync::{Arc, Weak, atomic::Ordering},
};

struct ReconnectSnapshot {
    methods: Vec<(ServiceId, u16)>,
    fields: HashMap<(ServiceId, FieldAccessors), FieldRegistrationId>,
    offers: HashMap<ServiceId, u64>,
}

type RestoredRegistrations = (
    Vec<((ServiceId, u16), u64)>,
    Vec<(
        (ServiceId, FieldAccessors),
        FieldRegistrationId,
        SessionBindingId,
        u64,
    )>,
    HashMap<ServiceId, u64>,
);

impl Inner {
    /// Resolve a daemon service key back to the canonical configured `ServiceId`
    /// (recovering the minor the wire key does not carry).
    pub(super) fn ident(&self, key: &ServiceKey) -> ServiceId {
        self.interfaces
            .iter()
            .find(|(id, config)| {
                id.service_id == key.service_id
                    && id.instance_id == key.instance_id
                    && id.major == key.major
                    && config.domain == key.domain
            })
            .map(|(id, _)| *id)
            .unwrap_or(ServiceId {
                service_id: key.service_id,
                instance_id: key.instance_id,
                major: key.major,
                minor: 0,
            })
    }

    pub(super) fn connection_closed(self: &Arc<Self>, failed_client: &Arc<Client>, error: Error) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let transition = self.control_transition.lock();
        if !Arc::ptr_eq(&self.client(), failed_client) {
            return;
        }
        match self.control() {
            ControlState::Offline => {}
            ControlState::Reconciling => {
                // The new session died before its reconnect committed. The
                // reconnect loop sees the state change and tries again.
                failed_client.inner.warn(
                    "sdk.session",
                    format_args!(
                        "state=reconcile_disconnected error={:?} reason={}",
                        error.code,
                        local_cause(&error)
                    ),
                );
                self.set_control(&transition, ControlState::Offline);
                self.direct.on_control_disconnect(&error);
                drop(transition);
                failed_client.inner.fail();
                self.changed.notify_all();
            }
            ControlState::Online => {
                self.set_control(&transition, ControlState::Offline);
                drop(transition);
                self.finish_disconnect(failed_client, error);
                self.spawn_reconnect();
            }
        }
    }

    pub(super) fn finish_disconnect(self: &Arc<Self>, failed_client: &Arc<Client>, error: Error) {
        self.direct.on_control_disconnect(&error);
        failed_client.inner.warn(
            "sdk.session",
            format_args!("state=control_offline error={:?}", error.code),
        );
        let (subscriptions, tokens) = {
            let book = self.book.lock();
            let subscriptions: Vec<_> = book
                .subscription_handlers
                .iter()
                .filter_map(|((owner, _), handler)| {
                    book.tokens
                        .get(owner)
                        .map(|token| (handler.clone(), token.0.callbacks.acquire()))
                })
                .collect();
            (
                subscriptions,
                book.tokens.values().cloned().collect::<Vec<_>>(),
            )
        };
        for token in tokens {
            self.forget_token(&token);
        }
        self.close_discovery(Some(error.clone()));
        let watchers: Vec<_> = self
            .book
            .lock()
            .watches
            .iter()
            .map(|(service, w)| (*service, w.serial))
            .collect();
        for (service, serial) in watchers {
            self.fail_watch(service, serial, error.clone());
        }
        // Clear daemon-boot-specific control handles (retain local registrations)
        // and advance session binding so queued pre-disconnect operations can never
        // match a replacement daemon session even if numeric handles repeat.
        let detached_fields: Vec<(ServiceId, FieldAccessors, FieldRegistrationId)> = {
            let mut book = self.book.lock();
            book.advance_session_binding();
            book.offers.clear();
            book.publications.clear();
            book.fields.clear();
            book.retired_subscriptions.clear();
            book.early_notifications.clear();
            for (_, _, _, handle, _) in book.field_setters.values_mut() {
                *handle = 0;
            }
            book.local_fields
                .iter()
                .map(|(&(svc, acc), &reg_id)| (svc, acc, reg_id))
                .collect()
        };
        // Previous daemon local session IDs and daemon field handles are invalid
        // after disconnect and may be reused after daemon restart.
        {
            let mut e2e = self.e2e.lock();
            e2e.release_local_server_rx();
            for (svc, acc, reg_id) in detached_fields {
                let _ = e2e.detach_field_handle(svc, acc, reg_id);
            }
        }
        failed_client.inner.fail();
        for (handler, work) in subscriptions {
            self.deliver_subscription(handler, SubscriptionStatus::Failed(error.clone()), work);
        }
        self.changed.notify_all();
    }

    fn spawn_reconnect(self: &Arc<Self>) {
        if self.closed.load(Ordering::Acquire) || self.endpoint.as_os_str().is_empty() {
            return;
        }
        let Ok(runtime) = self.pools.io.handle() else {
            return;
        };
        {
            let mut transition = self.control_transition.lock();
            if transition.reconnecting {
                return;
            }
            transition.reconnecting = true;
        }
        let weak = Arc::downgrade(self);
        let shutdown = self.shutdown_tx.subscribe();
        runtime.spawn(async move {
            let ended = Self::reconnect_loop(weak.clone(), shutdown).await;
            // A committed reconnect already handed loop ownership back under
            // the transition lock; a newer loop may own it by now.
            if !ended.committed
                && let Some(inner) = weak.upgrade()
            {
                inner.control_transition.lock().reconnecting = false;
            }
        });
    }

    async fn connect_replacement_client(
        self: &Arc<Self>,
        config: &str,
        attempt: usize,
        delay: std::time::Duration,
    ) -> Option<Arc<Client>> {
        let endpoint = self.endpoint.clone();
        let name = self.name.clone();
        static RECONNECT_LOG_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        if attempt == 1 {
            app_log::info(
                "sdk.session",
                format_args!(
                    "app={name:?} endpoint={endpoint:?} state=reconnecting attempt={attempt} backoff_ms={}",
                    delay.as_millis()
                ),
            );
        } else if let Some(suppressed) = RECONNECT_LOG_RATE.check() {
            app_log::debug(
                "sdk.session",
                format_args!(
                    "app={name:?} endpoint={endpoint:?} state=reconnecting attempt={attempt} backoff_ms={}{}",
                    delay.as_millis(),
                    someipx_observability::Suppressed(suppressed)
                ),
            );
        }
        let connected = tokio::time::timeout(
            self.control_timeout,
            Client::connect_async(&endpoint, &name, config, self.pools.io.clone()),
        )
        .await;
        let new_client = match connected {
            Ok(Ok(c)) => c,
            Ok(Err(_)) => return None,
            Err(_) => {
                if let Some(suppressed) = RECONNECT_LOG_RATE.check() {
                    app_log::warn(
                        "sdk.session",
                        format_args!(
                            "app={name:?} endpoint={endpoint:?} state=reconnect_timeout attempt={attempt}{}",
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                return None;
            }
        };
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let req_tokens = match new_client.submit(Command::RequireServiceTokens) {
            Ok(op) => tokio::time::timeout(self.control_timeout, op).await,
            Err(error) => {
                new_client.inner.warn(
                    "sdk.session",
                    format_args!(
                        "state=reconnect_require_tokens_failed stage=submit error={:?}",
                        error.code
                    ),
                );
                return None;
            }
        };
        if !matches!(req_tokens, Ok(Ok(Reply::Accepted))) {
            let reason = match req_tokens {
                Err(_) => "timeout".to_owned(),
                Ok(Err(e)) => format!("{:?}", e.code),
                Ok(Ok(_)) => "unexpected_reply".to_owned(),
            };
            new_client.inner.warn(
                "sdk.session",
                format_args!("state=reconnect_require_tokens_failed reason={reason}"),
            );
            return None;
        }
        Some(Arc::new(new_client))
    }

    fn snapshot_registrations(&self) -> ReconnectSnapshot {
        let book = self.book.lock();
        let methods = book
            .requests
            .keys()
            .filter(|k| !book.field_setters.contains_key(*k))
            .copied()
            .collect();
        ReconnectSnapshot {
            methods,
            fields: book.local_fields.clone(),
            offers: book.local_offers.clone(),
        }
    }

    async fn restore_registrations(
        &self,
        new_client: &Arc<Client>,
        snapshot: &ReconnectSnapshot,
    ) -> Result<RestoredRegistrations, Error> {
        let mut handles = Vec::new();
        for &(service, method) in &snapshot.methods {
            let cmd = Command::RegisterMethod {
                service: key(service, &self.interfaces[&service]),
                method,
            };
            let Reply::Handle { handle } = new_client.submit(cmd)?.await? else {
                return Err(err(ErrorCode::InvalidMessage, "expected method handle"));
            };
            handles.push(((service, method), handle));
        }
        let mut field_handles = Vec::with_capacity(snapshot.fields.len());
        for (&(service, accessors), &reg_id) in &snapshot.fields {
            let field_id = self.field_index(service, accessors)?;
            let cached = self.e2e.lock().get_field_value(service, accessors);
            let (initial, initial_wire_prefix) =
                self.prepare_field_initial(service, accessors, cached.as_ref())?;
            let cmd = Command::RegisterField {
                service: key(service, &self.interfaces[&service]),
                field: field_id,
                getter: accessors.getter,
                setter: accessors.setter,
                notifier: accessors.notifier,
                initial,
                initial_wire_prefix,
            };
            let Reply::Handle { handle } = new_client.submit(cmd)?.await? else {
                return Err(err(ErrorCode::InvalidMessage, "expected field handle"));
            };
            field_handles.push(((service, accessors), reg_id, handle));
        }
        // Refresh setter handles and rebind tracker daemon handles under a
        // fresh `SessionBindingId` before Provide so an immediate incoming
        // setter invocation on the new session gets the new binding while
        // any pre-disconnect token remains permanently invalidated.
        let mut rebound_fields = Vec::with_capacity(field_handles.len());
        {
            let mut book = self.book.lock();
            let mut e2e = self.e2e.lock();
            for &((service, accessors), reg_id, handle) in &field_handles {
                let Some(binding_id) = e2e.rebind_field_handle(service, accessors, reg_id, handle)
                else {
                    return Err(err(
                        ErrorCode::StaleHandle,
                        "field unregistered during reconnect",
                    ));
                };
                rebound_fields.push(((service, accessors), reg_id, binding_id, handle));
                if let Some(method) = accessors.setter
                    && let Some(entry) = book.field_setters.get_mut(&(service, method))
                    && entry.0 == accessors
                    && entry.1 == reg_id
                {
                    entry.2 = binding_id;
                    entry.3 = handle;
                }
            }
        }
        let mut offered = HashMap::new();
        for &service in snapshot.offers.keys() {
            let cmd = Command::Provide {
                service: key(service, &self.interfaces[&service]),
            };
            let Reply::Handle { handle } = new_client.submit(cmd)?.await? else {
                return Err(err(ErrorCode::InvalidMessage, "expected offer handle"));
            };
            offered.insert(service, handle);
        }
        Ok((handles, rebound_fields, offered))
    }

    fn commit_reconnect(
        &self,
        new_client: &Arc<Client>,
        new_session: someipx_ipc::Session,
        snapshot: &ReconnectSnapshot,
        restored: RestoredRegistrations,
    ) -> bool {
        let (handles, field_handles, offered) = restored;
        let mut transition = self.control_transition.lock();
        let current = !self.closed.load(Ordering::Acquire)
            && Arc::ptr_eq(&self.client(), new_client)
            && self.control() == ControlState::Reconciling
            && !new_client.is_closed();
        let mut book = self.book.lock();
        let field_setter_count = field_handles
            .iter()
            .filter(|((_, accessors), _, _, _)| accessors.setter.is_some())
            .count();
        let current = current
            && book.local_offers == snapshot.offers
            && book.local_fields == snapshot.fields
            && book.requests.len() == handles.len() + field_setter_count
            && handles
                .iter()
                .all(|(k, _)| book.requests.contains_key(k) && !book.field_setters.contains_key(k))
            && field_handles
                .iter()
                .all(|((service, accessors), reg_id, _, _)| {
                    accessors.setter.is_none_or(|method| {
                        book.requests.contains_key(&(*service, method))
                            && book
                                .field_setters
                                .get(&(*service, method))
                                .is_some_and(|(a, r, _, _, _)| a == accessors && r == reg_id)
                    })
                });
        if current {
            let session_binding = book.advance_session_binding();
            for (k, h) in handles {
                book.requests.get_mut(&k).unwrap().0 = h;
            }
            book.fields.clear();
            for ((service, accessors), reg_id, binding_id, h) in field_handles {
                book.fields.insert(
                    (service, accessors),
                    FieldBinding {
                        reg_id,
                        binding_id,
                        handle: h,
                    },
                );
                if let Some(method) = accessors.setter {
                    book.requests.get_mut(&(service, method)).unwrap().0 = h;
                    let entry = book.field_setters.get_mut(&(service, method)).unwrap();
                    entry.2 = binding_id;
                    entry.3 = h;
                }
            }
            book.offers.clear();
            for (service, handle) in offered {
                let offer_period = book.allocate_offer_generation();
                book.offers.insert(
                    service,
                    OfferBinding {
                        handle,
                        session_binding,
                        offer_period,
                    },
                );
            }
            drop(book);
            *self.last_session.lock() = new_session;
            self.set_control(&transition, ControlState::Online);
            transition.reconnecting = false;
        }
        current
    }

    async fn reconnect_loop(
        weak: Weak<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> ReconnectEnd {
        let stopped = ReconnectEnd { committed: false };
        // A receiver created after shutdown already considers that value seen.
        if *shutdown.borrow() {
            return stopped;
        }
        let mut attempt = 0usize;
        loop {
            let delay = RECONNECT_BACKOFF[attempt.min(RECONNECT_BACKOFF.len() - 1)];
            attempt = attempt.saturating_add(1);
            tokio::select! {
                biased;
                _ = shutdown.changed() => return stopped,
                _ = tokio::time::sleep(delay) => {}
            }
            let Some(inner) = weak.upgrade() else {
                return stopped;
            };
            if inner.closed.load(Ordering::Acquire) {
                return stopped;
            }
            let Some(config) = inner.config.lock().clone() else {
                return stopped;
            };
            let Some(new_client) = inner
                .connect_replacement_client(&config, attempt, delay)
                .await
            else {
                if inner.closed.load(Ordering::Acquire) {
                    return stopped;
                }
                continue;
            };
            let new_session = new_client.session();
            let previous_session = *inner.last_session.lock();
            inner.begin_reconnect(new_client.clone());
            if Application::attach_client_loop(&inner, new_client.clone()).is_err() {
                inner.abandon_reconnect(&new_client, "attach failed");
                continue;
            }
            // Re-register against the new daemon. A concurrent stop invalidates
            // the snapshot, so discard this session rather than publish stale handles.
            let snapshot = inner.snapshot_registrations();
            let restored = match tokio::time::timeout(
                inner.control_timeout,
                inner.restore_registrations(&new_client, &snapshot),
            )
            .await
            {
                Ok(Ok(restored)) => restored,
                Ok(Err(error)) => {
                    new_client.inner.warn(
                        "sdk.session",
                        format_args!("state=reconcile_failed error={:?}", error.code),
                    );
                    inner.abandon_reconnect(&new_client, "registration failed");
                    continue;
                }
                Err(_) => {
                    new_client.inner.warn(
                        "sdk.session",
                        format_args!("state=reconcile_failed error=Timeout"),
                    );
                    inner.abandon_reconnect(&new_client, "registration failed");
                    continue;
                }
            };
            if !inner.commit_reconnect(&new_client, new_session, &snapshot, restored) {
                inner.abandon_reconnect(&new_client, "session ended during reconnect");
                if inner.closed.load(Ordering::Acquire) {
                    return stopped;
                }
                continue;
            }
            inner.changed.notify_all();
            new_client.inner.info(
                "sdk.session",
                format_args!(
                    "state=control_reconnected previous_session={}",
                    previous_session.id
                ),
            );
            return ReconnectEnd { committed: true };
        }
    }

    /// End a reconnect attempt that cannot commit. If a racing disconnect has
    /// not already done so, return to Offline and drop grants that only an
    /// online session may keep.
    fn abandon_reconnect(&self, client: &Arc<Client>, reason: &'static str) {
        client.inner.warn(
            "sdk.session",
            format_args!(
                "state=reconnect_abandoned reason={}",
                reason.replace(' ', "_")
            ),
        );
        {
            let transition = self.control_transition.lock();
            if Arc::ptr_eq(&self.client(), client) && self.control() == ControlState::Reconciling {
                self.set_control(&transition, ControlState::Offline);
                self.direct
                    .on_control_disconnect(&err(ErrorCode::Disconnected, reason));
                let mut book = self.book.lock();
                book.advance_session_binding();
                for (_, _, _, handle, _) in book.field_setters.values_mut() {
                    *handle = 0;
                }
                let detached: Vec<_> = book
                    .local_fields
                    .iter()
                    .map(|(&(svc, acc), &reg_id)| (svc, acc, reg_id))
                    .collect();
                drop(book);
                let mut e2e = self.e2e.lock();
                for (svc, acc, reg_id) in detached {
                    let _ = e2e.detach_field_handle(svc, acc, reg_id);
                }
            }
        }
        client.inner.fail();
        self.changed.notify_all();
    }

    pub(super) fn retire_token(&self, token: &ServiceToken) {
        let offline = self.control_offline();
        self.forget_token(token);
        self.direct.revoke_token_grants(token.0.handle);
        if !offline {
            cleanup_handle(&self.client(), token.0.handle);
        }
    }

    pub(super) fn forget_token(&self, token: &ServiceToken) {
        // Admission and invalidation share Book's lock. Callback work belongs to
        // the token, independently of whether its registration still exists.
        let mut book = self.book.lock();
        token.0.alive.store(false, Ordering::Release);
        let owner = token.0.local_id;
        book.tokens.remove(&owner);

        book.results.retain(|(o, _), _| *o != owner);
        book.events.retain(|(o, _), _| *o != owner);
        book.subscription_handlers.retain(|(o, _), _| *o != owner);
        book.subscription_creations.retain(|(o, _), _| *o != owner);
        book.event_subscriptions.retain(|(o, _), _| *o != owner);
        let children: Vec<_> = book
            .subscriptions
            .iter()
            .filter(|(_, (o, _))| *o == owner)
            .map(|(h, _)| *h)
            .collect();
        for handle in &children {
            book.subscriptions.remove(handle);
            book.subscription_reported.remove(handle);
            book.early_notifications.remove(handle);
            book.retired_subscriptions.push_back(*handle);
        }
        while book.retired_subscriptions.len() > RETIRED_SUBSCRIPTIONS {
            book.retired_subscriptions.pop_front();
        }
        drop(book);
        let mut e2e = self.e2e.lock();
        e2e.release_token(token.0.handle);
        for handle in children {
            e2e.release_subscription(handle);
        }
    }

    pub(super) fn report_loss(self: &Arc<Self>, dropped: u64, reason: std::fmt::Arguments<'_>) {
        if let Some(finish) = self.begin_loss(dropped, reason) {
            finish();
        }
    }

    pub(super) fn begin_loss(
        self: &Arc<Self>,
        dropped: u64,
        reason: std::fmt::Arguments<'_>,
    ) -> Option<impl FnOnce() + Send + 'static + use<>> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return None;
        }
        self.shutdown_tx.send_replace(true);
        let client = self.client();
        client.inner.warn(
            "sdk.loss",
            format_args!("action=disconnect dropped={dropped} {reason}"),
        );
        let app = self.clone();
        let handler = self.book.lock().data_loss.clone();
        let reservation = self.loss_reservation.lock().take();
        let diagnostics = self.pools.diagnostics.clone();
        Some(move || {
            app.direct.shutdown_all();
            app.finish_disconnect(
                &client,
                err(
                    ErrorCode::Disconnected,
                    "application disconnected after data loss",
                ),
            );
            // The callback can query the app immediately; it must see the
            // disconnect and its retired tokens, not race the reporting thread.
            if let (Some(handler), Some(reservation)) = (handler, reservation) {
                diagnostics.enqueue(
                    Arc::as_ptr(&handler) as *const () as usize,
                    reservation,
                    move || handler(dropped),
                );
            }
        })
    }
}
