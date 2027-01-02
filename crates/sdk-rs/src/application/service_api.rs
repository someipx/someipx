//! Provider-side service registration, offer lifecycle, publications, and fields.
use super::super::{Client, Command, Error, ErrorCode, Payload, ServiceKey, disconnected};
use super::{
    Application, ApplicationRequest, FieldAccessors, FieldBinding, HandlerResult, Inner, Method,
    OfferBinding, Publish, RequestHandler, ServiceId, Setter, cleanup_handle, e2e, err, handlers,
    key, local_cause, validate_method_id,
};
use parking_lot::Mutex;
use someipx_config::ServiceContract;
use std::sync::Arc;

struct UnregisterMethodPlan {
    handler: RequestHandler,
    release: Vec<(u16, u64)>,
    fallbacks: Vec<(u16, RequestHandler)>,
}

impl Application {
    /// Register an exact method or a catch-all over configured ordinary methods.
    /// Exact registrations override Any; Field accessors remain Field-owned.
    pub fn register_request_handler<F, R>(
        &self,
        service: ServiceId,
        method: impl Into<Method>,
        handler: F,
    ) -> Result<(), Error>
    where
        F: Fn(ApplicationRequest) -> R + Send + Sync + 'static,
        R: Into<HandlerResult>,
    {
        let selector = method.into();
        self.register_request_callback(
            service,
            selector,
            Arc::new(move |request, response| {
                handlers::invoke(&handler, request, response);
            }),
        )
        .inspect_err(|e| {
            self.inner.client().inner.warn(
                "sdk.registration",
                format_args!(
                    "action=register svc=0x{:04x} inst=0x{:04x} major={} selector={selector:?} error={:?} reason={}",
                    service.service_id,
                    service.instance_id,
                    service.major,
                    e.code,
                    local_cause(e)
                ),
            )
        })
    }

    fn collect_ordinary_methods(
        interface: &ServiceContract,
        selector: Method,
    ) -> Result<Vec<u16>, Error> {
        let methods: Vec<_> = interface
            .methods
            .iter()
            .filter(|method| {
                !interface
                    .fields
                    .iter()
                    .any(|field| field.getter == Some(method.id) || field.setter == Some(method.id))
            })
            .filter(|method| match selector {
                Method::Exact(id) => method.id == id,
                Method::Any => true,
            })
            .map(|method| method.id)
            .collect();
        if matches!(selector, Method::Exact(_)) && methods.is_empty() {
            return Err(err(ErrorCode::InvalidConfig, "method not declared"));
        }
        Ok(methods)
    }

    fn acquire_method_handles(
        &self,
        client: &Arc<Client>,
        service_key: &ServiceKey,
        missing: &[u16],
    ) -> Result<Vec<(u16, u64)>, Error> {
        let mut acquired = Vec::new();
        for &method in missing {
            match self.handle(Command::RegisterMethod {
                service: service_key.clone(),
                method,
            }) {
                Ok(handle) => acquired.push((method, handle)),
                Err(error) => {
                    for (_, handle) in acquired {
                        if self.release_handle(handle).is_err() {
                            cleanup_handle(client, handle);
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(acquired)
    }

    fn register_request_callback(
        &self,
        service: ServiceId,
        selector: Method,
        handler: RequestHandler,
    ) -> Result<(), Error> {
        if let Method::Exact(method) = selector {
            validate_method_id(method)?;
        }
        if !self.is_connected() {
            return Err(err(ErrorCode::Disconnected, "daemon control offline"));
        }
        let _administration = self.inner.administration.lock();
        let (service, interface) = self.interface(service)?;
        let service_key = key(service, interface);
        let methods = Self::collect_ordinary_methods(interface, selector)?;
        let missing = {
            let book = self.inner.book.lock();
            if book.request_handlers.contains_key(&(service, selector)) {
                return Err(err(
                    ErrorCode::Conflict,
                    "method handler already registered",
                ));
            }
            methods
                .iter()
                .copied()
                .filter(|method| !book.requests.contains_key(&(service, *method)))
                .collect::<Vec<_>>()
        };
        let client = self.inner.client();
        let acquired = self.acquire_method_handles(&client, &service_key, &missing)?;
        let mut book = self.inner.book.lock();
        book.request_handlers
            .insert((service, selector), handler.clone());
        for (method, handle) in acquired {
            book.requests
                .insert((service, method), (handle, handler.clone()));
        }
        for method in methods {
            let selected = book
                .request_handlers
                .get(&(service, Method::Exact(method)))
                .or_else(|| book.request_handlers.get(&(service, Method::Any)))
                .unwrap()
                .clone();
            let route = book.requests.get_mut(&(service, method)).unwrap();
            route.1 = selected;
            client.inner.info(
                "sdk.registration",
                format_args!(
                    "action=registered svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} handle={}",
                    service.service_id, service.instance_id, service.major, route.0
                ),
            );
        }
        Ok(())
    }

    fn plan_method_unregistration(
        &self,
        service: ServiceId,
        selector: Method,
    ) -> Result<UnregisterMethodPlan, Error> {
        let book = self.inner.book.lock();
        let handler = book
            .request_handlers
            .get(&(service, selector))
            .ok_or_else(|| err(ErrorCode::StaleHandle, "handler not registered"))?;
        // Registration and installed routes own references too. Only additional
        // references indicate queued/running callbacks or outstanding senders.
        let owned = 1 + book
            .requests
            .values()
            .filter(|(_, h)| Arc::ptr_eq(h, handler))
            .count();
        if Arc::strong_count(handler) > owned {
            return Err(err(ErrorCode::Conflict, "handler has in-flight callbacks"));
        }
        let handler = handler.clone();
        let affected: Vec<_> = book
            .requests
            .iter()
            .filter(|((s, _), (_, h))| *s == service && Arc::ptr_eq(h, &handler))
            .map(|((_, method), _)| *method)
            .collect();
        let mut release = Vec::new();
        let mut fallbacks = Vec::new();
        for method in &affected {
            let fallback = [Method::Exact(*method), Method::Any]
                .into_iter()
                .filter(|candidate| *candidate != selector)
                .find_map(|candidate| book.request_handlers.get(&(service, candidate)).cloned());
            if let Some(fallback) = fallback {
                fallbacks.push((*method, fallback));
            } else {
                release.push((*method, book.requests[&(service, *method)].0));
            }
        }
        Ok(UnregisterMethodPlan {
            handler,
            release,
            fallbacks,
        })
    }

    fn release_unregistered_methods(
        &self,
        service: ServiceId,
        release: Vec<(u16, u64)>,
    ) -> Result<(), Error> {
        let release_methods: Vec<u16> = release.iter().map(|(m, _)| *m).collect();
        if !release_methods.is_empty() {
            let mut e2e = self.inner.e2e.lock();
            for &m in &release_methods {
                e2e.release_server_member(service, m);
            }
            drop(e2e);
            self.inner
                .direct
                .revoke_provider_methods(service, &release_methods);
        }
        let online = self.is_connected();
        let mut result = Ok(());
        for (method, handle) in release {
            if online {
                match self.release_handle(handle) {
                    Ok(()) => {
                        self.inner.book.lock().requests.remove(&(service, method));
                    }
                    Err(error) if result.is_ok() => result = Err(error),
                    Err(_) => {}
                }
            } else {
                self.inner.book.lock().requests.remove(&(service, method));
            }
        }
        result
    }

    pub fn unregister_request_handler(
        &self,
        service: ServiceId,
        method: impl Into<Method>,
    ) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        let (service, _) = self.interface(service)?;
        let selector = method.into();
        if let Method::Exact(method) = selector {
            validate_method_id(method)?;
        }
        let UnregisterMethodPlan {
            handler,
            release,
            fallbacks,
        } = self.plan_method_unregistration(service, selector)?;
        let result = self.release_unregistered_methods(service, release);
        let mut book = self.inner.book.lock();
        result?;
        // IPC acknowledgement and business callbacks use separate lanes. A new
        // callback may have arrived while Release was waiting; retain the selector
        // until that work finishes rather than free its C context prematurely.
        let owned = 2 + book
            .requests
            .values()
            .filter(|(_, current)| Arc::ptr_eq(current, &handler))
            .count();
        if Arc::strong_count(&handler) > owned {
            return Err(err(ErrorCode::Conflict, "handler has in-flight callbacks"));
        }
        book.request_handlers.remove(&(service, selector));
        self.inner.client().inner.info(
            "sdk.registration",
            format_args!(
                "action=unregistered svc=0x{:04x} inst=0x{:04x} major={} selector={selector:?}",
                service.service_id, service.instance_id, service.major
            ),
        );
        for (method, fallback) in fallbacks {
            if let Some(request) = book.requests.get_mut(&(service, method)) {
                request.1 = fallback;
            }
        }
        Ok(())
    }

    pub fn offer_service(&self, service: ServiceId) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        let (service, interface) = self.interface(service)?;
        let service_key = key(service, interface);
        let pending_generation = {
            let mut book = self.inner.book.lock();
            if book.offers.contains_key(&service) {
                book.open_local_offer(service);
                return Ok(());
            }
            // Open local admission before `Command::Provide`: the daemon advertises
            // the service and may route an inbound `Event::Invoke` on the data lane
            // before `Reply::Handle` returns on the control lane.
            book.begin_pending_offer(service)
        };
        let handle = match self.handle(Command::Provide {
            service: service_key.clone(),
        }) {
            Ok(handle) => handle,
            Err(error) => {
                self.inner
                    .book
                    .lock()
                    .cancel_pending_offer(service, pending_generation);
                return Err(error);
            }
        };
        let mut book = self.inner.book.lock();
        let session_binding = book.current_session_binding();
        let offer_period = book.open_local_offer(service);
        book.offers.insert(
            service,
            OfferBinding {
                handle,
                session_binding,
                offer_period,
            },
        );
        drop(book);
        self.inner.client().inner.info(
            "sdk.service",
            format_args!(
                "action=offer svc=0x{:04x} inst=0x{:04x} major={} handle={handle}",
                service.service_id, service.instance_id, service.major
            ),
        );
        Ok(())
    }

    pub fn stop_offer_service(&self, service: ServiceId) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        let (service, _) = self.interface(service)?;
        let (offer, handles) = {
            let mut book = self.inner.book.lock();
            let is_offered =
                book.local_offers.contains_key(&service) || book.offers.contains_key(&service);
            if !is_offered {
                return Err(err(ErrorCode::StaleHandle, "service is not offered"));
            }
            // Stop local admission immediately before notifying peers or daemon.
            book.local_offers.remove(&service);
            let offer = book.offers.get(&service).map(|b| b.handle);
            let handles: Vec<_> = book
                .publications
                .iter()
                .filter(|((s, _), _)| *s == service)
                .map(|(key, handle)| (*key, *handle))
                .collect();
            (offer, handles)
        };
        self.inner.direct.revoke_provider_service(service);
        self.inner.e2e.lock().release_server_service(service);
        let online = self.is_connected();
        if !online {
            let mut book = self.inner.book.lock();
            book.offers.remove(&service);
            book.publications.retain(|(s, _), _| *s != service);
            drop(book);
            self.inner.client().inner.info(
                "sdk.service",
                format_args!(
                    "action=stop_offer_offline svc=0x{:04x} inst=0x{:04x} major={}",
                    service.service_id, service.instance_id, service.major
                ),
            );
            return Ok(());
        }
        // Commit each acknowledged removal. If any Release fails, retain the
        // daemon offer and remaining publication handles so stopping can be retried.
        for (key, handle) in handles {
            self.release_handle(handle)?;
            self.inner.book.lock().publications.remove(&key);
        }
        if let Some(offer) = offer {
            self.release_handle(offer)?;
        }
        self.inner.book.lock().offers.remove(&service);
        if let Some(offer) = offer {
            self.inner.client().inner.info(
                "sdk.service",
                format_args!(
                    "action=stop_offer svc=0x{:04x} inst=0x{:04x} major={} handle={offer}",
                    service.service_id, service.instance_id, service.major
                ),
            );
        } else {
            self.inner.client().inner.info(
                "sdk.service",
                format_args!(
                    "action=stop_offer svc=0x{:04x} inst=0x{:04x} major={}",
                    service.service_id, service.instance_id, service.major
                ),
            );
        }
        Ok(())
    }

    pub(super) fn reserve_publication(&self) -> Result<Publish, Error> {
        let pools = &self.inner.pools;
        let reservation = pools.results.reserve(256)?;
        Ok(Publish::new(
            reservation,
            pools.results.clone(),
            pools.io.clone(),
        ))
    }

    pub(super) fn queue_publication(
        &self,
        publish: Publish,
        bytes: usize,
        action: impl FnOnce(&Application) -> Result<(), Error> + Send + 'static,
    ) -> Result<Publish, Error> {
        let budget = self.inner.pools.business.reserve_incoming(bytes + 256)?;
        let app = self.clone();
        let results = self.inner.pools.results.clone();
        let completion = publish.completion.clone();
        let outcome = Arc::new(Mutex::new(None));
        let write_outcome = outcome.clone();
        let accepted = self.inner.pools.business.enqueue_with_after(
            Arc::as_ptr(&self.inner) as usize,
            budget,
            move || {
                *write_outcome.lock() = Some(action(&app));
            },
            move || {
                let result = outcome.lock().take().unwrap_or_else(|| {
                    Err(err(ErrorCode::Internal, "publication action panicked"))
                });
                Publish::finish(completion, &results, result);
            },
        );
        if !accepted {
            return Err(disconnected());
        }
        Ok(publish)
    }

    pub(super) fn publish_in_generation(
        &self,
        client: Arc<Client>,
        service: ServiceId,
        event: u16,
        payload: Payload,
        expected: OfferBinding,
        pre_protected: Option<(Option<[u8; 8]>, Payload)>,
    ) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        if client.is_closed() || !Arc::ptr_eq(&self.inner.client(), &client) {
            return Err(err(
                ErrorCode::StaleHandle,
                "publication session disconnected",
            ));
        }
        let (service, interface) = self.interface(service)?;
        let book = self.inner.book.lock();
        if book.offers.get(&service) != Some(&expected) {
            return Err(err(
                ErrorCode::StaleHandle,
                "publication incarnation changed",
            ));
        }
        let existing = book.publications.get(&(service, event)).copied();
        drop(book);
        let handle = if let Some(handle) = existing {
            handle
        } else {
            let handle = self.handle_on(
                &client,
                Command::RegisterEvent {
                    service: key(service, interface),
                    event,
                },
            )?;
            let mut book = self.inner.book.lock();
            if client.is_closed()
                || !Arc::ptr_eq(&self.inner.client(), &client)
                || book.offers.get(&service) != Some(&expected)
            {
                drop(book);
                cleanup_handle(&client, handle);
                return Err(err(
                    ErrorCode::StaleHandle,
                    "publication incarnation changed",
                ));
            }
            book.publications.insert((service, event), handle);
            handle
        };
        let (wire_prefix, protected_payload) = match pre_protected {
            Some(pair) => pair,
            None => match self.inner.e2e_configs.get(&(service, event)) {
                Some(cfg) => {
                    e2e::prepare_notification(&self.inner.e2e, service, cfg, event, payload)?
                }
                None => (None, payload),
            },
        };
        if client.is_closed() || !Arc::ptr_eq(&self.inner.client(), &client) {
            return Err(err(
                ErrorCode::StaleHandle,
                "publication session disconnected",
            ));
        }
        if !self.publish_direct(service, event, wire_prefix, &protected_payload, handle)? {
            client
                .submit(Command::Publish {
                    handle,
                    payload: protected_payload,
                    wire_prefix,
                })?
                .wait(self.inner.control_timeout)?;
        }
        Ok(())
    }

    // Caller holds administration. Only an empty delivery list permits a
    // full daemon publish. Never replay a partially delivered notification.
    pub(super) fn publish_direct(
        &self,
        service: ServiceId,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: &Payload,
        handle: u64,
    ) -> Result<bool, Error> {
        let (delivered, failure) = self.inner.direct.publish_local(
            service,
            event,
            wire_prefix,
            payload,
            self.inner.control_timeout,
        )?;
        if delivered.is_empty() {
            return failure.map_or(Ok(false), Err);
        }
        // Remaining fan-out (remote and non-direct subscribers) is best-effort
        // without a synchronous ACK wait so it never blocks local direct delivery.
        // Daemon rejections are counted and logged on both sides.
        self.inner.client().enqueue(
            Command::PublishRemaining {
                handle,
                payload: payload.clone(),
                delivered,
                wire_prefix,
            },
            None,
        )?;
        failure.map_or(Ok(true), Err)
    }

    pub fn register_field(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
        initial: Option<Payload>,
        setter: Option<Setter>,
    ) -> Result<(), Error> {
        accessors.validate()?;
        let setter = setter.map(|setter| setter.0);
        let _administration = self.inner.administration.lock();
        let (service, interface) = self.interface(service)?;
        let field_id = self.inner.field_index(service, accessors)?;
        if accessors.setter.is_some() != setter.is_some() {
            return Err(err(
                ErrorCode::InvalidConfig,
                "configured setter requires a handler",
            ));
        }
        if self
            .inner
            .book
            .lock()
            .fields
            .contains_key(&(service, accessors))
        {
            return Err(err(ErrorCode::Conflict, "field already registered"));
        }
        let (initial_for_daemon, initial_wire_prefix) =
            self.inner
                .prepare_field_initial(service, accessors, initial.as_ref())?;
        let handle = self.handle(Command::RegisterField {
            service: key(service, interface),
            field: field_id,
            getter: accessors.getter,
            setter: accessors.setter,
            notifier: accessors.notifier,
            initial: initial_for_daemon,
            initial_wire_prefix,
        })?;
        let (reg_id, binding_id) = self
            .inner
            .e2e
            .lock()
            .register_field(service, accessors, handle, initial);
        let mut book = self.inner.book.lock();
        book.fields.insert(
            (service, accessors),
            FieldBinding {
                reg_id,
                binding_id,
                handle,
            },
        );
        book.local_fields.insert((service, accessors), reg_id);
        if let Some(getter) = accessors.getter {
            book.field_getters.insert((service, getter), accessors);
        }
        if let (Some(method), Some(setter)) = (accessors.setter, setter) {
            book.requests.insert((service, method), (handle, setter));
            book.field_setters.insert(
                (service, method),
                (accessors, reg_id, binding_id, handle, accessors.notifier),
            );
        }
        Ok(())
    }

    pub fn unregister_field(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
    ) -> Result<(), Error> {
        accessors.validate()?;
        let _administration = self.inner.administration.lock();
        let (service, _) = self.interface(service)?;
        let (handle, has_local) = {
            let book = self.inner.book.lock();
            let handle = book.fields.get(&(service, accessors)).map(|b| b.handle);
            let has_local = book.local_fields.contains_key(&(service, accessors));
            if handle.is_none() && !has_local {
                return Err(err(ErrorCode::StaleHandle, "field is not registered"));
            }
            if let Some(method) = accessors.setter
                && book
                    .requests
                    .get(&(service, method))
                    .is_some_and(|(_, h)| Arc::strong_count(h) > 1)
            {
                return Err(err(ErrorCode::Conflict, "field setter is busy"));
            }
            (handle, has_local)
        };
        if has_local {
            self.inner.direct.revoke_provider_service(service);
            self.inner.e2e.lock().release_server_service(service);
        }
        let online = self.is_connected();
        if online && let Some(handle) = handle {
            self.release_handle(handle)?;
        }
        let mut book = self.inner.book.lock();
        if let Some(method) = accessors.setter
            && book
                .requests
                .get(&(service, method))
                .is_some_and(|(_, handler)| Arc::strong_count(handler) > 1)
        {
            return Err(err(ErrorCode::Conflict, "field setter is busy"));
        }
        book.fields.remove(&(service, accessors));
        book.local_fields.remove(&(service, accessors));
        if let Some(getter) = accessors.getter {
            book.field_getters.remove(&(service, getter));
        }
        if let Some(method) = accessors.setter {
            book.requests.remove(&(service, method));
            book.field_setters.remove(&(service, method));
        }
        drop(book);
        self.inner.e2e.lock().unregister_field(service, accessors);
        Ok(())
    }
}

impl Inner {
    pub(super) fn field_index(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
    ) -> Result<u16, Error> {
        let interface = self
            .interfaces
            .get(&service)
            .ok_or_else(|| err(ErrorCode::NotOwner, "service not declared by application"))?;
        interface
            .fields
            .iter()
            .position(|f| {
                FieldAccessors {
                    getter: f.getter,
                    setter: f.setter,
                    notifier: f.notifier,
                } == accessors
            })
            .map(|position| (position + 1) as u16)
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidConfig,
                    "field accessors do not match interface",
                )
            })
    }

    pub(super) fn prepare_field_initial(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
        initial: Option<&Payload>,
    ) -> Result<(Option<Payload>, Option<[u8; 8]>), Error> {
        match initial {
            Some(business) => {
                if let Some(notifier) = accessors.notifier
                    && let Some(cfg) = self.e2e_configs.get(&(service, notifier))
                {
                    let (prefix, protected) = e2e::prepare_notification(
                        &self.e2e,
                        service,
                        cfg,
                        notifier,
                        business.clone(),
                    )?;
                    Ok((Some(protected), prefix))
                } else {
                    Ok((Some(business.clone()), None))
                }
            }
            None => Ok((None, None)),
        }
    }
}
