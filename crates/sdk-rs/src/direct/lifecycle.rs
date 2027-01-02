//! Online 1:1 grant attachment, revocation, and disconnect handling.

use super::detach::{install_grant_on_connection, spawn_detach_retry_loop};
use super::*;

impl DirectManager {
    #[cfg(unix)]
    pub(in crate::engine::application) fn attach(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        grant: DirectGrant,
        fd: Option<someipx_ipc::DirectEndpoint>,
    ) {
        let (key, generation, role) = (grant.key, grant.generation, grant.role);
        let svc = grant.service.clone();
        let peer_app = grant.peer.application.clone();
        match self.install_endpoint(app, grant, fd) {
            Ok(()) => {
                someipx_observability::debug(
                    "sdk.direct",
                    format_args!(
                        "event=attached app={} peer={peer_app} role={role:?} grant_id={} generation={generation} domain={} svc=0x{:04x} inst=0x{:04x} major={}",
                        app.name,
                        key.grant_id,
                        svc.domain,
                        svc.service_id,
                        svc.instance_id,
                        svc.major
                    ),
                );
                self.notify_daemon_attach_ack(key, generation);
            }
            Err(e) => {
                static ATTACH_ERR_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = ATTACH_ERR_RATE.check() {
                    someipx_observability::warn(
                        "sdk.direct",
                        format_args!(
                            "event=attach_failed app={} peer={peer_app} role={role:?} grant_id={} generation={generation} domain={} svc=0x{:04x} inst=0x{:04x} major={} error={:?} detail={}{}",
                            app.name,
                            key.grant_id,
                            svc.domain,
                            svc.service_id,
                            svc.instance_id,
                            svc.major,
                            e.code,
                            e.message,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                self.notify_daemon_detach(key, generation, e);
            }
        }
    }

    fn install_caller_routes(
        &self,
        token_handle: u64,
        subscription: Option<u64>,
        methods: HashSet<u16>,
        conn: &Arc<DirectConnection>,
        key: GrantKey,
        generation: u64,
    ) {
        match subscription {
            None => {
                let mut routes = self.routes.write();
                for method in methods {
                    routes.insert(
                        (token_handle, method),
                        CallerRoute {
                            conn: conn.clone(),
                            key,
                            generation,
                        },
                    );
                }
            }
            Some(sub_handle) => {
                let mut event_routes = self.event_routes.write();
                for event in methods {
                    event_routes.insert(
                        (token_handle, sub_handle, event),
                        CallerRoute {
                            conn: conn.clone(),
                            key,
                            generation,
                        },
                    );
                }
            }
        }
    }

    #[cfg(unix)]
    fn install_endpoint(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        grant: DirectGrant,
        fd: Option<someipx_ipc::DirectEndpoint>,
    ) -> Result<(), Error> {
        let Some(fd) = fd else {
            return Err(DirectConnection::disconnected_err());
        };
        let (key, generation, role) = (grant.key, grant.generation, grant.role);
        let service = app.ident(&grant.service);
        let mut state = self.state.lock();
        let session = state.current_session();
        let owner = match role {
            DirectRole::Caller => grant.token_resource,
            DirectRole::Provider => grant.provider_resource,
        };
        let peer = grant.peer.session;
        if !state.daemon_online
            || owner.session != session
            || state.grants.contains_key(&(key, generation))
        {
            return Err(err(ErrorCode::StaleHandle, "inactive direct session"));
        }
        // The attachment may precede the UseService reply that creates the SDK token.
        let token_handle = grant.token_resource.handle;
        let methods: HashSet<_> = grant.methods.iter().copied().collect();
        let subscription = grant.subscription;
        let raw: std::os::unix::net::UnixStream = Arc::try_unwrap(fd)
            .map_err(|_| err(ErrorCode::Internal, "shared endpoint"))?
            .into();
        // Pick the target I/O worker round-robin and register the socket
        // with that runtime's reactor before spawning its writer/reader.
        let io_handle = self.pools.io.handle()?;
        let output = {
            let _enter = io_handle.enter();
            local_transport::Output::from_std_unix(raw)?
        };
        let (conn, rx) = DirectConnection::new(
            Arc::downgrade(self),
            state.owner_app.clone(),
            session.boot,
            session.id,
            peer,
            grant.peer.application.clone(),
            role,
            Arc::new(output),
            self.rejections.clone(),
            state.session_authority_gate.clone(),
        );
        install_grant_on_connection(
            &conn,
            app,
            grant,
            role,
            key,
            generation,
            service,
            token_handle,
            &methods,
        )?;
        state.grants.insert(
            (key, generation),
            GrantRecord {
                subscription,
                role,
                service,
                methods: methods.clone(),
                token_handle,
                conn: conn.clone(),
            },
        );
        if role == DirectRole::Caller {
            self.install_caller_routes(token_handle, subscription, methods, &conn, key, generation);
        }
        drop(state);
        if let Err(e) = conn.spawn_tasks(app, rx, &io_handle) {
            conn.fail_all("attach_failed", e.clone());
            return Err(e);
        }
        Ok(())
    }

    pub(in crate::engine::application) fn handle_direct_revoke(
        &self,
        key: GrantKey,
        generation: u64,
        reason: Error,
    ) {
        let caller_normal_close = matches!(
            reason.code,
            ErrorCode::StaleHandle | ErrorCode::Disconnected
        );
        if caller_normal_close {
            let provider_conn = {
                let state = self.state.lock();
                state
                    .grants
                    .get(&(key, generation))
                    .filter(|g| g.role == DirectRole::Provider)
                    .map(|g| g.conn.clone())
            };
            if let Some(conn) = provider_conn {
                if let Some(acks) = conn.begin_caller_detach_drain(generation) {
                    // Keep `(key, generation)` in `state.grants` while buffered FF
                    // frames drain until FIFO EOF so any subsequent hard authority
                    // revocation (`stop_offer`, `unregister`, `Cancelled`, or control
                    // disconnect) finds and aborts it immediately.
                    for ack in acks {
                        ack.finish(Err(reason.clone()));
                    }
                    return;
                }
                self.state.lock().grants.remove(&(key, generation));
                conn.fail_all("caller_detach_drain", reason);
                return;
            }
        }
        self.detach_matching(
            |k, g, _| k == key && g == generation,
            "daemon_detach",
            reason,
            false,
        );
        if !caller_normal_close {
            let ff_conn = self
                .state
                .lock()
                .ff_draining_conns
                .remove(&(key, generation))
                .and_then(|w| w.upgrade());
            if let Some(conn) = ff_conn {
                let _ = conn.provider.lock().revoke_retained_generation(generation);
            }
            for conn in self.live_connections() {
                let _ = conn.provider.lock().revoke_retained_generation(generation);
            }
        }
    }

    pub(super) fn unregister_ff_draining(&self, key: GrantKey, generation: u64) {
        self.state
            .lock()
            .ff_draining_conns
            .remove(&(key, generation));
    }

    fn live_connections(&self) -> Vec<Arc<DirectConnection>> {
        self.state
            .lock()
            .grants
            .values()
            .map(|g| g.conn.clone())
            .collect()
    }

    fn revoke_retained_provider_across_all(&self, service: ServiceId, methods: Option<&[u16]>) {
        let conns: Vec<Arc<DirectConnection>> = {
            let mut state = self.state.lock();
            let mut seen = HashSet::new();
            let mut list: Vec<_> = state
                .grants
                .values()
                .filter(|g| seen.insert(Arc::as_ptr(&g.conn) as usize))
                .map(|g| g.conn.clone())
                .collect();
            state
                .ff_draining_conns
                .retain(|_, weak| match weak.upgrade() {
                    Some(conn) => {
                        if seen.insert(Arc::as_ptr(&conn) as usize) {
                            list.push(conn);
                        }
                        true
                    }
                    None => false,
                });
            list
        };
        let mut revoked_keys = Vec::new();
        for conn in conns {
            if let Some(kg) = conn
                .provider
                .lock()
                .revoke_retained_provider(service, methods)
            {
                revoked_keys.push(kg);
            }
        }
        if !revoked_keys.is_empty() {
            let mut state = self.state.lock();
            for kg in revoked_keys {
                state.ff_draining_conns.remove(&kg);
            }
        }
    }

    fn remove_caller_routes(
        &self,
        route_keys: Vec<(u64, u16, u64, Arc<DirectConnection>)>,
        event_route_keys: Vec<(u64, u64, u16, u64, Arc<DirectConnection>)>,
    ) {
        if !route_keys.is_empty() {
            let mut routes = self.routes.write();
            for (handle, method, generation, conn) in route_keys {
                if routes
                    .get(&(handle, method))
                    .is_some_and(|r| r.generation == generation && Arc::ptr_eq(&r.conn, &conn))
                {
                    routes.remove(&(handle, method));
                }
            }
        }
        if !event_route_keys.is_empty() {
            let mut event_routes = self.event_routes.write();
            for (handle, sub_handle, event, generation, conn) in event_route_keys {
                if event_routes
                    .get(&(handle, sub_handle, event))
                    .is_some_and(|r| r.generation == generation && Arc::ptr_eq(&r.conn, &conn))
                {
                    event_routes.remove(&(handle, sub_handle, event));
                }
            }
        }
    }

    fn detach_matching(
        &self,
        matches: impl Fn(GrantKey, u64, &GrantRecord) -> bool,
        stage: &str,
        reason: Error,
        notify_daemon: bool,
    ) {
        let mut removed: Vec<(GrantKey, u64, DirectRole, Arc<DirectConnection>)> = Vec::new();
        let mut route_keys = Vec::new();
        let mut event_route_keys = Vec::new();
        let client = {
            let mut state = self.state.lock();
            let active_keys: Vec<(GrantKey, u64)> = state
                .grants
                .iter()
                .filter(|((k, g), rec)| matches(*k, *g, rec))
                .map(|(&(k, g), _)| (k, g))
                .collect();
            for (key, generation) in active_keys {
                if let Some(grant) = state.grants.remove(&(key, generation)) {
                    if grant.role == DirectRole::Caller {
                        match grant.subscription {
                            None => {
                                for &m in &grant.methods {
                                    route_keys.push((
                                        grant.token_handle,
                                        m,
                                        generation,
                                        grant.conn.clone(),
                                    ));
                                }
                            }
                            Some(sub_handle) => {
                                for &event in &grant.methods {
                                    event_route_keys.push((
                                        grant.token_handle,
                                        sub_handle,
                                        event,
                                        generation,
                                        grant.conn.clone(),
                                    ));
                                }
                            }
                        }
                    }
                    removed.push((key, generation, grant.role, grant.conn));
                }
            }
            notify_daemon.then(|| state.online_client()).flatten()
        };
        self.remove_caller_routes(route_keys, event_route_keys);
        for (key, generation, role, conn) in removed {
            if stage == "local_detach" && role == DirectRole::Caller {
                conn.begin_caller_local_close(reason.clone());
            } else {
                conn.fail_all(stage, reason.clone());
            }
            if let Some(client) = client.as_ref() {
                self.notify_daemon_detach_reliable(
                    Arc::clone(client),
                    key,
                    generation,
                    reason.clone(),
                );
            }
        }
    }

    pub(super) fn on_connection_failed(
        &self,
        conn: &Arc<DirectConnection>,
        caller_key: Option<(u64, GrantKey)>,
        provider_key: Option<(u64, GrantKey)>,
        retained_ff: Option<RetainedFfHandle>,
        reason: Option<Error>,
    ) {
        let mut aborts = Vec::new();
        let mut route_keys = Vec::new();
        let mut event_route_keys = Vec::new();
        let client = {
            let mut state = self.state.lock();
            if let Some((key, generation, active_ff)) = retained_ff
                && active_ff.load(Ordering::Acquire) > 0
            {
                state
                    .ff_draining_conns
                    .insert((key, generation), Arc::downgrade(conn));
                if active_ff.load(Ordering::Acquire) == 0 {
                    state.ff_draining_conns.remove(&(key, generation));
                }
            }
            for (generation, key) in caller_key.into_iter().chain(provider_key) {
                if let Some(grant) = state.grants.remove(&(key, generation)) {
                    if grant.role == DirectRole::Caller {
                        match grant.subscription {
                            None => {
                                for m in grant.methods {
                                    route_keys.push((grant.token_handle, m));
                                }
                            }
                            Some(sub_handle) => {
                                for event in grant.methods {
                                    event_route_keys.push((grant.token_handle, sub_handle, event));
                                }
                            }
                        }
                    }
                    aborts.push((key, generation));
                }
            }
            state.online_client()
        };
        if !route_keys.is_empty() {
            let mut routes = self.routes.write();
            for rk in route_keys {
                if routes.get(&rk).is_some_and(|r| Arc::ptr_eq(&r.conn, conn)) {
                    routes.remove(&rk);
                }
            }
        }
        if !event_route_keys.is_empty() {
            let mut event_routes = self.event_routes.write();
            for ek in event_route_keys {
                if event_routes
                    .get(&ek)
                    .is_some_and(|r| Arc::ptr_eq(&r.conn, conn))
                {
                    event_routes.remove(&ek);
                }
            }
        }
        if let (Some(client), Some(reason)) = (client, reason) {
            for (key, generation) in aborts {
                self.notify_daemon_detach_reliable(
                    Arc::clone(&client),
                    key,
                    generation,
                    reason.clone(),
                );
            }
        }
    }

    pub(in crate::engine::application) fn on_control_disconnect(&self, error: &Error) {
        let mut seen = HashSet::new();
        let conns: Vec<_> = {
            let mut state = self.state.lock();
            state.daemon_online = false;
            state.daemon_client = None;
            state.session_authority_gate.store(false, Ordering::Release);
            let mut list: Vec<_> = state
                .grants
                .values()
                .filter(|g| seen.insert(Arc::as_ptr(&g.conn) as usize))
                .map(|g| g.conn.clone())
                .collect();
            for (_, weak) in state.ff_draining_conns.drain() {
                if let Some(conn) = weak.upgrade()
                    && seen.insert(Arc::as_ptr(&conn) as usize)
                {
                    list.push(conn);
                }
            }
            list
        };
        self.clear_detach_retries();
        for conn in conns {
            conn.fail_all("control_disconnect", error.clone());
        }
    }

    pub(in crate::engine::application) fn revoke_token_grants(&self, handle: u64) {
        let reason = err(ErrorCode::StaleHandle, "direct grant released");
        self.detach_matching(
            |_, _, g| g.role == DirectRole::Caller && g.token_handle == handle,
            "local_detach",
            reason,
            true,
        );
    }

    pub(in crate::engine::application) fn revoke_subscription_grants(&self, subscription: u64) {
        self.detach_matching(
            |_, _, g| g.role == DirectRole::Caller && g.subscription == Some(subscription),
            "local_detach",
            err(ErrorCode::StaleHandle, "direct grant released"),
            true,
        );
    }

    pub(in crate::engine::application) fn revoke_provider_methods(
        &self,
        service: ServiceId,
        methods: &[u16],
    ) {
        let reason = err(ErrorCode::StaleHandle, "direct grant released");
        self.detach_matching(
            |_, _, g| {
                g.role == DirectRole::Provider
                    && g.service == service
                    && methods.iter().any(|m| g.methods.contains(m))
            },
            "local_detach",
            reason,
            true,
        );
        self.revoke_retained_provider_across_all(service, Some(methods));
    }

    pub(in crate::engine::application) fn revoke_provider_service(&self, service: ServiceId) {
        let reason = err(ErrorCode::StaleHandle, "direct grant released");
        self.detach_matching(
            |_, _, g| g.role == DirectRole::Provider && g.service == service,
            "local_detach",
            reason,
            true,
        );
        self.revoke_retained_provider_across_all(service, None);
    }

    pub(super) fn clear_detach_retries(&self) {
        let mut retries = self.detach_retries.lock();
        retries.clear_for_session_change();
        drop(retries);
        self.detach_retry_notify.notify_waiters();
    }

    pub(super) fn notify_daemon_detach_reliable(
        &self,
        client: Arc<Client>,
        key: GrantKey,
        generation: u64,
        reason: Error,
    ) {
        let cmd = Command::DirectDetach {
            key,
            generation,
            reason: reason.to_ipc(),
        };
        match client.submit(cmd) {
            Ok(_) => {}
            Err(e) if e.code == ErrorCode::ResourceExhausted => {
                let outcome = {
                    let mut retries = self.detach_retries.lock();
                    retries.enqueue_retry(key, generation, client, reason)
                };
                match outcome {
                    DetachEnqueueOutcome::Enqueued { spawn_task: true } => {
                        if let Ok(io) = self.pools.io.handle() {
                            spawn_detach_retry_loop(
                                Arc::clone(&self.detach_retries),
                                Arc::clone(&self.detach_retry_notify),
                                &io,
                            );
                        } else {
                            let mut guard = self.detach_retries.lock();
                            guard.clear_for_session_change();
                            guard.task_running = false;
                        }
                    }
                    DetachEnqueueOutcome::Enqueued { spawn_task: false }
                    | DetachEnqueueOutcome::Deduplicated => {}
                    DetachEnqueueOutcome::QueueFull => {
                        static DETACH_RETRY_CAP_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = DETACH_RETRY_CAP_RATE.check() {
                            someipx_observability::warn(
                                "sdk.direct",
                                format_args!(
                                    "event=detach_retry_queue_full grant_id={} generation={generation} limit={DIRECT_MAX_PENDING_DETACH_RETRIES}{}",
                                    key.grant_id,
                                    someipx_observability::Suppressed(suppressed)
                                ),
                            );
                        }
                    }
                }
            }
            Err(e) if e.code != ErrorCode::Disconnected => {
                static DETACH_SEND_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = DETACH_SEND_RATE.check() {
                    someipx_observability::warn(
                        "sdk.direct",
                        format_args!(
                            "event=detach_submit_failed grant_id={} generation={generation} error={:?}{}",
                            key.grant_id,
                            e.code,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
            }
            Err(_) => {}
        }
    }

    pub(in crate::engine::application) fn shutdown_all(&self) {
        self.on_control_disconnect(&err(ErrorCode::Disconnected, "application shut down"));
    }

    fn notify_daemon_attach_ack(&self, key: GrantKey, generation: u64) {
        let client = self.state.lock().online_client();
        if let Some(client) = client
            && let Err(e) = client.submit(Command::DirectAttachAck { key, generation })
        {
            static ACK_SEND_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = ACK_SEND_RATE.check() {
                someipx_observability::warn(
                    "sdk.direct",
                    format_args!(
                        "event=attach_ack_submit_failed grant_id={} generation={generation} error={:?}{}",
                        key.grant_id,
                        e.code,
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }
    }

    fn notify_daemon_detach(&self, key: GrantKey, generation: u64, reason: Error) {
        if let Some(client) = self.state.lock().online_client() {
            self.notify_daemon_detach_reliable(client, key, generation, reason);
        }
    }
}
