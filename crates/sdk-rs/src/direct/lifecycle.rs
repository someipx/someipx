//! Online grant attachment, revocation and disconnect.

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
        let received_fd = fd.is_some();
        match self.install_endpoint(app, grant, fd) {
            Ok(()) => {
                someipx_observability::debug(
                    "sdk.direct",
                    format_args!(
                        "event=attached app={} peer={peer_app} role={role:?} grant_id={} generation={generation} domain={} svc=0x{:04x} inst=0x{:04x} major={} new_socket={received_fd}",
                        app.name,
                        key.grant_id,
                        svc.domain,
                        svc.service_id,
                        svc.instance_id,
                        svc.major
                    ),
                );
                if received_fd {
                    self.notify_daemon_attach_ack(key, generation);
                }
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

    #[cfg(unix)]
    fn install_endpoint(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        grant: DirectGrant,
        fd: Option<someipx_ipc::DirectEndpoint>,
    ) -> Result<(), Error> {
        let (key, generation, role) = (grant.key, grant.generation, grant.role);
        let service = app.ident(&grant.service);
        let mut state = self.state.lock();
        let session = state.current_session();
        let owner = match role {
            DirectRole::Caller => grant.token_resource,
            DirectRole::Provider => grant.provider_resource,
        };
        let peer = grant.peer.session;
        let find_shared = |state: &DirectState| {
            state
                .grants
                .values()
                .find(|g| {
                    g.role == role
                        && g.service == service
                        && g.conn.channel == Some(grant.channel)
                        && g.conn.peer_session == peer
                })
                .map(|g| g.conn.clone())
        };
        if !state.daemon_online
            || owner.session != session
            || state.grants.contains_key(&(key, generation))
        {
            // Record rejected incremental grants on the existing shared socket so
            // an overtaking frame from the peer sees Lookup::Detached instead of
            // tearing down healthy members with Lookup::Missing.
            if fd.is_none()
                && !state.grants.contains_key(&(key, generation))
                && let Some(shared) = find_shared(&state)
            {
                shared.submit.lock().detached.record(generation);
                shared.attached.notify_waiters();
            }
            return Err(err(ErrorCode::StaleHandle, "inactive direct session"));
        }
        // The attachment may precede the UseService reply that creates the SDK token.
        let token_handle = grant.token_resource.handle;
        let methods: HashSet<_> = grant.methods.iter().copied().collect();
        let subscription = grant.subscription;
        let mut start = None;
        let conn = if let Some(fd) = fd {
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
                Some(grant.channel),
            );
            start = Some((rx, io_handle));
            conn
        } else {
            find_shared(&state).ok_or_else(DirectConnection::disconnected_err)?
        };
        let mut submit = conn.submit.lock();
        if submit.closed || conn.closed.load(Ordering::Acquire) {
            return Err(DirectConnection::disconnected_err());
        }
        submit.client = Arc::downgrade(&app.client());
        submit.grants.insert(generation, Arc::new(grant));

        match role {
            DirectRole::Provider => {
                conn.provider
                    .lock()
                    .slots
                    .insert(generation, ProviderSlot::new(key, service, &methods, true));
            }
            DirectRole::Caller => {
                submit.slots.insert(
                    generation,
                    CallerSlot {
                        key,
                        token_handle,
                        methods: methods.clone(),
                        active: true,
                        draining: false,
                    },
                );
            }
        }
        drop(submit);
        conn.attached.notify_waiters();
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
        drop(state);
        if let Some((rx, io_handle)) = start
            && let Err(e) = conn.spawn_tasks(app, rx, &io_handle)
        {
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
        drain: bool,
    ) {
        self.detach_matching(
            |k, g, _| k == key && g == generation,
            "daemon_detach",
            reason,
            false,
            drain,
        );
    }

    fn detach_matching(
        &self,
        matches: impl Fn(GrantKey, u64, &GrantRecord) -> bool,
        stage: &str,
        reason: Error,
        notify_daemon: bool,
        soft_drain: bool,
    ) {
        let mut removed = Vec::new();
        let mut route_keys = Vec::new();
        let mut event_route_keys = Vec::new();
        let client = {
            let mut state = self.state.lock();
            let keys: Vec<(GrantKey, u64)> = state
                .grants
                .iter()
                .filter(|((k, g), rec)| matches(*k, *g, rec))
                .map(|(&(k, g), _)| (k, g))
                .collect();
            for (key, generation) in keys {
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
        let caller_normal_close = stage == "daemon_detach"
            && matches!(
                reason.code,
                ErrorCode::StaleHandle | ErrorCode::Disconnected
            );
        for (key, generation, role, conn) in removed {
            if soft_drain {
                {
                    let mut state = self.state.lock();
                    state.draining.retain(|w| {
                        w.upgrade()
                            .is_some_and(|c| !c.closed.load(Ordering::Acquire))
                    });
                    state.draining.push(Arc::downgrade(&conn));
                    state
                        .soft_draining
                        .retain(|c| !c.closed.load(Ordering::Acquire));
                    if !state.soft_draining.iter().any(|c| Arc::ptr_eq(c, &conn)) {
                        state.soft_draining.push(conn.clone());
                    }
                }
                if role == DirectRole::Caller {
                    conn.begin_caller_soft_drain(generation, reason.clone());
                }
                // Provider keeps its slot open while draining so already-submitted
                // RR/FF frames on the socketpair complete normally; once the caller
                // finishes draining and closes the socketpair (or if service/control
                // drops), provider cleans up via EOF or `state.draining` revocation.
                continue;
            }
            if caller_normal_close
                && role == DirectRole::Provider
                && let Some(acks) = conn.begin_caller_detach_drain(generation)
            {
                for ack in acks {
                    ack.completion.finish(Err(reason.clone()));
                }
                {
                    let mut state = self.state.lock();
                    state.draining.retain(|w| {
                        w.upgrade()
                            .is_some_and(|c| !c.closed.load(Ordering::Acquire))
                    });
                    state.draining.push(Arc::downgrade(&conn));
                }
                if let Ok(io) = self.pools.io.handle() {
                    let drain_conn = conn.clone();
                    let drain_reason = reason.clone();
                    io.spawn(async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let (is_empty, calls, acks) =
                            drain_conn.detach_grant_preserving_ff(generation);
                        if is_empty {
                            drain_conn.fail_all("caller_detach_drain", drain_reason.clone());
                        }
                        for (id, call) in calls {
                            call.deliver.commit_error(id, drain_reason.clone());
                        }
                        for ack in acks {
                            ack.completion.finish(Err(drain_reason.clone()));
                        }
                    });
                } else {
                    let (is_empty, calls, acks) = conn.detach_grant_preserving_ff(generation);
                    if is_empty {
                        conn.fail_all("caller_detach_drain", reason.clone());
                    }
                    for (id, call) in calls {
                        call.deliver.commit_error(id, reason.clone());
                    }
                    for ack in acks {
                        ack.completion.finish(Err(reason.clone()));
                    }
                }
                continue;
            }
            let (is_empty, calls, acks) = conn.detach_grant(generation);
            if is_empty {
                conn.fail_all(stage, reason.clone());
            }
            for (id, call) in calls {
                call.deliver.commit_error(id, reason.clone());
            }
            for ack in acks {
                ack.completion.finish(Err(reason.clone()));
            }
            if let Some(client) = &client {
                let _ = client.submit(Command::DirectDetach {
                    key,
                    generation,
                    reason: reason.to_ipc(),
                });
            }
        }
    }

    pub(super) fn on_connection_failed(
        &self,
        conn: &Arc<DirectConnection>,
        caller_keys: Vec<(u64, GrantKey)>,
        provider_keys: Vec<(u64, GrantKey)>,
        reason: Option<Error>,
    ) {
        let mut aborts = Vec::new();
        let mut route_keys = Vec::new();
        let mut event_route_keys = Vec::new();
        let client = {
            let mut state = self.state.lock();
            state
                .soft_draining
                .retain(|c| !Arc::ptr_eq(c, conn) && !c.closed.load(Ordering::Acquire));
            for (generation, key) in caller_keys.into_iter().chain(provider_keys) {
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
                let _ = client.submit(Command::DirectDetach {
                    key,
                    generation,
                    reason: reason.to_ipc(),
                });
            }
        }
    }

    pub(in crate::engine::application) fn on_control_disconnect(&self, error: &Error) {
        let mut seen = HashSet::new();
        let conns: Vec<_> = {
            let mut state = self.state.lock();
            state.daemon_online = false;
            state.daemon_client = None;
            let mut list: Vec<_> = state
                .grants
                .values()
                .filter(|g| seen.insert(Arc::as_ptr(&g.conn) as usize))
                .map(|g| g.conn.clone())
                .collect();
            for weak in state.draining.drain(..) {
                if let Some(conn) = weak.upgrade()
                    && seen.insert(Arc::as_ptr(&conn) as usize)
                {
                    list.push(conn);
                }
            }
            for conn in state.soft_draining.drain(..) {
                if seen.insert(Arc::as_ptr(&conn) as usize) {
                    list.push(conn);
                }
            }
            list
        };
        for conn in conns {
            conn.fail_all("control_disconnect", error.clone());
        }
    }

    pub(super) fn release_soft_draining(&self, conn: &Arc<DirectConnection>) {
        let mut state = self.state.lock();
        state
            .soft_draining
            .retain(|c| !Arc::ptr_eq(c, conn) && !c.closed.load(Ordering::Acquire));
    }

    fn drain_conns(&self) -> Vec<Arc<DirectConnection>> {
        let mut state = self.state.lock();
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        state.draining.retain(|w| match w.upgrade() {
            Some(c) if !c.closed.load(Ordering::Acquire) => {
                if seen.insert(Arc::as_ptr(&c) as usize) {
                    out.push(c);
                }
                true
            }
            _ => false,
        });
        state.soft_draining.retain(|c| {
            if c.closed.load(Ordering::Acquire) {
                false
            } else {
                if seen.insert(Arc::as_ptr(c) as usize) {
                    out.push(c.clone());
                }
                true
            }
        });
        out
    }

    pub(in crate::engine::application) fn revoke_token_grants(&self, handle: u64) {
        let reason = err(ErrorCode::StaleHandle, "direct grant released");
        self.detach_matching(
            |_, _, g| g.role == DirectRole::Caller && g.token_handle == handle,
            "local_detach",
            reason.clone(),
            true,
            false,
        );
        for conn in self.drain_conns() {
            conn.revoke_draining_caller_token(handle, &reason);
        }
    }

    pub(in crate::engine::application) fn revoke_subscription_grants(&self, subscription: u64) {
        self.detach_matching(
            |_, _, g| g.role == DirectRole::Caller && g.subscription == Some(subscription),
            "local_detach",
            err(ErrorCode::StaleHandle, "direct grant released"),
            true,
            false,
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
            reason.clone(),
            true,
            false,
        );
        for conn in self.drain_conns() {
            conn.revoke_draining_provider(service, Some(methods), &reason);
        }
    }

    pub(in crate::engine::application) fn revoke_provider_service(&self, service: ServiceId) {
        let reason = err(ErrorCode::StaleHandle, "direct grant released");
        self.detach_matching(
            |_, _, g| g.role == DirectRole::Provider && g.service == service,
            "local_detach",
            reason.clone(),
            true,
            false,
        );
        for conn in self.drain_conns() {
            conn.revoke_draining_provider(service, None, &reason);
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
        let client = self.state.lock().online_client();
        if let Some(client) = client
            && let Err(e) = client.submit(Command::DirectDetach {
                key,
                generation,
                reason: reason.to_ipc(),
            })
        {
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
    }
}
