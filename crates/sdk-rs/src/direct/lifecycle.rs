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
            || state.draining.contains_key(&(key, generation))
        {
            // Record rejected incremental grants on the existing shared socket so
            // an overtaking frame from the peer sees Lookup::Detached instead of
            // tearing down healthy members with Lookup::Missing.
            if fd.is_none()
                && !state.grants.contains_key(&(key, generation))
                && !state.draining.contains_key(&(key, generation))
                && let Some(shared) = find_shared(&state)
            {
                shared.submit.lock().core.record_detached(generation);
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
                state.session_authority_gate.clone(),
                Some(grant.channel),
            );
            start = Some((rx, io_handle));
            conn
        } else {
            find_shared(&state).ok_or_else(DirectConnection::disconnected_err)?
        };
        let mut submit = conn.submit.lock();
        if submit.core.is_closed() || conn.closed.load(Ordering::Acquire) {
            return Err(DirectConnection::disconnected_err());
        }
        if role == DirectRole::Caller
            && submit.grant_drain_obligations() >= DIRECT_MAX_PENDING_GRANT_DRAINS
        {
            let used = submit.grant_drain_obligations() as u64;
            submit.core.record_detached(generation);
            drop(submit);
            conn.attached.notify_waiters();
            conn.rejected_flags
                .fetch_or(REJ_GRANT_DRAINS, Ordering::Release);
            conn.record_rejection(
                ResourceKind::DirectSendQueue,
                ResourceCause::ItemsExhausted,
                "direct_grant_drain_budget",
                used,
                DIRECT_MAX_PENDING_GRANT_DRAINS as u64,
                1,
            );
            return Err(resource_error(
                ResourceCause::ItemsExhausted,
                "direct grant drain queue full",
            ));
        }
        submit.client = Arc::downgrade(&app.client());
        let ff_methods: std::collections::BTreeSet<u16> =
            grant.fire_and_forget.iter().copied().collect();
        submit.grants.insert(generation, Arc::new(grant));

        match role {
            DirectRole::Provider => {
                submit.core.install_grant(generation, None);
                conn.provider
                    .lock()
                    .install_slot(generation, key, service, &methods);
            }
            DirectRole::Caller => {
                submit.core.install_grant(
                    generation,
                    Some(DirectCallerSlot {
                        key: to_proto_grant_key(key),
                        token_handle: HandleId(token_handle),
                        methods: methods.iter().copied().collect(),
                        fire_and_forget: ff_methods,
                        active: true,
                        draining: false,
                    }),
                );
                conn.maybe_recover_flag(
                    REJ_GRANT_DRAINS,
                    ResourceKind::DirectSendQueue,
                    ResourceCause::ItemsExhausted,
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
        let hard_authority_revoke = !drain
            && !matches!(
                reason.code,
                ErrorCode::StaleHandle | ErrorCode::Disconnected
            );
        self.detach_matching(
            |k, g, _| k == key && g == generation,
            "daemon_detach",
            reason,
            false,
            drain,
        );
        if hard_authority_revoke {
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

    pub(super) fn register_ff_draining(
        &self,
        key: GrantKey,
        generation: u64,
        conn: Weak<DirectConnection>,
        active_ff: Arc<AtomicUsize>,
    ) {
        let mut state = self.state.lock();
        if active_ff.load(Ordering::Acquire) == 0 {
            return;
        }
        state.ff_draining_conns.insert((key, generation), conn);
        if active_ff.load(Ordering::Acquire) == 0 {
            state.ff_draining_conns.remove(&(key, generation));
        }
    }

    pub(super) fn unregister_ff_draining(&self, key: GrantKey, generation: u64) {
        self.state
            .lock()
            .ff_draining_conns
            .remove(&(key, generation));
    }

    fn live_connections(&self) -> Vec<Arc<DirectConnection>> {
        let state = self.state.lock();
        let mut seen = HashSet::new();
        state
            .grants
            .values()
            .chain(state.draining.values())
            .filter(|g| seen.insert(Arc::as_ptr(&g.conn) as usize))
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
                .chain(state.draining.values())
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
            revoked_keys.extend(
                conn.provider
                    .lock()
                    .revoke_retained_provider(service, methods),
            );
        }
        if !revoked_keys.is_empty() {
            let mut state = self.state.lock();
            for kg in revoked_keys {
                state.ff_draining_conns.remove(&kg);
            }
        }
    }

    fn detach_matching(
        &self,
        matches: impl Fn(GrantKey, u64, &GrantRecord) -> bool,
        stage: &str,
        reason: Error,
        notify_daemon: bool,
        soft_drain: bool,
    ) {
        enum DetachedItem {
            SoftDrain {
                key: GrantKey,
                generation: u64,
                role: DirectRole,
                conn: Arc<DirectConnection>,
            },
            ProviderCallerDetachDrain {
                key: GrantKey,
                generation: u64,
                conn: Arc<DirectConnection>,
            },
            Hard {
                key: GrantKey,
                generation: u64,
                role: DirectRole,
                conn: Arc<DirectConnection>,
            },
        }
        let caller_normal_close = stage == "daemon_detach"
            && matches!(
                reason.code,
                ErrorCode::StaleHandle | ErrorCode::Disconnected
            );
        let mut removed: Vec<DetachedItem> = Vec::new();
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
                    if soft_drain {
                        let role = grant.role;
                        let conn = grant.conn.clone();
                        state.draining.insert((key, generation), grant);
                        removed.push(DetachedItem::SoftDrain {
                            key,
                            generation,
                            role,
                            conn,
                        });
                    } else if caller_normal_close && grant.role == DirectRole::Provider {
                        // Move atomically into `state.draining` BEFORE releasing
                        // `state` so a concurrent in-band `GrantDrained` or hard
                        // revocation on another thread can never miss or race
                        // against a post-unlock re-insertion.
                        let conn = grant.conn.clone();
                        state.draining.insert((key, generation), grant);
                        removed.push(DetachedItem::ProviderCallerDetachDrain {
                            key,
                            generation,
                            conn,
                        });
                    } else {
                        removed.push(DetachedItem::Hard {
                            key,
                            generation,
                            role: grant.role,
                            conn: grant.conn,
                        });
                    }
                }
            }
            if !soft_drain {
                // Hard revocation and local detach MUST also reach grants that
                // already entered `draining` (diagnostic soft-drain or caller
                // detach FF drain) so hard authority revocation always wins.
                let draining_keys: Vec<(GrantKey, u64)> = state
                    .draining
                    .iter()
                    .filter(|((k, g), rec)| matches(*k, *g, rec))
                    .map(|(&(k, g), _)| (k, g))
                    .collect();
                for (key, generation) in draining_keys {
                    if caller_normal_close
                        && state
                            .draining
                            .get(&(key, generation))
                            .is_some_and(|rec| rec.role == DirectRole::Provider)
                    {
                        if let Some(rec) = state.draining.get(&(key, generation)) {
                            removed.push(DetachedItem::ProviderCallerDetachDrain {
                                key,
                                generation,
                                conn: rec.conn.clone(),
                            });
                        }
                    } else if let Some(grant) = state.draining.remove(&(key, generation)) {
                        removed.push(DetachedItem::Hard {
                            key,
                            generation,
                            role: grant.role,
                            conn: grant.conn,
                        });
                    }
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
        for item in removed {
            let (key, generation, role, conn) = match item {
                DetachedItem::SoftDrain {
                    key,
                    generation,
                    role,
                    conn,
                } => {
                    if role == DirectRole::Caller {
                        conn.begin_caller_soft_drain(key, generation, reason.clone());
                    }
                    // Provider keeps its slot in `state.draining` while draining so
                    // already-submitted RR/FF frames complete normally; once the
                    // caller finishes draining it sends in-band `GrantDrained` (or
                    // closes the socket when no sibling grants remain). Any hard
                    // revocation still finds `(key, generation)` in `state.draining`.
                    continue;
                }
                DetachedItem::ProviderCallerDetachDrain {
                    key,
                    generation,
                    conn,
                } => {
                    if let Some(acks) = conn.begin_caller_detach_drain(generation) {
                        for ack in acks {
                            ack.finish(Err(reason.clone()));
                        }
                        // `(key, generation)` is already atomically held in
                        // `state.draining` with no fixed delay timer: normal FF
                        // drain terminates deterministically on in-band FIFO
                        // `DirectMessage::GrantDrained { generation }`, peer EOF
                        // / transport error (`fail_all`), or a subsequent hard
                        // authority revocation.
                        continue;
                    }
                    // Either non-FF grant or already retired by concurrent
                    // `GrantDrained` / hard revoke: remove from `state.draining`
                    // and detach preserving any active FF authority gate (a
                    // normal caller close must never revoke an active FF gate
                    // that a concurrent `GrantDrained` just retained).
                    self.state.lock().draining.remove(&(key, generation));
                    let out = conn.detach_grant_preserving_ff(generation);
                    if let Some((rk, rg, active_ff)) = out.retained_ff {
                        self.register_ff_draining(rk, rg, Arc::downgrade(&conn), active_ff);
                    }
                    if out.is_empty {
                        conn.fail_all("caller_detach_drain", reason.clone());
                    }
                    for (id, call) in out.calls {
                        call.deliver.commit_error(id, reason.clone());
                    }
                    for ack in out.acks {
                        ack.finish(Err(reason.clone()));
                    }
                    continue;
                }
                DetachedItem::Hard {
                    key,
                    generation,
                    role,
                    conn,
                } => (key, generation, role, conn),
            };
            let enqueue_drain_if_shared = stage == "local_detach" || caller_normal_close;
            let hard_revoke_reason =
                (stage == "daemon_detach" && !caller_normal_close).then(|| reason.clone());
            let defer_local_close_reason =
                (stage == "local_detach" && role == DirectRole::Caller).then(|| reason.clone());
            let out = conn.detach_grant_with_policy(
                generation,
                enqueue_drain_if_shared,
                hard_revoke_reason,
                defer_local_close_reason,
            );
            if let Some(err) = out.drain_transport_err {
                conn.fail_all("control_write_error", err);
            } else if out.is_empty && !out.defer_close {
                conn.fail_all(stage, reason.clone());
            }
            for (id, call) in out.calls {
                call.deliver.commit_error(id, reason.clone());
            }
            for ack in out.acks {
                ack.finish(Err(reason.clone()));
            }
            if let Some(client) = &client {
                self.notify_daemon_detach_reliable(
                    Arc::clone(client),
                    key,
                    generation,
                    reason.clone(),
                );
            }
        }
    }

    pub(super) fn on_grant_drain_completed(&self, key: GrantKey, generation: u64) {
        let client = {
            let mut state = self.state.lock();
            state.draining.remove(&(key, generation));
            state.online_client()
        };
        if let Some(client) = client {
            self.notify_daemon_detach_reliable(
                client,
                key,
                generation,
                err(ErrorCode::StaleHandle, "direct grant drain completed"),
            );
        }
    }

    pub(super) fn remove_grant_by_generation(&self, conn: &Arc<DirectConnection>, generation: u64) {
        let mut state = self.state.lock();
        state
            .grants
            .retain(|&(_, g), rec| !(g == generation && Arc::ptr_eq(&rec.conn, conn)));
        state
            .draining
            .retain(|&(_, g), rec| !(g == generation && Arc::ptr_eq(&rec.conn, conn)));
    }

    pub(super) fn on_connection_failed(
        &self,
        conn: &Arc<DirectConnection>,
        caller_keys: Vec<(u64, GrantKey)>,
        provider_keys: Vec<(u64, GrantKey)>,
        retained_ff: Vec<RetainedFfHandle>,
        reason: Option<Error>,
    ) {
        let mut aborts = Vec::new();
        let mut route_keys = Vec::new();
        let mut event_route_keys = Vec::new();
        let client = {
            let mut state = self.state.lock();
            // Register any closed-connection retained FF gates atomically in the
            // same critical section that removes `grants` / `draining` so no
            // concurrent hard revocation can slip between them.
            for (key, generation, active_ff) in retained_ff {
                if active_ff.load(Ordering::Acquire) > 0 {
                    state
                        .ff_draining_conns
                        .insert((key, generation), Arc::downgrade(conn));
                    if active_ff.load(Ordering::Acquire) == 0 {
                        state.ff_draining_conns.remove(&(key, generation));
                    }
                }
            }
            for (generation, key) in caller_keys.into_iter().chain(provider_keys) {
                let removed = state
                    .grants
                    .remove(&(key, generation))
                    .or_else(|| state.draining.remove(&(key, generation)));
                if let Some(grant) = removed {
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
            // Drop any remaining entries referencing this failed connection.
            state
                .draining
                .retain(|_, rec| !Arc::ptr_eq(&rec.conn, conn));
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
            for (_, grant) in state.draining.drain() {
                if seen.insert(Arc::as_ptr(&grant.conn) as usize) {
                    list.push(grant.conn);
                }
            }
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
            false,
        );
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
            reason,
            true,
            false,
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
            false,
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
                            let retries = Arc::clone(&self.detach_retries);
                            let notify = Arc::clone(&self.detach_retry_notify);
                            io.spawn(async move {
                                let mut backoff = Duration::from_millis(5);
                                let mut skip_wait = false;
                                loop {
                                    if !skip_wait {
                                        let notified = notify.notified();
                                        tokio::select! {
                                            biased;
                                            _ = notified => {}
                                            _ = tokio::time::sleep(backoff) => {}
                                        }
                                    }
                                    skip_wait = false;
                                    let Some((batch_gen, batch)) = retries.lock().take_batch()
                                    else {
                                        break;
                                    };
                                    let mut attempted_keys = Vec::with_capacity(batch.len());
                                    let mut any_requeued = false;
                                    let mut requeue = Vec::new();
                                    for ((k, gen_id), (cli, err_reason)) in batch {
                                        attempted_keys.push((k, gen_id));
                                        let retry_cmd = Command::DirectDetach {
                                            key: k,
                                            generation: gen_id,
                                            reason: err_reason.to_ipc(),
                                        };
                                        match cli.submit(retry_cmd) {
                                            Ok(_) => {}
                                            Err(err)
                                                if err.code == ErrorCode::ResourceExhausted =>
                                            {
                                                any_requeued = true;
                                                requeue.push(((k, gen_id), (cli, err_reason)));
                                            }
                                            Err(_) => {}
                                        }
                                    }
                                    match retries.lock().finish_batch(
                                        batch_gen,
                                        &attempted_keys,
                                        requeue,
                                    ) {
                                        DetachBatchFinish::Idle => break,
                                        DetachBatchFinish::Continue {
                                            reset_backoff: true,
                                        } => {
                                            backoff = Duration::from_millis(5);
                                            skip_wait = true;
                                        }
                                        DetachBatchFinish::Continue {
                                            reset_backoff: false,
                                        } => {
                                            if any_requeued {
                                                backoff =
                                                    (backoff * 2).min(Duration::from_millis(100));
                                            } else {
                                                backoff = Duration::from_millis(5);
                                            }
                                        }
                                    }
                                }
                            });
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
