//! Online 1:1 grant attachment, revocation, fanout tracking, and disconnect handling.

use super::detach::install_grant_on_connection;
use super::*;

impl DirectManager {
    #[cfg(unix)]
    pub(in crate::engine::application) fn attach(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        grant: DirectGrant,
        fd: Option<someipx_ipc::DirectEndpoint>,
    ) {
        let (key, role) = (grant.key, grant.role);
        let svc = grant.service.clone();
        let peer_app = grant.peer.application.clone();
        match self.install_endpoint(app, grant, fd) {
            Ok(()) => {
                someipx_observability::debug(
                    "sdk.direct",
                    format_args!(
                        "event=attached app={} peer={peer_app} role={role:?} grant_id={} domain={} svc=0x{:04x} inst=0x{:04x} major={}",
                        app.name,
                        key.grant_id,
                        svc.domain,
                        svc.service_id,
                        svc.instance_id,
                        svc.major
                    ),
                );
                self.notify_daemon_attach_ack(key);
            }
            Err(e) => {
                static ATTACH_ERR_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = ATTACH_ERR_RATE.check() {
                    someipx_observability::warn(
                        "sdk.direct",
                        format_args!(
                            "event=attach_failed app={} peer={peer_app} role={role:?} grant_id={} domain={} svc=0x{:04x} inst=0x{:04x} major={} error={:?} detail={}{}",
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
                self.notify_daemon_detach(key, e);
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
        let (key, role) = (grant.key, grant.role);
        let service = app.ident(&grant.service);
        let mut state = self.state.lock();
        let session = state.current_session();
        let owner = match role {
            DirectRole::Caller => grant.token_resource,
            DirectRole::Provider => grant.provider_resource,
        };
        if !state.daemon_online || owner.session != session || state.grants.contains_key(&key) {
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
            grant,
            Arc::new(output),
            self.rejections.clone(),
            state.session_authority_gate.clone(),
        );
        install_grant_on_connection(&conn, app, service, &methods)?;
        state.grants.insert(
            key,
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
            self.install_caller_routes(token_handle, subscription, methods, &conn, key);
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
                    .get(&key)
                    .filter(|g| g.role == DirectRole::Provider)
                    .map(|g| g.conn.clone())
            };
            if let Some(conn) = provider_conn {
                if conn.begin_caller_detach_drain() {
                    // Keep `key` in `state.grants` while buffered FF frames
                    // drain until FIFO EOF so any subsequent hard authority
                    // revocation (`stop_offer`, `unregister`, `Cancelled`, or
                    // control disconnect) finds and aborts it immediately.
                    return;
                }
                self.state.lock().grants.remove(&key);
                conn.fail_all("caller_detach_drain", reason);
                return;
            }
        }
        self.detach_matching(|k, _| k == key, "daemon_detach", reason, false);
    }

    pub(in crate::engine::application) fn handle_event_fanout(
        &self,
        service: ServiceId,
        event: u16,
        has_non_direct: bool,
    ) {
        let mut state = self.state.lock();
        if has_non_direct {
            state.direct_only_events.remove(&(service, event));
        } else if state.daemon_online {
            state.direct_only_events.insert((service, event));
        }
    }

    fn remove_caller_routes(
        &self,
        route_keys: Vec<(u64, u16, Arc<DirectConnection>)>,
        event_route_keys: Vec<(u64, u64, u16, Arc<DirectConnection>)>,
    ) {
        if !route_keys.is_empty() {
            let mut routes = self.routes.write();
            for (handle, method, conn) in route_keys {
                if routes
                    .get(&(handle, method))
                    .is_some_and(|r| Arc::ptr_eq(&r.conn, &conn))
                {
                    routes.remove(&(handle, method));
                }
            }
        }
        if !event_route_keys.is_empty() {
            let mut event_routes = self.event_routes.write();
            for (handle, sub_handle, event, conn) in event_route_keys {
                if event_routes
                    .get(&(handle, sub_handle, event))
                    .is_some_and(|r| Arc::ptr_eq(&r.conn, &conn))
                {
                    event_routes.remove(&(handle, sub_handle, event));
                }
            }
        }
    }

    fn detach_matching(
        &self,
        matches: impl Fn(GrantKey, &GrantRecord) -> bool,
        stage: &str,
        reason: Error,
        notify_daemon: bool,
    ) {
        let mut removed: Vec<(GrantKey, DirectRole, Arc<DirectConnection>)> = Vec::new();
        let mut route_keys = Vec::new();
        let mut event_route_keys = Vec::new();
        let client = {
            let mut state = self.state.lock();
            let active_keys: Vec<GrantKey> = state
                .grants
                .iter()
                .filter(|(k, rec)| matches(**k, rec))
                .map(|(&k, _)| k)
                .collect();
            for key in active_keys {
                if let Some(grant) = state.grants.remove(&key) {
                    if grant.role == DirectRole::Caller {
                        match grant.subscription {
                            None => {
                                for &m in &grant.methods {
                                    route_keys.push((grant.token_handle, m, grant.conn.clone()));
                                }
                            }
                            Some(sub_handle) => {
                                for &event in &grant.methods {
                                    event_route_keys.push((
                                        grant.token_handle,
                                        sub_handle,
                                        event,
                                        grant.conn.clone(),
                                    ));
                                }
                            }
                        }
                    }
                    removed.push((key, grant.role, grant.conn));
                }
            }
            notify_daemon.then(|| state.online_client()).flatten()
        };
        self.remove_caller_routes(route_keys, event_route_keys);
        for (key, role, conn) in removed {
            if stage == "local_detach" && role == DirectRole::Caller {
                conn.begin_caller_local_close(reason.clone());
            } else {
                conn.fail_all(stage, reason.clone());
            }
            if let Some(client) = client.as_ref() {
                self.notify_daemon_detach_with(client, key, reason.clone());
            }
        }
    }

    pub(super) fn on_connection_failed(
        &self,
        conn: &Arc<DirectConnection>,
        grant_key: Option<GrantKey>,
        reason: Option<Error>,
    ) {
        let mut aborted = None;
        let mut route_keys = Vec::new();
        let mut event_route_keys = Vec::new();
        let client = {
            let mut state = self.state.lock();
            if let Some(key) = grant_key
                && let Some(grant) = state.grants.remove(&key)
            {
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
                aborted = Some(key);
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
        if let (Some(client), Some(reason), Some(key)) = (client, reason, aborted) {
            self.notify_daemon_detach_with(&client, key, reason);
        }
    }

    pub(in crate::engine::application) fn on_control_disconnect(&self, error: &Error) {
        let mut seen = HashSet::new();
        let conns: Vec<_> = {
            let mut state = self.state.lock();
            state.daemon_online = false;
            state.daemon_client = None;
            state.direct_only_events.clear();
            state.session_authority_gate.store(false, Ordering::Release);
            state
                .grants
                .values()
                .filter(|g| seen.insert(Arc::as_ptr(&g.conn) as usize))
                .map(|g| g.conn.clone())
                .collect()
        };
        for conn in conns {
            conn.fail_all("control_disconnect", error.clone());
        }
    }

    pub(in crate::engine::application) fn revoke_token_grants(&self, handle: u64) {
        let reason = err(ErrorCode::StaleHandle, "direct grant released");
        self.detach_matching(
            |_, g| g.role == DirectRole::Caller && g.token_handle == handle,
            "local_detach",
            reason,
            true,
        );
    }

    pub(in crate::engine::application) fn revoke_subscription_grants(&self, subscription: u64) {
        self.detach_matching(
            |_, g| g.role == DirectRole::Caller && g.subscription == Some(subscription),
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
            |_, g| {
                g.role == DirectRole::Provider
                    && g.service == service
                    && methods.iter().any(|m| g.methods.contains(m))
            },
            "local_detach",
            reason,
            true,
        );
    }

    pub(in crate::engine::application) fn revoke_provider_service(&self, service: ServiceId) {
        self.state
            .lock()
            .direct_only_events
            .retain(|(s, _)| *s != service);
        let reason = err(ErrorCode::StaleHandle, "direct grant released");
        self.detach_matching(
            |_, g| g.role == DirectRole::Provider && g.service == service,
            "local_detach",
            reason,
            true,
        );
    }

    pub(in crate::engine::application) fn shutdown_all(&self) {
        self.on_control_disconnect(&err(ErrorCode::Disconnected, "application shut down"));
    }

    fn notify_daemon_attach_ack(&self, key: GrantKey) {
        let client = self.state.lock().online_client();
        if let Some(client) = client
            && let Err(e) = client.submit(Command::DirectAttachAck { key })
        {
            static ACK_SEND_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = ACK_SEND_RATE.check() {
                someipx_observability::warn(
                    "sdk.direct",
                    format_args!(
                        "event=attach_ack_submit_failed grant_id={} error={:?}{}",
                        key.grant_id,
                        e.code,
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }
    }

    fn notify_daemon_detach(&self, key: GrantKey, reason: Error) {
        if let Some(client) = self.state.lock().online_client() {
            self.notify_daemon_detach_with(&client, key, reason);
        }
    }

    fn notify_daemon_detach_with(&self, client: &Client, key: GrantKey, reason: Error) {
        let cmd = Command::DirectDetach {
            key,
            reason: reason.to_ipc(),
        };
        if let Err(e) = client.submit(cmd)
            && e.code != ErrorCode::Disconnected
        {
            static DETACH_SEND_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = DETACH_SEND_RATE.check() {
                someipx_observability::warn(
                    "sdk.direct",
                    format_args!(
                        "event=detach_submit_failed grant_id={} error={:?}{}",
                        key.grant_id,
                        e.code,
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }
    }
}
