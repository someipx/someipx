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
        let (key, generation) = (grant.key, grant.generation);
        let received_fd = fd.is_some();
        match self.install_endpoint(app, grant, fd) {
            Ok(()) if received_fd => self.notify_daemon_attach_ack(key, generation),
            Ok(()) => {}
            Err(e) => self.notify_daemon_detach(key, generation, e),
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
        let mut state = self.state.lock().unwrap();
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
                shared.submit.lock().unwrap().detached.record(generation);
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
        let mut submit = conn.submit.lock().unwrap();
        if submit.closed || conn.closed.load(Ordering::Acquire) {
            return Err(DirectConnection::disconnected_err());
        }
        submit.client = Arc::downgrade(&app.client());
        submit.grants.insert(generation, Arc::new(grant));

        match role {
            DirectRole::Provider => {
                conn.provider
                    .lock()
                    .unwrap()
                    .slots
                    .insert(generation, ProviderSlot::new(key, service, &methods, true));
            }
            DirectRole::Caller => {
                submit.slots.insert(
                    generation,
                    CallerSlot {
                        key,
                        methods: methods.clone(),
                        active: true,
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
        if role == DirectRole::Caller && subscription.is_none() {
            let mut routes = self.routes.write().unwrap();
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
    ) {
        self.detach_matching(
            |k, g, _| k == key && g == generation,
            "daemon_detach",
            reason,
            false,
        );
    }

    fn detach_matching(
        &self,
        matches: impl Fn(GrantKey, u64, &GrantRecord) -> bool,
        stage: &str,
        reason: Error,
        notify_daemon: bool,
    ) {
        let mut removed = Vec::new();
        let mut route_keys = Vec::new();
        let client = {
            let mut state = self.state.lock().unwrap();
            let keys: Vec<(GrantKey, u64)> = state
                .grants
                .iter()
                .filter(|((k, g), rec)| matches(*k, *g, rec))
                .map(|(&(k, g), _)| (k, g))
                .collect();
            for (key, generation) in keys {
                if let Some(grant) = state.grants.remove(&(key, generation)) {
                    if grant.role == DirectRole::Caller && grant.subscription.is_none() {
                        for &m in &grant.methods {
                            route_keys.push((
                                grant.token_handle,
                                m,
                                generation,
                                grant.conn.clone(),
                            ));
                        }
                    }
                    removed.push((key, generation, grant.conn));
                }
            }
            notify_daemon.then(|| state.online_client()).flatten()
        };
        if !route_keys.is_empty() {
            let mut routes = self.routes.write().unwrap();
            for (handle, method, generation, conn) in route_keys {
                if routes
                    .get(&(handle, method))
                    .is_some_and(|r| r.generation == generation && Arc::ptr_eq(&r.conn, &conn))
                {
                    routes.remove(&(handle, method));
                }
            }
        }
        for (key, generation, conn) in removed {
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
        let client = {
            let mut state = self.state.lock().unwrap();
            for (generation, key) in caller_keys.into_iter().chain(provider_keys) {
                if let Some(grant) = state.grants.remove(&(key, generation)) {
                    if grant.role == DirectRole::Caller && grant.subscription.is_none() {
                        for m in grant.methods {
                            route_keys.push((grant.token_handle, m));
                        }
                    }
                    aborts.push((key, generation));
                }
            }
            state.online_client()
        };
        if !route_keys.is_empty() {
            let mut routes = self.routes.write().unwrap();
            for rk in route_keys {
                if routes.get(&rk).is_some_and(|r| Arc::ptr_eq(&r.conn, conn)) {
                    routes.remove(&rk);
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
            let mut state = self.state.lock().unwrap();
            state.daemon_online = false;
            state.daemon_client = None;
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
        self.detach_matching(
            |_, _, g| g.role == DirectRole::Caller && g.token_handle == handle,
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
        self.detach_matching(
            |_, _, g| {
                g.role == DirectRole::Provider
                    && g.service == service
                    && methods.iter().any(|m| g.methods.contains(m))
            },
            "local_detach",
            err(ErrorCode::StaleHandle, "direct grant released"),
            true,
        );
    }

    pub(in crate::engine::application) fn revoke_provider_service(&self, service: ServiceId) {
        self.detach_matching(
            |_, _, g| g.role == DirectRole::Provider && g.service == service,
            "local_detach",
            err(ErrorCode::StaleHandle, "direct grant released"),
            true,
        );
    }

    pub(in crate::engine::application) fn shutdown_all(&self) {
        self.on_control_disconnect(&err(ErrorCode::Disconnected, "application shut down"));
    }

    fn notify_daemon_attach_ack(&self, key: GrantKey, generation: u64) {
        let client = self.state.lock().unwrap().online_client();
        if let Some(client) = client {
            let _ = client.submit(Command::DirectAttachAck { key, generation });
        }
    }

    fn notify_daemon_detach(&self, key: GrantKey, generation: u64, reason: Error) {
        let client = self.state.lock().unwrap().online_client();
        if let Some(client) = client {
            let _ = client.submit(Command::DirectDetach {
                key,
                generation,
                reason: reason.to_ipc(),
            });
        }
    }
}
