use super::*;

impl SimWorld {
    pub(super) fn new(
        boot: u64,
        contracts: SimContracts,
        registry_quota_bytes: usize,
        calls_quota_bytes: usize,
        quota_chunk_bytes: usize,
    ) -> Self {
        let base = Instant::now();
        let clock = SharedVirtualClock::new();
        let allow_direct = Arc::new(AtomicBool::new(true));
        let runtime = Arc::new(Runtime::with_config(
            boot,
            RuntimeConfig {
                worker_count: 4,
                registry_quota_bytes,
                calls_quota_bytes,
                quota_chunk_bytes,
                clock: Some(clock.instant_adapter(base)),
                ..RuntimeConfig::default()
            },
        ));
        runtime.set_authorizer(Box::new(ToggleAuthorizer {
            allow_direct: Arc::clone(&allow_direct),
        }));
        Self {
            runtime,
            contracts,
            clock,
            allow_direct,
            apps: Vec::new(),
            network_sessions: Vec::new(),
            remote_proxies: HashMap::new(),
            discovered_remotes: HashSet::new(),
            next_app_seq: 1,
            ledger: CallLedger::default(),
            trace: TraceLog::new(),
        }
    }

    pub(super) fn advance_time(&self, delta_ms: u64) {
        self.clock.advance_ms(delta_ms);
    }

    pub(super) fn record_trace_step(&mut self, step: usize, action: &str) {
        let snap = self.runtime.inspect();
        self.trace.record(TraceEntry {
            step,
            node: "runtime".into(),
            time: self.clock.now(),
            identity: format!("apps={}", self.apps.len()),
            action: action.to_owned(),
            outcome: format!(
                "calls={}/{} qrej={}",
                self.ledger.completed.len(),
                self.ledger.submitted.len(),
                self.ledger.quota_rejections
            ),
            resources: BTreeMap::from([
                ("active_sessions".into(), snap.active_sessions as u64),
                (
                    "registry_used".into(),
                    snap.registry_quota.total_shard_used_bytes as u64,
                ),
                (
                    "calls_used".into(),
                    snap.calls_quota.total_shard_used_bytes as u64,
                ),
                ("discovered".into(), snap.discovered_count as u64),
            ]),
        });
    }

    pub(super) fn peer_identity(seq: u64) -> PeerIdentity {
        let mut token = [0u8; 32];
        token[..8].copy_from_slice(&seq.to_le_bytes());
        token[8..16].copy_from_slice(&(!seq).to_le_bytes());
        token[16..24].copy_from_slice(&seq.rotate_left(17).to_le_bytes());
        token[24..].copy_from_slice(&(!seq).rotate_right(13).to_le_bytes());
        PeerIdentity {
            uid: 1000,
            gid: 1000,
            pid: Some(20_000 + (seq as u32)),
            instance_token: Some(token),
        }
    }

    pub(super) fn send_command(
        runtime: &Runtime,
        session: &SessionHandle,
        id: u64,
        command: Command,
    ) {
        let attachments = runtime.handle(
            session,
            Request {
                id,
                session: Some(session.session()),
                command,
            },
        );
        for plan in attachments {
            let pair = plan.socket_pair();
            runtime.finish_direct_attachment(plan, pair);
        }
    }

    pub(super) fn drain_all_receivers(&mut self) {
        // First let runtime evict any session whose outbound queue overflowed.
        self.runtime.drain_failed_sessions();

        for app in &mut self.apps {
            let sid = app.handle.id();
            while let Ok(msg) = app.rx.try_recv() {
                match msg {
                    ServerMessage::Result { id, result } => {
                        app.in_flight_calls.remove(&id);
                        self.ledger.record_result(sid, id, result);
                    }
                    ServerMessage::Event(event) => match event {
                        Event::Invocation {
                            token,
                            payload,
                            fire_and_forget,
                            ..
                        } => {
                            app.invocations.push(ReceivedInvocation {
                                token,
                                payload,
                                fire_and_forget,
                            });
                        }
                        Event::DirectAttach { grant, .. } => {
                            self.ledger.direct_attaches_observed += 1;
                            app.direct_grants.insert(grant.key, grant);
                        }
                        Event::DirectDetach { key, .. } => {
                            self.ledger.direct_detaches_observed += 1;
                            app.direct_grants.remove(&key);
                        }
                        Event::Notification { .. } => {
                            app.notifications_received += 1;
                        }
                        Event::InspectCallback { token } => {
                            let op = app.next_op();
                            Self::send_command(
                                &self.runtime,
                                &app.handle,
                                op,
                                Command::CallbackObservation {
                                    token,
                                    state: someipx_ipc::CallbackState::NotTracked,
                                },
                            );
                        }
                        _ => {}
                    },
                }
            }
        }

        for (net_handle, net_rx, _) in &mut self.network_sessions {
            let sid = net_handle.id();
            while let Ok(msg) = net_rx.try_recv() {
                if let ServerMessage::Result { id, result } = msg {
                    self.ledger.record_result(sid, id, result);
                }
            }
        }

        for proxy in self.remote_proxies.values_mut() {
            let sid = proxy.handle.id();
            while let Ok(msg) = proxy.rx.try_recv() {
                match msg {
                    ServerMessage::Result { id, result } => {
                        self.ledger.record_result(sid, id, result);
                    }
                    ServerMessage::Event(Event::Invocation {
                        token,
                        payload,
                        fire_and_forget,
                        ..
                    }) => {
                        proxy.invocations.push(ReceivedInvocation {
                            token,
                            payload,
                            fire_and_forget,
                        });
                    }
                    _ => {}
                }
            }
        }

        self.runtime.drain_failed_sessions();
    }

    pub(super) fn exec_sync(
        runtime: &Runtime,
        app: &mut AppState,
        ledger: &mut CallLedger,
        command: Command,
    ) -> Option<Result<Reply, Error>> {
        let op = app.next_op();
        let sid = app.handle.id();
        Self::send_command(runtime, &app.handle, op, command);
        let mut outcome = None;
        while let Ok(msg) = app.rx.try_recv() {
            match msg {
                ServerMessage::Result { id, result } => {
                    app.in_flight_calls.remove(&id);
                    if id == op {
                        if let Err(err) = &result
                            && err.code == ErrorCode::ResourceExhausted
                            && err.resource_cause == Some(ResourceCause::BytesExhausted)
                        {
                            ledger.quota_rejections += 1;
                        }
                        outcome = Some(result);
                    } else {
                        ledger.record_result(sid, id, result);
                    }
                }
                ServerMessage::Event(event) => match event {
                    Event::Invocation {
                        token,
                        payload,
                        fire_and_forget,
                        ..
                    } => {
                        app.invocations.push(ReceivedInvocation {
                            token,
                            payload,
                            fire_and_forget,
                        });
                    }
                    Event::DirectAttach { grant, .. } => {
                        ledger.direct_attaches_observed += 1;
                        app.direct_grants.insert(grant.key, grant);
                    }
                    Event::DirectDetach { key, .. } => {
                        ledger.direct_detaches_observed += 1;
                        app.direct_grants.remove(&key);
                    }
                    Event::Notification { .. } => {
                        app.notifications_received += 1;
                    }
                    _ => {}
                },
            }
        }
        outcome
    }

    pub(super) fn assert_step_invariants(&mut self, context: &str) {
        self.drain_all_receivers();
        let snap = self.runtime.inspect();

        assert_eq!(
            snap.orphan_in_flight_ops, 0,
            "[{context}] mismatch between SessionRecord.admission.in_flight_ops and DomainShard.calls: {snap:?}"
        );
        assert_eq!(
            snap.registry_quota.total_shard_used_bytes,
            snap.registry_quota.exact_live_charged_bytes,
            "[{context}] registry quota used bytes diverged from live resource reservations: {snap:?}"
        );
        assert_eq!(
            snap.registry_quota.global_leased_bytes, snap.registry_quota.total_shard_reserved_bytes,
            "[{context}] global registry ShardedQuota leased diverged from shard reservations: {snap:?}"
        );
        assert!(
            snap.registry_quota.global_leased_bytes <= snap.registry_quota.limit_bytes,
            "[{context}] registry ShardedQuota exceeded ceiling: {snap:?}"
        );

        assert_eq!(
            snap.calls_quota.total_shard_used_bytes, snap.calls_quota.exact_live_charged_bytes,
            "[{context}] calls quota used bytes diverged from live pending calls: {snap:?}"
        );
        assert_eq!(
            snap.calls_quota.global_leased_bytes, snap.calls_quota.total_shard_reserved_bytes,
            "[{context}] global calls ShardedQuota leased diverged from shard reservations: {snap:?}"
        );
        assert!(
            snap.calls_quota.global_leased_bytes <= snap.calls_quota.limit_bytes,
            "[{context}] calls ShardedQuota exceeded ceiling: {snap:?}"
        );

        for shard in &snap.shards {
            assert_eq!(
                shard.registry_used_bytes, shard.exact_resource_charged_bytes,
                "[{context}] shard {} registry_lease.used mismatch",
                shard.shard_id
            );
            assert!(shard.registry_used_bytes <= shard.registry_reserved_bytes);
            if shard.registry_used_bytes == 0 {
                assert_eq!(
                    shard.registry_reserved_bytes, 0,
                    "[{context}] shard {} retained reserved registry chunk with 0 used bytes",
                    shard.shard_id
                );
            }
            assert_eq!(
                shard.calls_used_bytes, shard.exact_call_charged_bytes,
                "[{context}] shard {} calls_lease.used mismatch",
                shard.shard_id
            );
            assert!(shard.calls_used_bytes <= shard.calls_reserved_bytes);
            if shard.calls_used_bytes == 0 {
                assert_eq!(
                    shard.calls_reserved_bytes, 0,
                    "[{context}] shard {} retained reserved calls chunk with 0 used bytes",
                    shard.shard_id
                );
            }
            assert_eq!(
                shard.zombie_session_references, 0,
                "[{context}] shard {} contains zombie session references: {shard:?}",
                shard.shard_id
            );
            assert_eq!(
                shard.dangling_token_references, 0,
                "[{context}] shard {} contains residual dangling token references: {shard:?}",
                shard.shard_id
            );
            assert_eq!(
                shard.orphan_direct_grants, 0,
                "[{context}] shard {} contains orphan direct grants: {shard:?}",
                shard.shard_id
            );
            assert_eq!(
                shard.index_inconsistencies, 0,
                "[{context}] shard {} internal routing/provider/subscription index inconsistency: {shard:?}",
                shard.shard_id
            );
        }
    }
}
