use super::*;

impl SimWorld {
    pub(super) fn reply_or_cancel_step(&mut self, rng: &mut Prng) {
        if rng.bool_pct(45) {
            // Cancel an in-flight call (or exercise stale/out-of-order cancel).
            for offset in 0..self.apps.len() {
                let idx = (offset + rng.range(self.apps.len().max(1))) % self.apps.len();
                if let Some(&target_op) = self.apps[idx].in_flight_calls.iter().next() {
                    let cancel_op = self.apps[idx].next_op();
                    let deadline_elapsed = rng.bool_pct(35);
                    Self::send_command(
                        &self.runtime,
                        &self.apps[idx].handle,
                        cancel_op,
                        Command::Cancel {
                            operation: target_op,
                            deadline_elapsed,
                        },
                    );
                    return;
                }
            }
        }

        // Reply to a queued local invocation.
        for offset in 0..self.apps.len() {
            let idx = (offset + rng.range(self.apps.len().max(1))) % self.apps.len();
            if !self.apps[idx].invocations.is_empty() {
                let inv_idx = rng.range(self.apps[idx].invocations.len());
                let inv = self.apps[idx].invocations.swap_remove(inv_idx);
                if inv.fire_and_forget && rng.bool_pct(80) {
                    return;
                }
                let (msg_type, rc) = match rng.range(6) {
                    0..=2 => (message_type::RESPONSE, return_code::OK),
                    3 => (message_type::ERROR, return_code::NOT_OK),
                    4 => (message_type::ERROR, return_code::OK),
                    // PRS_SOMEIP_00191: TIMEOUT/NOT_REACHABLE are rejected as application replies.
                    _ => (message_type::RESPONSE, return_code::TIMEOUT),
                };
                let op = self.apps[idx].next_op();
                self.apps[idx].handle.record_ipc_written(inv.token);
                Self::send_command(
                    &self.runtime,
                    &self.apps[idx].handle,
                    op,
                    Command::Reply {
                        confirm: rng.bool_pct(50),
                        sdk_failure: None,
                        timing: None,
                        token: inv.token,
                        message_type: msg_type,
                        return_code: rc,
                        payload: inv.payload,
                        wire_prefix: None,
                    },
                );
                return;
            }
        }
    }

    pub(super) fn direct_grant_step(&mut self, rng: &mut Prng) {
        match rng.range(6) {
            0 => {
                // Acknowledge (valid, duplicate, or wrong peer) or detach an active direct grant.
                for idx in 0..self.apps.len() {
                    if let Some((&key, grant)) = self.apps[idx].direct_grants.iter().next() {
                        let generation = grant.generation;
                        let roll = rng.range(4);
                        if roll == 0 && self.apps.len() > 1 {
                            // Wrong-participant DirectAttachAck must be safely ignored.
                            let other = (idx + 1) % self.apps.len();
                            let op = self.apps[other].next_op();
                            Self::send_command(
                                &self.runtime,
                                &self.apps[other].handle,
                                op,
                                Command::DirectAttachAck { key, generation },
                            );
                        } else if roll <= 2 {
                            let op = self.apps[idx].next_op();
                            Self::send_command(
                                &self.runtime,
                                &self.apps[idx].handle,
                                op,
                                Command::DirectAttachAck { key, generation },
                            );
                        } else {
                            self.apps[idx].direct_grants.remove(&key);
                            let op = self.apps[idx].next_op();
                            Self::send_command(
                                &self.runtime,
                                &self.apps[idx].handle,
                                op,
                                Command::DirectDetach {
                                    key,
                                    generation,
                                    reason: Error::new(
                                        ErrorCode::Cancelled,
                                        "simulated peer detach",
                                    ),
                                },
                            );
                        }
                        break;
                    }
                }
            }
            1 => {
                let next = !self.allow_direct.load(Ordering::Acquire);
                self.allow_direct.store(next, Ordering::Release);
                self.runtime
                    .revalidate_direct_grants("policy toggled during simulation");
            }
            2 => {
                let target_dom =
                    self.contracts.domains[rng.range(self.contracts.domains.len())].clone();
                self.runtime.revoke_direct_grants(
                    move |info| info.service.domain == target_dom,
                    "selective",
                );
            }
            3 => {
                // Exercise trace `--include-direct` direct revocation + automatic resume on drop.
                let svc =
                    &self.contracts.sole_services[rng.range(self.contracts.sole_services.len())];
                if let Ok(win) =
                    self.runtime
                        .start_request_trace(svc.service_id, METHOD_RR_1, 1, true)
                {
                    let _ = win.finish();
                }
            }
            4 => {
                // Exercise simulated socketpair failure during attachment plan finish.
                let dom_idx = rng.range(self.contracts.domains.len());
                let (_, plans) = self.runtime.resume_domain(&self.contracts.domains[dom_idx]);
                for plan in plans {
                    self.runtime.finish_direct_attachment(
                        plan,
                        Err(std::io::Error::other("simulated socketpair failure")),
                    );
                }
            }
            _ => {
                self.allow_direct.store(true, Ordering::Release);
                self.runtime.set_authorizer(Box::new(ToggleAuthorizer {
                    allow_direct: Arc::clone(&self.allow_direct),
                }));
            }
        }
    }

    pub(super) fn remote_and_network_step(&mut self, rng: &mut Prng) {
        let dom_idx = rng.range(self.contracts.domains.len());
        let remote_svc = self.contracts.remote_services[dom_idx].clone();

        match rng.range(6) {
            0 => {
                // Announce or withdraw remote service discovery & transport readiness.
                let avail = rng.bool_pct(70);
                if self
                    .runtime
                    .discovered(remote_svc.clone(), 3, avail)
                    .is_ok()
                {
                    if avail {
                        self.discovered_remotes.insert(remote_svc.clone());
                    } else {
                        self.discovered_remotes.remove(&remote_svc);
                    }
                }
                self.runtime.discovery_status(remote_svc.clone(), avail);
                self.runtime
                    .set_transport_ready(remote_svc, avail && rng.bool_pct(85));
            }
            1 => {
                // Reconcile remote proxy session when local interest exists.
                if let Some(period) = self.runtime.used_service_period(&remote_svc)
                    && !self.remote_proxies.contains_key(&remote_svc)
                {
                    let (tx, rx) = runtime_channel(256);
                    let seq = self.next_app_seq;
                    self.next_app_seq += 1;
                    if let Ok(proxy_handle) = self.runtime.attach_remote_proxy(
                        format!("remote-proxy-{seq}"),
                        tx,
                        &self.contracts.remote_proxy_docs[dom_idx],
                        period,
                    ) {
                        Self::send_command(
                            &self.runtime,
                            &proxy_handle,
                            1,
                            Command::RegisterMethod {
                                service: remote_svc.clone(),
                                method: METHOD_RR_1,
                            },
                        );
                        Self::send_command(
                            &self.runtime,
                            &proxy_handle,
                            2,
                            Command::RegisterMethod {
                                service: remote_svc.clone(),
                                method: METHOD_FF_2,
                            },
                        );
                        Self::send_command(
                            &self.runtime,
                            &proxy_handle,
                            3,
                            Command::Provide {
                                service: remote_svc.clone(),
                            },
                        );
                        self.remote_proxies.insert(
                            remote_svc,
                            RemoteProxyState {
                                handle: proxy_handle,
                                rx,
                                next_op_id: 4,
                                invocations: Vec::new(),
                            },
                        );
                    }
                } else if rng.bool_pct(30)
                    && let Some(proxy) = self.remote_proxies.remove(&remote_svc)
                {
                    self.ledger.mark_caller_disconnected(proxy.handle.id());
                    self.runtime.disconnect(&proxy.handle);
                }
            }
            2 => {
                // Complete or fail a pending remote proxy call.
                if let Some(proxy) = self.remote_proxies.get_mut(&remote_svc)
                    && let Some(inv) = proxy.invocations.pop()
                {
                    if inv.fire_and_forget {
                        let outcome = if rng.bool_pct(80) {
                            Ok(())
                        } else {
                            Err(Error::new(ErrorCode::Unavailable, "simulated UDP drop"))
                        };
                        self.runtime.complete_send(inv.token, outcome);
                    } else if rng.bool_pct(75) {
                        let op = proxy.next_op_id;
                        proxy.next_op_id += 1;
                        Self::send_command(
                            &self.runtime,
                            &proxy.handle,
                            op,
                            Command::Reply {
                                confirm: false,
                                sdk_failure: None,
                                timing: None,
                                token: inv.token,
                                message_type: message_type::RESPONSE,
                                return_code: return_code::OK,
                                payload: inv.payload,
                                wire_prefix: None,
                            },
                        );
                    } else {
                        self.runtime.fail_request(
                            inv.token,
                            Error::new(ErrorCode::Disconnected, "remote TCP reset"),
                        );
                    }
                }
            }
            3 => {
                // Drive remote subscription status and deliver inbound remote notification.
                let state = if rng.bool_pct(75) {
                    SubscriptionState::Active
                } else {
                    SubscriptionState::WaitingService
                };
                self.runtime
                    .network_subscription_status(&remote_svc, &[EVENT_1], state, None);
                if state == SubscriptionState::Active {
                    self.runtime.deliver_network_notification(
                        remote_svc,
                        EVENT_1,
                        None,
                        Payload::from(vec![0x7e; 5]),
                        None,
                    );
                }
            }
            4 => {
                // Attach or disconnect a NetworkIngress adapter session and dispatch an inbound call.
                if self.network_sessions.len() < 3 && rng.bool_pct(65) {
                    let (tx, rx) = runtime_channel(128);
                    let seq = self.next_app_seq;
                    self.next_app_seq += 1;
                    if let Ok(net) = self.runtime.attach_network(format!("net-in-{seq}"), tx) {
                        self.network_sessions.push((net, rx, 1));
                    }
                }
                if !self.network_sessions.is_empty() {
                    let n_idx = rng.range(self.network_sessions.len());
                    let target_svc = self.contracts.sole_services[dom_idx].clone();
                    let op = self.network_sessions[n_idx].2;
                    self.network_sessions[n_idx].2 += 1;
                    let sid = self.network_sessions[n_idx].0.id();
                    self.ledger.record_call_submitted(sid, op);
                    let _ = self.runtime.handle_inbound(
                        &self.network_sessions[n_idx].0,
                        Request {
                            id: op,
                            session: Some(self.network_sessions[n_idx].0.session()),
                            command: Command::Call {
                                service: target_svc,
                                method: METHOD_RR_1,
                                payload: Payload::from(vec![0x33; 4]),
                                timeout_ms: 80,
                                fire_and_forget: false,
                                wire_prefix: None,
                            },
                        },
                        RequestOrigin::Network {
                            transport: someipx_ipc::RequestTransport::Udp,
                            peer: "127.0.0.1:30509".parse().unwrap(),
                            client_id: 0x0102,
                            session_id: (op as u16).max(1),
                        },
                        None,
                    );
                }
            }
            _ => {
                if !self.network_sessions.is_empty() {
                    let n_idx = rng.range(self.network_sessions.len());
                    let (net, mut rx, _) = self.network_sessions.swap_remove(n_idx);
                    let sid = net.id();
                    self.runtime.disconnect(&net);
                    while let Ok(msg) = rx.try_recv() {
                        if let ServerMessage::Result { id, result } = msg {
                            self.ledger.record_result(sid, id, result);
                        }
                    }
                    self.ledger.mark_caller_disconnected(sid);
                }
            }
        }
    }

    pub(super) fn domain_pause_resume_step(&mut self, rng: &mut Prng) {
        let dom = self.contracts.domains[rng.range(self.contracts.domains.len())].clone();
        match rng.range(4) {
            0 => {
                let _ = self.runtime.pause_domain(&dom);
                assert!(self.runtime.is_domain_paused(&dom));
            }
            1 => {
                let (_changed, plans) = self.runtime.resume_domain(&dom);
                for plan in plans {
                    let pair = plan.socket_pair();
                    self.runtime.finish_direct_attachment(plan, pair);
                }
                assert!(!self.runtime.is_domain_paused(&dom));
            }
            2 => self.runtime.set_domain_online(&dom, false),
            _ => self.runtime.set_domain_online(&dom, true),
        }
    }

    pub(super) fn quota_saturation_burst_step(&mut self, rng: &mut Prng) {
        // Temporarily attach a burst session (or use an existing dynamic session) and
        // allocate resources across all 4 shards until registry ShardedQuota saturates,
        // then release the burst handles and confirm clean recovery.
        let (tx, mut rx) = runtime_channel(256);
        let seq = self.next_app_seq;
        self.next_app_seq += 1;
        let Ok(burst) = self.runtime.attach(format!("quota-burst-{seq}"), tx) else {
            return;
        };
        let mut allocated = Vec::new();
        let mut op = 1u64;
        for step in 0..64usize {
            let dom = &self.contracts.domains[step % self.contracts.domains.len()];
            let svc = ServiceKey {
                domain: dom.clone(),
                service_id: 0x6000 + (step as u16),
                instance_id: 1,
                major: 1,
            };
            Self::send_command(
                &self.runtime,
                &burst,
                op,
                Command::Use {
                    service: svc.clone(),
                },
            );
            op += 1;
            let mut hit_saturation = false;
            while let Ok(msg) = rx.try_recv() {
                if let ServerMessage::Result { result, .. } = msg {
                    match result {
                        Ok(Reply::Handle { handle }) => allocated.push(handle),
                        Err(err)
                            if err.code == ErrorCode::ResourceExhausted
                                && err.resource_cause == Some(ResourceCause::BytesExhausted) =>
                        {
                            self.ledger.quota_rejections += 1;
                            hit_saturation = true;
                        }
                        _ => {}
                    }
                }
            }
            if hit_saturation {
                break;
            }
        }
        // Check invariants right at peak byte-quota saturation!
        self.assert_step_invariants("peak_quota_saturation");

        if rng.bool_pct(50) {
            for handle in allocated {
                Self::send_command(&self.runtime, &burst, op, Command::Release { handle });
                op += 1;
                while rx.try_recv().is_ok() {}
            }
        }
        self.runtime.disconnect(&burst);
    }

    pub(super) fn virtual_clock_step(&mut self, rng: &mut Prng) {
        let delta = [5u64, 25, 90, 350, 5_100][rng.range(5)];
        self.advance_time(delta);
        if rng.bool_pct(70) {
            self.runtime.expire();
        } else {
            let shard = rng.range(self.runtime.shard_count());
            self.runtime.expire_shard(shard);
        }
        let _ = self.runtime.observer_snapshot(1);
    }

    pub(super) fn final_drain_and_verify(&mut self) {
        // 1. Advance virtual clock well past all pending call deadlines and DIRECT_ATTACH_FD_HOLD,
        //    expire all shards, and drain every live session's receiver so we can verify that
        //    100% of admitted calls on live sessions reached ONE and ONLY ONE terminal outcome.
        self.advance_time(120_000);
        self.runtime.expire();
        self.drain_all_receivers();
        self.ledger.assert_all_live_calls_terminated();

        // 2. Resume/online all domains and withdraw any discovered remote entries.
        for dom in self.contracts.domains.clone() {
            let (_, plans) = self.runtime.resume_domain(&dom);
            for plan in plans {
                let pair = plan.socket_pair();
                self.runtime.finish_direct_attachment(plan, pair);
            }
            self.runtime.set_domain_online(&dom, true);
        }
        for svc in self.discovered_remotes.drain().collect::<Vec<_>>() {
            let _ = self.runtime.discovered(svc.clone(), 3, false);
            self.runtime.discovery_status(svc, false);
        }

        // 3. Disconnect all remaining local apps, remote proxies, and network ingress sessions.
        for mut app in self.apps.drain(..) {
            let sid = app.handle.id();
            self.runtime.disconnect(&app.handle);
            while let Ok(msg) = app.rx.try_recv() {
                if let ServerMessage::Result { id, result } = msg {
                    self.ledger.record_result(sid, id, result);
                }
            }
        }
        for (_, mut proxy) in self.remote_proxies.drain() {
            let sid = proxy.handle.id();
            self.runtime.disconnect(&proxy.handle);
            while let Ok(msg) = proxy.rx.try_recv() {
                if let ServerMessage::Result { id, result } = msg {
                    self.ledger.record_result(sid, id, result);
                }
            }
        }
        for (net, mut rx, _) in self.network_sessions.drain(..) {
            let sid = net.id();
            self.runtime.disconnect(&net);
            while let Ok(msg) = rx.try_recv() {
                if let ServerMessage::Result { id, result } = msg {
                    self.ledger.record_result(sid, id, result);
                }
            }
        }

        // 4. Drain any queued network publications across all domains and run final expiry.
        for dom in &self.contracts.domains {
            let _ = self
                .runtime
                .take_network_publications(dom, usize::MAX, usize::MAX);
        }
        self.advance_time(10_000);
        self.runtime.expire();

        // 5. Assert complete zero-state across GlobalState and every DomainShard.
        let snap = self.runtime.inspect();
        assert_eq!(snap.active_sessions, 0, "leaked application sessions");
        assert_eq!(snap.active_network_sessions, 0, "leaked network sessions");
        assert_eq!(
            snap.total_in_flight_ops_recorded, 0,
            "leaked in-flight operations"
        );
        assert_eq!(snap.orphan_in_flight_ops, 0, "orphan in-flight operations");
        assert_eq!(
            snap.retained_field_bytes_total, 0,
            "leaked retained Field bytes"
        );
        assert_eq!(snap.discovered_count, 0, "leaked discovered service count");

        assert_eq!(
            snap.registry_quota.global_leased_bytes, 0,
            "registry ShardedQuota leaked leased bytes after drain: {snap:?}"
        );
        assert_eq!(snap.registry_quota.total_shard_reserved_bytes, 0);
        assert_eq!(snap.registry_quota.total_shard_used_bytes, 0);
        assert_eq!(snap.registry_quota.exact_live_charged_bytes, 0);

        assert_eq!(
            snap.calls_quota.global_leased_bytes, 0,
            "calls ShardedQuota leaked leased bytes after drain: {snap:?}"
        );
        assert_eq!(snap.calls_quota.total_shard_reserved_bytes, 0);
        assert_eq!(snap.calls_quota.total_shard_used_bytes, 0);
        assert_eq!(snap.calls_quota.exact_live_charged_bytes, 0);

        for shard in &snap.shards {
            assert_eq!(shard.resource_count, 0);
            assert_eq!(shard.pending_call_count, 0);
            assert_eq!(shard.call_deadline_heap_len, 0);
            assert_eq!(shard.access_token_count, 0);
            assert_eq!(shard.access_child_count, 0);
            assert_eq!(shard.direct_grant_count, 0);
            assert_eq!(shard.unacked_direct_fd_count, 0);
            assert_eq!(shard.network_publication_items, 0);
            assert_eq!(shard.network_publication_bytes, 0);
            assert_eq!(shard.zombie_session_references, 0);
            assert_eq!(shard.dangling_token_references, 0);
            assert_eq!(shard.orphan_direct_grants, 0);
            assert_eq!(shard.index_inconsistencies, 0);
        }
    }
}
