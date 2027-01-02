//! Direct connection soft-drain, grant detach, and teardown/failure handling.

use super::*;

pub(super) enum DetachedItem {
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

#[allow(clippy::too_many_arguments)]
pub(super) fn install_grant_on_connection(
    conn: &Arc<DirectConnection>,
    app: &Arc<Inner>,
    grant: DirectGrant,
    role: DirectRole,
    key: GrantKey,
    generation: u64,
    service: ServiceId,
    token_handle: u64,
    methods: &HashSet<u16>,
) -> Result<(), Error> {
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
                .install_slot(generation, key, service, methods);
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
    Ok(())
}

pub(super) fn spawn_detach_retry_loop(
    retries: Arc<Mutex<DetachRetryState>>,
    notify: Arc<tokio::sync::Notify>,
    io: &tokio::runtime::Handle,
) {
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
            let Some((batch_gen, batch)) = retries.lock().take_batch() else {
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
                    Err(err) if err.code == ErrorCode::ResourceExhausted => {
                        any_requeued = true;
                        requeue.push(((k, gen_id), (cli, err_reason)));
                    }
                    Err(_) => {}
                }
            }
            match retries
                .lock()
                .finish_batch(batch_gen, &attempted_keys, requeue)
            {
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
                        backoff = (backoff * 2).min(Duration::from_millis(100));
                    } else {
                        backoff = Duration::from_millis(5);
                    }
                }
            }
        }
    });
}

impl DirectConnection {
    /// Enter soft-drain for a caller grant (`trace --include-direct`): stop
    /// accepting new method submissions while letting already-submitted RR/FF
    /// calls finish cleanly on the existing `socketpair`.
    pub(super) fn begin_caller_soft_drain(
        self: &Arc<Self>,
        key: GrantKey,
        generation: u64,
        reason: Error,
    ) {
        {
            let mut submit = self.submit.lock();
            if self.closed.load(Ordering::Acquire) || !submit.core.begin_soft_drain(generation) {
                return;
            }
            submit
                .soft_draining_reasons
                .insert(generation, (key, reason));
        }
        self.try_complete_soft_drain(generation);
    }

    pub(super) fn finish_queued_write(self: &Arc<Self>, generation: u64) {
        let (should_check, transport_err, deferred_close) = {
            let mut submit = self.submit.lock();
            submit.core.record_write_finished(generation);
            let mut transport_err = None;
            let mut deferred_close = None;
            if submit.core.outstanding_write_count(generation) == 0 {
                submit.hard_revoked_writes.remove(&generation);
                if submit.deferred_grant_drains.remove(&generation)
                    && let Err(e) = self.enqueue_grant_drained_locked(&mut submit, generation)
                {
                    transport_err = Some(e);
                }
                if submit.core.is_empty() && !submit.core.has_any_outstanding_writes() {
                    deferred_close = submit.deferred_local_close.take();
                }
            }
            (
                submit.core.has_soft_draining(),
                transport_err,
                deferred_close,
            )
        };
        if let Some(err) = transport_err {
            self.fail_all("control_write_error", err);
            return;
        }
        if let Some(reason) = deferred_close {
            self.fail_all("local_detach", reason);
            return;
        }
        if should_check {
            self.try_complete_soft_drain(generation);
        }
    }

    pub(super) fn try_complete_soft_drain(self: &Arc<Self>, generation: u64) {
        let completed = {
            let mut submit = self.submit.lock();
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            let Some((submit_empty, _still_draining)) =
                submit.core.try_complete_soft_drain(generation)
            else {
                return;
            };
            let Some((key, reason)) = submit.soft_draining_reasons.remove(&generation) else {
                return;
            };
            let had_grant = submit.grants.remove(&generation).is_some();
            // Schedule reliable in-band FIFO `GrantDrained` atomically under
            // the same `submit` lock so `grant_drain_obligations()` never dips
            // between removing `submit.grants` and queuing the drain frame.
            let drain_err = if !submit_empty && self.role == DirectRole::Caller && had_grant {
                self.enqueue_grant_drained_locked(&mut submit, generation)
                    .err()
            } else {
                None
            };
            (key, submit_empty, reason, drain_err)
        };
        let (key, submit_empty, reason, drain_err) = completed;
        if let Some(manager) = self.manager.upgrade() {
            manager.on_grant_drain_completed(key, generation);
        }
        if let Some(e) = drain_err {
            self.fail_all("control_write_error", e);
            return;
        }
        let close_socket = submit_empty && self.provider.lock().core.is_empty();
        if close_socket {
            self.fail_all("soft_drain_complete", reason);
        }
    }

    pub(super) fn handle_peer_grant_drained(self: &Arc<Self>, generation: u64) {
        let out = self.detach_grant_preserving_ff(generation);
        if let Some(manager) = self.manager.upgrade() {
            if let Some((key, gen_id, active_ff)) = out.retained_ff {
                manager.register_ff_draining(key, gen_id, Arc::downgrade(self), active_ff);
            }
            manager.remove_grant_by_generation(self, generation);
        }
        let reason = Self::disconnected_err();
        // Do NOT close the shared socketpair when `out.is_empty`: callers only
        // emit in-band `GrantDrained` while retaining at least one sibling grant
        // on this socketpair. That sibling grant's control-lane `DirectAttach`
        // (`fd = None`) may still be in flight to this provider; tearing down
        // the socket here would reject the incoming attach and break active
        // caller grants. When the caller detaches its final grant it closes its
        // half of the socketpair, terminating this connection cleanly via EOF.
        for (id, call) in out.calls {
            call.deliver.commit_error(id, reason.clone());
        }
        for ack in out.acks {
            ack.finish(Err(reason.clone()));
        }
    }

    pub(super) fn detach_grant_preserving_ff(&self, generation: u64) -> DetachedGrantOutcome {
        self.detach_grant_inner(generation, false, false, None, None)
    }

    pub(super) fn detach_grant_with_policy(
        &self,
        generation: u64,
        enqueue_drain_if_shared: bool,
        hard_revoke_reason: Option<Error>,
        defer_local_close_reason: Option<Error>,
    ) -> DetachedGrantOutcome {
        self.detach_grant_inner(
            generation,
            true,
            enqueue_drain_if_shared,
            hard_revoke_reason,
            defer_local_close_reason,
        )
    }

    fn detach_grant_inner(
        &self,
        generation: u64,
        revoke_authority: bool,
        enqueue_drain_if_shared: bool,
        hard_revoke_reason: Option<Error>,
        defer_local_close_reason: Option<Error>,
    ) -> DetachedGrantOutcome {
        let (submit_empty, defer_close, drain_transport_err, calls, acks) = {
            let mut submit = self.submit.lock();
            submit.soft_draining_reasons.remove(&generation);
            let had_grant = submit.grants.remove(&generation).is_some();
            let (submit_empty, call_ids, ack_ids) = submit.core.detach_grant(generation);
            let client = submit.client.upgrade();
            let mut calls = Vec::with_capacity(call_ids.len());
            for id in call_ids {
                if let Some(call) = submit.pending_deliveries.remove(&id) {
                    if let Some(ref c) = client {
                        c.remove_direct_deadline(call.deadline, id);
                    }
                    calls.push((id, call));
                }
            }
            let mut acks = Vec::with_capacity(ack_ids.len());
            for id in ack_ids {
                if let Some(ack) = submit.pending_acks.remove(&id) {
                    acks.push(ack);
                }
            }
            let gen_has_writes = submit.core.outstanding_write_count(generation) > 0;
            if let Some(revoke_err) = hard_revoke_reason
                && gen_has_writes
            {
                submit.hard_revoked_writes.insert(generation, revoke_err);
            }
            let mut defer_close = false;
            let mut drain_transport_err = None;
            if self.role == DirectRole::Caller {
                if !submit_empty {
                    // On a shared live socketpair, normal caller detach
                    // (`local_detach` or daemon-relayed normal close) schedules
                    // an in-band FIFO `GrantDrained` frame strictly after all
                    // queued write jobs of `generation` finish. Hard authority
                    // revocations are delivered to both peers by the daemon and
                    // do not emit a redundant `GrantDrained`.
                    if enqueue_drain_if_shared
                        && had_grant
                        && !submit.core.is_closed()
                        && !self.closed.load(Ordering::Acquire)
                    {
                        if gen_has_writes {
                            submit.deferred_grant_drains.insert(generation);
                        } else if let Err(e) =
                            self.enqueue_grant_drained_locked(&mut submit, generation)
                        {
                            drain_transport_err = Some(e);
                        }
                    }
                } else if let Some(close_reason) = defer_local_close_reason
                    && submit.core.has_any_outstanding_writes()
                {
                    submit.deferred_local_close = Some(close_reason);
                    defer_close = true;
                }
            }
            (submit_empty, defer_close, drain_transport_err, calls, acks)
        };
        let (provider_empty, retained_ff) = self
            .provider
            .lock()
            .detach_slot(generation, revoke_authority);
        self.attached.notify_waiters();
        DetachedGrantOutcome {
            is_empty: submit_empty && provider_empty,
            defer_close,
            drain_transport_err,
            calls,
            acks,
            retained_ff,
        }
    }

    pub(super) fn begin_caller_detach_drain(
        &self,
        generation: u64,
    ) -> Option<Vec<Arc<AckCompletion>>> {
        let acks = {
            let mut submit = self.submit.lock();
            if submit.core.is_closed()
                || self.closed.load(Ordering::Acquire)
                || !submit
                    .grants
                    .get(&generation)
                    .is_some_and(|g| !g.fire_and_forget.is_empty())
            {
                return None;
            }
            let ack_ids = submit.core.drain_acks_for_generation(generation);
            let mut acks = Vec::with_capacity(ack_ids.len());
            for id in ack_ids {
                if let Some(ack) = submit.pending_acks.remove(&id) {
                    acks.push(ack);
                }
            }
            acks
        };
        let mut provider = self.provider.lock();
        if !provider.close_peer_detached(generation) {
            return None;
        }
        Some(acks)
    }

    pub(super) fn fail_all(self: &Arc<Self>, stage: &str, reason: Error) {
        // Peer-side socket teardown or write EPIPE/ECONNRESET while the caller
        // departs is not an authority revocation; already-admitted Fire-and-Forget
        // work retains its authority gate until completion or an explicit local/
        // daemon hard revocation (`daemon_detach`, `control_disconnect`, etc.).
        let peer_closed = matches!(
            stage,
            "read_error"
                | "caller_detach_drain"
                | "one_way_write"
                | "writer_error"
                | "reply_write_error"
                | "provider_error_reply"
        );
        if self.closed.swap(true, Ordering::AcqRel) {
            if !peer_closed {
                self.provider.lock().close_all_gates();
            }
            return;
        }
        self.stop.send_replace(true);
        self.output.shutdown_both();
        let DrainedDirectSubmit {
            keys: caller_keys,
            calls,
            acks,
        } = self.submit.lock().drain_all();
        let (provider_keys, retained_ff) = self.provider.lock().fail_all(peer_closed);

        let expected_teardown = matches!(
            stage,
            "local_detach" | "daemon_detach" | "caller_detach_drain" | "soft_drain_complete"
        );
        if expected_teardown {
            app_log::debug(
                "sdk.direct",
                format_args!(
                    "boot={} session={} app={} peer={} stage={stage} error={:?} caller_grants={} provider_grants={} pending_calls={}",
                    self.owner_boot,
                    self.owner_session,
                    self.owner_app,
                    self.peer_app,
                    reason.code,
                    caller_keys.len(),
                    provider_keys.len(),
                    calls.len()
                ),
            );
        } else {
            static FAIL_ALL_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = FAIL_ALL_RATE.check() {
                app_log::warn(
                    "sdk.direct",
                    format_args!(
                        "boot={} session={} app={} peer={} stage={stage} error={:?} detail={} caller_grants={} provider_grants={} pending_calls={}{}",
                        self.owner_boot,
                        self.owner_session,
                        self.owner_app,
                        self.peer_app,
                        reason.code,
                        reason.message,
                        caller_keys.len(),
                        provider_keys.len(),
                        calls.len(),
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }

        if let Some(manager) = self.manager.upgrade() {
            manager.on_connection_failed(
                self,
                caller_keys,
                provider_keys,
                retained_ff,
                (stage != "daemon_detach" && stage != "soft_drain_complete")
                    .then_some(reason.clone()),
            );
        }
        for (id, call) in calls {
            call.deliver.commit_error(id, reason.clone());
        }
        for ack in acks {
            ack.finish(Err(reason.clone()));
        }
    }
}
