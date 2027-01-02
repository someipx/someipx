//! 1:1 direct connection grant installation, detach retry loop, and teardown/failure handling.

use super::*;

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
    submit.client = Arc::downgrade(&app.client());
    let ff_methods: std::collections::BTreeSet<u16> =
        grant.fire_and_forget.iter().copied().collect();
    submit.grant = Some(Arc::new(grant));

    let installed = match role {
        DirectRole::Provider => {
            let ok = submit.core.install_grant(generation, None);
            if ok {
                conn.provider
                    .lock()
                    .install_slot(generation, key, service, methods);
            }
            ok
        }
        DirectRole::Caller => submit.core.install_grant(
            generation,
            Some(DirectCallerSlot {
                key: to_proto_grant_key(key),
                token_handle: HandleId(token_handle),
                methods: methods.iter().copied().collect(),
                fire_and_forget: ff_methods,
                active: true,
            }),
        ),
    };
    if !installed {
        return Err(DirectConnection::disconnected_err());
    }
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
    pub(super) fn finish_queued_write(self: &Arc<Self>) {
        let deferred_close = {
            let mut submit = self.submit.lock();
            submit.core.record_write_finished();
            if submit.core.outstanding_writes() == 0 {
                submit.deferred_local_close.take()
            } else {
                None
            }
        };
        if let Some(reason) = deferred_close {
            self.fail_all("local_detach", reason);
        }
    }

    /// Normal caller-side release (`release_service` / `unsubscribe`):
    /// stops new submissions and fails pending RR calls immediately; if
    /// already-accepted one-way frames are still flushing from `send_queue`,
    /// defers closing the 1:1 socket until the writer finishes them so the
    /// provider reads them in FIFO order before EOF.
    pub(super) fn begin_caller_local_close(self: &Arc<Self>, reason: Error) {
        let (calls, defer_close) = {
            let mut submit = self.submit.lock();
            if submit.core.is_closed() || self.closed.load(Ordering::Acquire) {
                return;
            }
            let call_ids = submit.core.deactivate_caller_slot();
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
            let defer = submit.core.outstanding_writes() > 0;
            if defer {
                submit.deferred_local_close = Some(reason.clone());
            }
            (calls, defer)
        };
        for (id, call) in calls {
            call.deliver.commit_error(id, reason.clone());
        }
        if !defer_close {
            self.fail_all("local_detach", reason);
        }
    }

    /// Provider-side handling of normal caller token release (`StaleHandle` /
    /// `Disconnected`): if this 1:1 grant authorizes FF methods, close the RR
    /// entrance and fail pending RR ACKs while leaving the socket open so the
    /// reader drains already-buffered FF frames until FIFO EOF.
    pub(super) fn begin_caller_detach_drain(
        &self,
        generation: u64,
    ) -> Option<Vec<Arc<AckCompletion>>> {
        let acks = {
            let mut submit = self.submit.lock();
            if submit.core.is_closed()
                || self.closed.load(Ordering::Acquire)
                || !submit
                    .grant
                    .as_ref()
                    .is_some_and(|g| g.generation == generation && !g.fire_and_forget.is_empty())
            {
                return None;
            }
            let ack_ids = submit.core.drain_acks();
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
        // Drain pending calls/acks BEFORE shutting down the socket so any reader
        // task waking on EOF and dropping `ClaimedWaiter` cannot race to deliver
        // `Disconnected` ahead of this caller's explicit teardown `reason`.
        let DrainedDirectSubmit {
            key: caller_key,
            calls,
            acks,
        } = self.submit.lock().drain_all();
        let (provider_key, retained_ff) = self.provider.lock().fail_all(peer_closed);
        self.stop.send_replace(true);
        self.output.shutdown_both();

        let expected_teardown = matches!(
            stage,
            "local_detach" | "daemon_detach" | "caller_detach_drain"
        );
        if expected_teardown {
            app_log::debug(
                "sdk.direct",
                format_args!(
                    "boot={} session={} app={} peer={} stage={stage} error={:?} caller_grant={} provider_grant={} pending_calls={}",
                    self.owner_boot,
                    self.owner_session,
                    self.owner_app,
                    self.peer_app,
                    reason.code,
                    usize::from(caller_key.is_some()),
                    usize::from(provider_key.is_some()),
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
                        "boot={} session={} app={} peer={} stage={stage} error={:?} detail={} caller_grant={} provider_grant={} pending_calls={}{}",
                        self.owner_boot,
                        self.owner_session,
                        self.owner_app,
                        self.peer_app,
                        reason.code,
                        reason.message,
                        usize::from(caller_key.is_some()),
                        usize::from(provider_key.is_some()),
                        calls.len(),
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }

        if let Some(manager) = self.manager.upgrade() {
            manager.on_connection_failed(
                self,
                caller_key,
                provider_key,
                retained_ff,
                (stage != "daemon_detach").then_some(reason.clone()),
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
