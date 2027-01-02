//! 1:1 direct connection grant installation and teardown/failure handling.

use super::*;

pub(super) fn install_grant_on_connection(
    conn: &Arc<DirectConnection>,
    app: &Arc<Inner>,
    service: ServiceId,
    methods: &HashSet<u16>,
) -> Result<(), Error> {
    let mut submit = conn.submit.lock();
    if submit.core.is_closed() || conn.closed.load(Ordering::Acquire) {
        return Err(DirectConnection::disconnected_err());
    }
    submit.client = Arc::downgrade(&app.client());
    let key = conn.grant.key;
    let proto_key = to_proto_grant_key(key);
    let installed = match conn.grant.role {
        DirectRole::Provider => {
            let ok = submit.core.install_grant(proto_key, None);
            if ok && let Some(provider) = &conn.provider {
                provider.lock().install_slot(key, service, methods);
            }
            ok
        }
        DirectRole::Caller => submit.core.install_grant(
            proto_key,
            Some(DirectCallerSlot {
                key: proto_key,
                token_handle: HandleId(conn.grant.token_resource.handle),
                methods: methods.iter().copied().collect(),
                fire_and_forget: conn.grant.fire_and_forget.iter().copied().collect(),
                active: true,
            }),
        ),
    };
    if !installed {
        return Err(DirectConnection::disconnected_err());
    }
    Ok(())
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
    /// entrance while leaving the socket open so the reader drains
    /// already-buffered FF frames until FIFO EOF.
    pub(super) fn begin_caller_detach_drain(&self) -> bool {
        if self.closed.load(Ordering::Acquire)
            || self.grant.role != DirectRole::Provider
            || self.grant.fire_and_forget.is_empty()
            || self.submit.lock().core.is_closed()
        {
            return false;
        }
        let Some(provider) = &self.provider else {
            return false;
        };
        provider.lock().close_peer_detached()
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
            if !peer_closed && let Some(provider) = &self.provider {
                provider.lock().close_all_gates();
            }
            return;
        }
        let DrainedDirectSubmit {
            key: submit_key,
            calls,
        } = self.submit.lock().drain_all();
        let provider_key = self
            .provider
            .as_deref()
            .and_then(|p| p.lock().fail_all(peer_closed));
        let grant_key = submit_key.or(provider_key);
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
                    "boot={} session={} app={} peer={} stage={stage} error={:?} has_grant={} pending_calls={}",
                    self.owner_boot,
                    self.owner_session,
                    self.owner_app,
                    self.grant.peer.application,
                    reason.code,
                    usize::from(grant_key.is_some()),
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
                        "boot={} session={} app={} peer={} stage={stage} error={:?} detail={} has_grant={} pending_calls={}{}",
                        self.owner_boot,
                        self.owner_session,
                        self.owner_app,
                        self.grant.peer.application,
                        reason.code,
                        reason.message,
                        usize::from(grant_key.is_some()),
                        calls.len(),
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }

        if let Some(manager) = self.manager.upgrade() {
            manager.on_connection_failed(
                self,
                grant_key,
                (stage != "daemon_detach").then_some(reason.clone()),
            );
        }
        for (id, call) in calls {
            call.deliver.commit_error(id, reason.clone());
        }
    }
}
