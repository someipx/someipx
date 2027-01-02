//! Per-shard centralized call table lifecycle, transport completion, and expiry.

use super::PendingCallResources;
use crate::Runtime;
use crate::global::{AppRole, GlobalState};
use crate::limits::CALLBACK_PROBE_HISTORY;
use crate::shard::DomainShard;

use someipx_ipc::*;
use someipx_protocol::call::{CentralizedCallRecord, TerminalKind};
use someipx_protocol::service::RegistrationKind;
use someipx_wire::protocol::return_code;
use std::sync::atomic::Ordering;
use std::time::Instant;

impl DomainShard {
    /// Insert a pre-charged centralized call (`resources.charged_bytes` already leased in `calls_lease`).
    pub(crate) fn insert_call_precharged(
        &mut self,
        record: CentralizedCallRecord,
        resources: PendingCallResources,
    ) {
        if !self.uncovered_remote_interests
            && record.handler_is_remote
            && let Some(reg) = self.registry.registration(record.handler_handle)
        {
            match &reg.kind {
                RegistrationKind::Method { service, .. }
                | RegistrationKind::Field { service, .. }
                    if self.registry.local_interest_count(service) == 0 =>
                {
                    self.uncovered_remote_interests = true;
                }
                _ => {}
            }
        }
        let token = record.token;
        self.calls.insert(record);
        self.call_resources.insert(token, resources);
    }

    #[cfg(test)]
    pub(crate) fn insert_call_for_test(
        &mut self,
        global: &GlobalState,
        record: CentralizedCallRecord,
        mut resources: PendingCallResources,
    ) {
        let site_domain = resources
            .site
            .service
            .as_ref()
            .map_or(0, |s| s.domain.capacity());
        let origin_app = match &resources.site.origin {
            RequestOrigin::Local { application, .. } => application.capacity(),
            RequestOrigin::Network { .. } | RequestOrigin::Unknown => 0,
        };
        let charged = std::mem::size_of::<CentralizedCallRecord>()
            + std::mem::size_of::<PendingCallResources>()
            + 128
            + record.service.domain.capacity()
            + site_domain
            + origin_app;
        assert!(
            self.calls_lease
                .try_acquire(&global.calls_quota, charged, format_args!("test"))
                .is_ok(),
            "test call quota exhausted"
        );
        resources.charged_bytes = charged;
        let _ = resources.caller.mark_shard_touched(self.shard_index());
        let _ = resources.handler.mark_shard_touched(self.shard_index());
        resources
            .caller
            .admission
            .lock()
            .record_in_flight_call(record.operation, self.shard_id);
        self.insert_call_precharged(record, resources);
    }

    /// Release execution-layer quota, session counters, and admission state for
    /// a call already removed from [`DomainShard::calls`].
    pub(crate) fn release_call_resources(
        &mut self,
        global: &GlobalState,
        record: &CentralizedCallRecord,
        abort_field_setter: bool,
    ) -> Option<PendingCallResources> {
        let mut res = self.call_resources.remove(&record.token)?;
        if abort_field_setter && let Some(field_handle) = record.field_handle {
            self.registry.abort_field_setter(field_handle, record.token);
        }
        self.calls_lease
            .release(&global.calls_quota, res.charged_bytes);
        // Release per-session pending call slot permit and memory reservation immediately on removal.
        let _ = res.session_call.take();
        let _ = res.session_memory.take();
        res.caller
            .admission
            .lock()
            .remove_in_flight(record.operation);
        Some(res)
    }

    /// Remove a call from both the protocol table and execution resources.
    pub(crate) fn remove_call(
        &mut self,
        global: &GlobalState,
        token: u64,
    ) -> Option<(CentralizedCallRecord, PendingCallResources)> {
        let rec = self.calls.remove_raw(token)?;
        let res = self.release_call_resources(global, &rec, true)?;
        Some((rec, res))
    }

    pub(crate) fn finish_call(
        &self,
        global: &GlobalState,
        record: &CentralizedCallRecord,
        resources: &PendingCallResources,
        result: Result<Reply, Error>,
        stage: &'static str,
    ) {
        if result.as_ref().is_err_and(|e| e.code == ErrorCode::Timeout)
            && !record.is_send_only()
            && resources.site.progress.last_confirmed != "handler_reply"
            && resources.handler.role == AppRole::Local
            && resources.handler.is_alive_relaxed()
            && resources
                .handler
                .require_service_tokens
                .load(Ordering::Acquire)
        {
            let token = resources.site.trace_id;
            let sent_probe = {
                let tx_guard = resources.handler.tx.read();
                tx_guard.as_ref().is_some_and(|tx| {
                    tx.try_send(ServerMessage::Event(Event::InspectCallback { token }))
                        .is_ok()
                })
            };
            if sent_probe {
                let mut probes = resources.handler.callback_probes.lock();
                if probes.len() == CALLBACK_PROBE_HISTORY {
                    probes.pop_front();
                }
                probes.push_back(token);
            } else {
                static PROBE_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = PROBE_RATE.check() {
                    log::warn!(
                        target: "runtime.callback",
                        "boot={} trace_id={token} handler_session={} observation=probe_not_queued{}",
                        global.boot,
                        resources.handler.id(),
                        someipx_observability::Suppressed(suppressed)
                    );
                }
            }
        }
        let non_ok = match &result {
            Err(_) => true,
            Ok(Reply::Response { return_code, .. }) => *return_code != return_code::OK,
            _ => false,
        };
        let mut updated_site;
        let site = if non_ok
            && resources.site.progress.last_confirmed == "handler_queue"
            && resources.handler.wrote_ipc(resources.site.trace_id)
        {
            updated_site = resources.site.clone();
            updated_site.progress.last_confirmed = "handler_ipc_write_complete";
            &updated_site
        } else {
            &resources.site
        };
        let registered = if result.as_ref().err().and_then(Runtime::call_reason)
            == Some("no_handler")
            && let Some(service) = &site.service
        {
            Some(self.registered_handler_json(service, site.method))
        } else {
            None
        };
        global.deliver_result_to_with_permit(
            self.shard_index(),
            &resources.caller,
            record.operation,
            result,
            Some(site),
            registered,
            stage,
            None,
        );
    }

    pub(crate) fn registered_handler_json(
        &self,
        service: &ServiceKey,
        method: u16,
    ) -> serde_json::Value {
        self.registered_handler(service, method).map_or(
            serde_json::Value::Null,
            |(handle, owner)| {
                serde_json::json!({
                    "handle": handle,
                    "session": owner.id(),
                    "providing": self.provider(&owner, service),
                })
            },
        )
    }

    pub(crate) fn complete_send(
        &mut self,
        global: &GlobalState,
        token: u64,
        outcome: Result<(), Error>,
    ) {
        let now = global.mono_now();
        let Some(term) = self.calls.complete_send(token, outcome.is_ok(), now) else {
            log::debug!(
                target: "runtime.operation",
                "boot={} trace_id={token} event=orphan_complete_send ok={}",
                global.boot,
                outcome.is_ok()
            );
            return;
        };
        let Some(res) = self.release_call_resources(global, &term.record, true) else {
            return;
        };
        let reply = if term.terminal == TerminalKind::Timeout {
            Err(GlobalState::err(
                ErrorCode::Timeout,
                "local send deadline expired; delivery may have occurred",
            ))
        } else {
            outcome.map(|()| Reply::Accepted)
        };
        self.finish_call(global, &term.record, &res, reply, "transport");
        self.refresh_service_interests(global);
    }

    pub(crate) fn fail_request(&mut self, global: &GlobalState, token: u64, error: Error) {
        let now = global.mono_now();
        if let Some(term) = self
            .calls
            .fail_call(token, TerminalKind::TransportFailed, now, true)
        {
            if let Some(res) = self.release_call_resources(global, &term.record, true) {
                let err = if term.terminal == TerminalKind::Timeout {
                    GlobalState::err(ErrorCode::Timeout, "request deadline expired")
                } else {
                    error
                };
                self.finish_call(global, &term.record, &res, Err(err), "transport");
            }
        } else {
            log::debug!(
                target: "runtime.operation",
                "boot={} trace_id={token} event=orphan_fail_request error={:?}",
                global.boot,
                error.code
            );
        }
        self.refresh_service_interests(global);
    }

    pub(crate) fn expire_at(&mut self, global: &GlobalState, now: Instant) {
        let now_mono = global.mono_from_instant(now);
        let expired = self.calls.expire_at(now_mono);
        let had_expired = !expired.is_empty();
        for term in expired {
            if let Some(res) = self.release_call_resources(global, &term.record, true) {
                self.finish_call(
                    global,
                    &term.record,
                    &res,
                    Err(GlobalState::err(
                        ErrorCode::Timeout,
                        "deadline elapsed; execution may have occurred",
                    )),
                    if term.record.is_send_only() {
                        "await_local_send"
                    } else {
                        "await_reply"
                    },
                );
            }
        }
        self.expire_direct_attach_fds(now_mono);
        if had_expired || self.uncovered_remote_interests {
            self.refresh_service_interests(global);
        }
    }
}
