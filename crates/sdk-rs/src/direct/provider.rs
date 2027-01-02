//! Provider direct slot gates, cancel/dedup tracking, and final admission before invoking user handlers.

use super::*;

pub(super) struct ProviderState {
    pub(super) core: DirectProviderCore,
    pub(super) service: Option<ServiceId>,
    // Grant-wide RR gate flipped false on any slot close (including peer EOF or
    // caller detach) so queued RR work does not run after its caller is gone.
    pub(super) gate: Arc<AtomicBool>,
    // Flipped false only on hard authority/provider/daemon revocation
    // (`stop_offer`, `unregister_request_handler`, `on_control_disconnect`, or
    // hard daemon `DirectDetach`), allowing already-transmitted Fire-and-Forget
    // requests to complete when the caller closes its token/socket immediately.
    pub(super) authority_gate: Arc<AtomicBool>,
}

impl ProviderState {
    pub(super) fn new() -> Self {
        Self {
            core: DirectProviderCore::new(),
            service: None,
            gate: Arc::new(AtomicBool::new(true)),
            authority_gate: Arc::new(AtomicBool::new(true)),
        }
    }

    pub(super) fn install_slot(
        &mut self,
        key: GrantKey,
        service: ServiceId,
        method_ids: &HashSet<u16>,
    ) {
        self.core.install_slot(
            to_proto_grant_key(key),
            method_ids.iter().copied().collect(),
        );
        self.service = Some(service);
    }

    pub(super) fn close_peer_detached(&mut self) -> bool {
        if !self.core.close_peer_detached() {
            return false;
        }
        self.gate.store(false, Ordering::Release);
        true
    }

    pub(super) fn close_all_gates(&mut self) {
        self.gate.store(false, Ordering::Release);
        self.authority_gate.store(false, Ordering::Release);
    }

    pub(super) fn fail_all(&mut self, peer_closed: bool) -> Option<GrantKey> {
        self.gate.store(false, Ordering::Release);
        if !peer_closed {
            self.authority_gate.store(false, Ordering::Release);
        }
        self.core.fail_all(peer_closed).map(from_proto_grant_key)
    }
}

impl DirectConnection {
    pub(super) fn handle_cancel(&self, op_id: u64) {
        if let Some(provider) = &self.provider {
            provider.lock().core.record_cancel(op_id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_request(
        self: &Arc<Self>,
        ff: bool,
        app: &Arc<Inner>,
        op_id: u64,
        method: u16,
        deadline: LocalDeadline,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        rejection: Option<ByteBudgetRejection>,
        payload_len: usize,
    ) {
        let Some(provider_mutex) = &self.provider else {
            self.send_provider_error(
                ff,
                op_id,
                return_code::NOT_READY,
                SdkReplyFailure::HandlerMissing,
            );
            return;
        };
        // Reject unsupported/mismatched cross-process clock domains before admission.
        let expired_check = if deadline.kind != LocalDeadline::current_clock() {
            None
        } else {
            deadline.is_expired()
        };

        // Lock order: provider -> book (never reverse!).
        let (grant_key, service, gate, authority_gate, handler_opt, reject_code) = {
            let mut provider = provider_mutex.lock();
            let Some(service) = provider.service else {
                drop(provider);
                static PROV_SLOT_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::data_path();
                if let Some(suppressed) = PROV_SLOT_RATE.check() {
                    someipx_observability::warn(
                        "sdk.direct",
                        format_args!(
                            "boot={} session={} app={} peer={} operation={op_id} method=0x{method:04x} stage=provider_reject reason=slot_missing{}",
                            self.owner_boot,
                            self.owner_session,
                            self.owner_app,
                            self.grant.peer.application,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                self.send_provider_error(
                    ff,
                    op_id,
                    return_code::NOT_READY,
                    SdkReplyFailure::HandlerMissing,
                );
                return;
            };
            let gate = provider.gate.clone();
            let authority_gate = provider.authority_gate.clone();
            let (handler_opt, handler_available) =
                if rejection.is_none() && expired_check == Some(false) {
                    let book = app.book.lock();
                    if let Some(offer_generation) = book.admitted_offer_generation(service) {
                        let h = book
                            .requests
                            .get(&(service, method))
                            .map(|(_, h)| (h.clone(), offer_generation));
                        let ok = h.is_some();
                        (h, ok)
                    } else {
                        (None, false)
                    }
                } else {
                    (None, false)
                };
            match provider.core.admit_request(
                op_id,
                method,
                ff,
                expired_check,
                rejection.is_some(),
                handler_available,
            ) {
                DirectProviderAdmit::Admit { key } => (
                    from_proto_grant_key(key),
                    service,
                    gate,
                    authority_gate,
                    handler_opt,
                    None,
                ),
                DirectProviderAdmit::DropSilent => return,
                DirectProviderAdmit::Reject { return_code: code } => {
                    if expired_check.is_none() {
                        static CLOCK_ERR_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = CLOCK_ERR_RATE.check() {
                            someipx_observability::warn(
                                "sdk.direct",
                                format_args!(
                                    "boot={} session={} app={} peer={} operation={op_id} method=0x{method:04x} stage=provider_reject reason=clock_domain_mismatch{}",
                                    self.owner_boot,
                                    self.owner_session,
                                    self.owner_app,
                                    self.grant.peer.application,
                                    someipx_observability::Suppressed(suppressed)
                                ),
                            );
                        }
                    }
                    (
                        GrantKey {
                            issuer_boot: 0,
                            grant_id: 0,
                        },
                        service,
                        gate,
                        authority_gate,
                        None,
                        Some(code),
                    )
                }
            }
        };

        if let Some(code) = reject_code {
            if let Some(rejection) = rejection {
                let cause = if rejection.requested > rejection.limit {
                    ResourceCause::SingleItemTooLarge
                } else {
                    ResourceCause::BytesExhausted
                };
                if cause == ResourceCause::BytesExhausted {
                    self.rejected_flags
                        .fetch_or(REJ_RECEIVE_BYTES, Ordering::Release);
                }
                self.record_rejection(
                    ResourceKind::DirectReceiveBytes,
                    cause,
                    "receive_request_bytes",
                    rejection.used as u64,
                    rejection.limit as u64,
                    rejection.requested as u64,
                );
            }
            self.send_provider_error(
                ff,
                op_id,
                code,
                if rejection.is_some() {
                    SdkReplyFailure::ReplyCapacity
                } else if code == return_code::MALFORMED_MESSAGE {
                    SdkReplyFailure::InvalidCallbackReply
                } else {
                    SdkReplyFailure::HandlerMissing
                },
            );
            return;
        }

        if payload_len > 0 {
            self.maybe_recover_flag(
                REJ_RECEIVE_BYTES,
                ResourceKind::DirectReceiveBytes,
                ResourceCause::BytesExhausted,
            );
        }

        let Some((handler, offer_generation)) = handler_opt else {
            self.send_provider_error(
                ff,
                op_id,
                return_code::NOT_READY,
                SdkReplyFailure::HandlerMissing,
            );
            return;
        };

        let Some(manager) = self.manager.upgrade() else {
            self.send_provider_error(
                ff,
                op_id,
                return_code::NOT_READY,
                SdkReplyFailure::CallbackCapacity,
            );
            return;
        };
        let pool = &manager.pools.business;
        let (reservation, budget) = match pool.reserve_invocation(payload.len()) {
            Ok(permits) => {
                self.maybe_recover_flag(
                    REJ_CALLBACK_SLOTS,
                    ResourceKind::CallbackIncomingSlots,
                    ResourceCause::ItemsExhausted,
                );
                self.maybe_recover_flag(
                    REJ_CALLBACK_BYTES,
                    ResourceKind::CallbackIncomingBytes,
                    ResourceCause::BytesExhausted,
                );
                permits
            }
            Err(limit) => {
                match limit.cause {
                    ResourceCause::ItemsExhausted => {
                        self.rejected_flags
                            .fetch_or(REJ_CALLBACK_SLOTS, Ordering::Release);
                    }
                    ResourceCause::BytesExhausted => {
                        self.rejected_flags
                            .fetch_or(REJ_CALLBACK_BYTES, Ordering::Release);
                    }
                    _ => {}
                }
                self.record_rejection(
                    limit.kind,
                    limit.cause,
                    "admit_callback",
                    limit.used,
                    limit.limit,
                    limit.requested,
                );
                self.send_provider_error(
                    ff,
                    op_id,
                    return_code::NOT_READY,
                    SdkReplyFailure::CallbackCapacity,
                );
                return;
            }
        };

        // Verify E2E inside the provider SDK before invoking any user handler.
        // Skip locking `app.e2e` completely on non-E2E methods; CRC runs lock-free.
        let (payload, e2e, reply_protection) =
            if let Some(cfg) = app.e2e_configs.get(&(service, method)) {
                let origin = super::super::e2e::origin_key(&someipx_ipc::RequestOrigin::Local {
                    application: self.grant.peer.application.clone(),
                    session_id: self.grant.peer.session.id,
                });
                match super::super::e2e::verify_request(
                    &app.e2e,
                    service,
                    cfg,
                    method,
                    ff,
                    origin,
                    wire_prefix,
                    payload,
                ) {
                    super::super::e2e::ServerRxOutcome::Drop => return,
                    super::super::e2e::ServerRxOutcome::Reject {
                        message_type,
                        return_code,
                        wire_prefix,
                        payload,
                    } => {
                        if !ff {
                            self.send_direct_reply_raw(
                                op_id,
                                message_type,
                                return_code,
                                None,
                                wire_prefix,
                                payload,
                                "reply_e2e_reject",
                            );
                        }
                        return;
                    }
                    super::super::e2e::ServerRxOutcome::Deliver {
                        payload,
                        e2e,
                        reply_ctx,
                    } => (payload, e2e, reply_ctx),
                }
            } else {
                (payload, None, None)
            };

        let target = DirectReplyTarget {
            conn: self.clone(),
            key: grant_key,
            operation_id: op_id,
            deadline,
        };
        let control_timeout = app.control_timeout;
        let peer_app = self.grant.peer.application.clone();
        let owner_boot = self.owner_boot;
        let conn = self.clone();
        let weak_app = Arc::downgrade(app);
        pool.enqueue(
            Arc::as_ptr(&handler) as *const () as usize,
            reservation,
            move || {
                // Fast check before taking locks for final admission.
                let authority_ok = authority_gate.load(Ordering::Acquire)
                    && conn.session_authority_gate.load(Ordering::Acquire);
                let active_ok = if ff {
                    authority_ok
                } else {
                    gate.load(Ordering::Acquire) && authority_ok
                };
                if !active_ok {
                    conn.send_provider_error(
                        ff,
                        op_id,
                        return_code::NOT_READY,
                        SdkReplyFailure::HandlerMissing,
                    );
                    return;
                }
                let Some(app) = weak_app.upgrade() else {
                    return;
                };
                let Some(provider_mutex) = &conn.provider else {
                    return;
                };
                // Final admission under the shared provider -> book guard right
                // before invoking user code, then release internal locks first.
                let final_decision = {
                    let provider = provider_mutex.lock();
                    let expired = deadline.is_expired() != Some(false);
                    if !ff && conn.closed.load(Ordering::Acquire) {
                        DirectProviderFinalAdmit::Reject {
                            return_code: return_code::NOT_READY,
                        }
                    } else {
                        let handler_still_admitted = app.book.lock().request_still_admitted(
                            service,
                            method,
                            offer_generation,
                            &handler,
                        );
                        provider.core.final_admit(
                            to_proto_grant_key(grant_key),
                            op_id,
                            method,
                            ff,
                            expired,
                            authority_gate.load(Ordering::Acquire)
                                && conn.session_authority_gate.load(Ordering::Acquire),
                            handler_still_admitted,
                        )
                    }
                };
                match final_decision {
                    DirectProviderFinalAdmit::Execute => {}
                    DirectProviderFinalAdmit::Reject { return_code: code } => {
                        conn.send_provider_error(ff, op_id, code, SdkReplyFailure::HandlerMissing);
                        return;
                    }
                    DirectProviderFinalAdmit::DropSilent => return,
                }
                let response = ResponseSender {
                    reply_protection,
                    field_commit: None,
                    e2e_owner: None,
                    observation: None,
                    timing: None,
                    control_timeout,
                    target: (!ff).then_some(ReplyTarget::Direct(target)),
                    _handler: Some(handler.clone()),
                    _budget: Some(budget),
                };
                handler(
                    ApplicationRequest {
                        e2e,
                        service,
                        method,
                        payload,
                        context: someipx_ipc::RequestContext {
                            origin: someipx_ipc::RequestOrigin::Local {
                                application: peer_app,
                                session_id: conn.grant.peer.session.id,
                            },
                            daemon_boot: owner_boot,
                            trace_id: op_id,
                            deadline_unix_ms: deadline.advisory_unix_ms_unchecked(),
                            deadline_local: Some(deadline),
                        },
                        response: None,
                    },
                    response,
                );
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn send_direct_reply_raw(
        self: &Arc<Self>,
        op_id: u64,
        message_type: u8,
        return_code: u8,
        cause: Option<u8>,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        stage: &'static str,
    ) {
        let mut head_buf = [0u8; 64];
        match encode_direct_reply_head(
            op_id,
            message_type,
            return_code,
            0,
            cause,
            wire_prefix,
            payload.len(),
            &mut head_buf,
        ) {
            Ok(len) => {
                let mut submit = self.submit.lock();
                let result = self.send_with_submit_locked(
                    &mut submit,
                    DirectHead(head_buf, len),
                    payload,
                    QueuedOp::None,
                    None,
                    false,
                    stage,
                );
                drop(submit);
                if let Err(error) = result {
                    if matches!(error.code, ErrorCode::Transport | ErrorCode::Disconnected) {
                        self.fail_all("provider_error_reply", error)
                    } else {
                        static PROV_SEND_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::data_path();
                        if let Some(suppressed) = PROV_SEND_RATE.check() {
                            someipx_observability::warn(
                                "sdk.direct",
                                format_args!(
                                    "boot={} session={} app={} peer={} operation={op_id} stage={stage} rc=0x{return_code:02x} error={:?}{}",
                                    self.owner_boot,
                                    self.owner_session,
                                    self.owner_app,
                                    self.grant.peer.application,
                                    error.code,
                                    someipx_observability::Suppressed(suppressed)
                                ),
                            );
                        }
                    }
                }
            }
            Err(error) => {
                static PROV_ENC_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = PROV_ENC_RATE.check() {
                    someipx_observability::warn(
                        "sdk.direct",
                        format_args!(
                            "boot={} session={} app={} peer={} operation={op_id} stage={stage} reason=reply_head_encode_failed error={error}{}",
                            self.owner_boot,
                            self.owner_session,
                            self.owner_app,
                            self.grant.peer.application,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
            }
        }
    }

    pub(super) fn send_provider_error(
        self: &Arc<Self>,
        ff: bool,
        op_id: u64,
        code: u8,
        cause: SdkReplyFailure,
    ) {
        if ff {
            return;
        }
        self.send_direct_reply_raw(
            op_id,
            message_type::ERROR,
            code,
            Some(cause as u8),
            None,
            Payload::new(),
            "reply_error",
        );
    }
}
