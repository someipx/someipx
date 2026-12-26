//! Provider direct slot gates, cancel/dedup tracking, and final admission before invoking user handlers.

use super::*;

pub(super) struct ProviderMethodEntry {
    pub(super) generation: u64,
    pub(super) gate: Arc<AtomicBool>,
}

pub(super) struct ProviderSlot {
    pub(super) key: GrantKey,
    pub(super) service: ServiceId,
    pub(super) methods: HashMap<u16, ProviderMethodEntry>,
    pub(super) open: bool,
    pub(super) caller_detached: bool,
    pub(super) cancelled: SeenWindow,
    pub(super) seen_requests: SeenWindow,
    // Grant-wide RR gate flipped false on any slot close (including peer EOF or
    // caller detach) so queued RR work does not run after its caller is gone.
    pub(super) gate: Arc<AtomicBool>,
    // Flipped false only on authority/provider/daemon revocation (`stop_offer`,
    // `unregister_request_handler`, `on_control_disconnect`, or hard daemon
    // `DirectDetach`), allowing already-transmitted Fire-and-Forget requests to
    // complete when the caller closes its token/socket immediately after send.
    pub(super) authority_gate: Arc<AtomicBool>,
}

impl ProviderSlot {
    pub(super) fn new(
        key: GrantKey,
        service: ServiceId,
        method_ids: &HashSet<u16>,
        open: bool,
    ) -> Self {
        let mut methods = HashMap::with_capacity(method_ids.len());
        for &m in method_ids {
            methods.insert(
                m,
                ProviderMethodEntry {
                    generation: 1,
                    gate: Arc::new(AtomicBool::new(true)),
                },
            );
        }
        Self {
            key,
            service,
            methods,
            open,
            caller_detached: false,
            cancelled: SeenWindow::default(),
            seen_requests: SeenWindow::default(),
            gate: Arc::new(AtomicBool::new(true)),
            authority_gate: Arc::new(AtomicBool::new(true)),
        }
    }

    pub(super) fn close_peer_detached(&mut self) {
        self.open = false;
        self.caller_detached = true;
        self.gate.store(false, Ordering::Release);
    }

    pub(super) fn close_all(&mut self) {
        self.open = false;
        self.caller_detached = false;
        self.gate.store(false, Ordering::Release);
        self.authority_gate.store(false, Ordering::Release);
        for entry in self.methods.values() {
            entry.gate.store(false, Ordering::Release);
        }
    }
}

pub(super) struct ProviderState {
    pub(super) closed: bool,
    pub(super) slots: HashMap<u64, ProviderSlot>,
}

impl ProviderState {
    pub(super) fn new() -> Self {
        Self {
            closed: false,
            slots: HashMap::new(),
        }
    }
}

impl DirectConnection {
    pub(super) fn handle_cancel(&self, generation: u64, op_id: u64) {
        let mut provider = self.provider.lock();
        if let Some(entry) = provider.slots.get_mut(&generation) {
            entry.cancelled.record(op_id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_request(
        self: &Arc<Self>,
        ff: bool,
        app: &Arc<Inner>,
        generation: u64,
        op_id: u64,
        method: u16,
        deadline: LocalDeadline,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        rejection: Option<ByteBudgetRejection>,
        payload_len: usize,
    ) {
        // Reject unsupported/mismatched cross-process clock domains before admission.
        let expired_check = if deadline.kind != LocalDeadline::current_clock() {
            None
        } else {
            deadline.is_expired()
        };

        // Lock order: provider -> book (never reverse!).
        let (grant_key, service, gate, authority_gate, method_entry, handler_opt, reject_code) = {
            let mut provider = self.provider.lock();
            let Some(entry) = provider.slots.get_mut(&generation) else {
                drop(provider);
                static PROV_SLOT_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::data_path();
                if let Some(suppressed) = PROV_SLOT_RATE.check() {
                    someipx_observability::warn(
                        "sdk.direct",
                        format_args!(
                            "boot={} session={} app={} peer={} generation={generation} operation={op_id} method=0x{method:04x} stage=provider_reject reason=slot_missing{}",
                            self.owner_boot,
                            self.owner_session,
                            self.owner_app,
                            self.peer_app,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                self.send_provider_error(
                    ff,
                    generation,
                    op_id,
                    return_code::NOT_READY,
                    SdkReplyFailure::HandlerMissing,
                );
                return;
            };
            let grant_key = entry.key;
            let service = entry.service;
            let gate = entry.gate.clone();
            let authority_gate = entry.authority_gate.clone();
            let method_entry = entry
                .methods
                .get(&method)
                .map(|m| (m.generation, m.gate.clone()));
            let slot_admitted = entry.open
                || (ff && entry.caller_detached && authority_gate.load(Ordering::Acquire));
            if !slot_admitted || method_entry.is_none() {
                let code = if !slot_admitted {
                    return_code::NOT_READY
                } else {
                    return_code::UNKNOWN_METHOD
                };
                (
                    grant_key,
                    service,
                    gate,
                    authority_gate,
                    None,
                    None,
                    Some(code),
                )
            } else if !entry.seen_requests.record(op_id) || entry.cancelled.contains(op_id) {
                return;
            } else if expired_check == Some(true) {
                // Deadline already elapsed by the time the full request arrived.
                return;
            } else if expired_check.is_none() {
                static CLOCK_ERR_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = CLOCK_ERR_RATE.check() {
                    someipx_observability::warn(
                        "sdk.direct",
                        format_args!(
                            "boot={} session={} app={} peer={} generation={generation} operation={op_id} method=0x{method:04x} stage=provider_reject reason=clock_domain_mismatch{}",
                            self.owner_boot,
                            self.owner_session,
                            self.owner_app,
                            self.peer_app,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                (
                    grant_key,
                    service,
                    gate,
                    authority_gate,
                    None,
                    None,
                    Some(return_code::MALFORMED_MESSAGE),
                )
            } else if rejection.is_some() {
                (
                    grant_key,
                    service,
                    gate,
                    authority_gate,
                    None,
                    None,
                    Some(return_code::NOT_READY),
                )
            } else {
                let book = app.book.lock();
                if let Some(offer_generation) = book.admitted_offer_generation(service) {
                    let handler = book
                        .requests
                        .get(&(service, method))
                        .map(|(_, h)| (h.clone(), offer_generation));
                    (
                        grant_key,
                        service,
                        gate,
                        authority_gate,
                        method_entry,
                        handler,
                        None,
                    )
                } else {
                    (
                        grant_key,
                        service,
                        gate,
                        authority_gate,
                        None,
                        None,
                        Some(return_code::NOT_READY),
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
                generation,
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

        let (Some((method_gen, method_gate)), Some((handler, offer_generation))) =
            (method_entry, handler_opt)
        else {
            self.send_provider_error(
                ff,
                generation,
                op_id,
                return_code::NOT_READY,
                SdkReplyFailure::HandlerMissing,
            );
            return;
        };

        let Some(manager) = self.manager.upgrade() else {
            self.send_provider_error(
                ff,
                generation,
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
                    generation,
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
                    application: self.peer_app.clone(),
                    session_id: self.peer_session.id,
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
                                generation,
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
            generation,
            operation_id: op_id,
        };
        let control_timeout = app.control_timeout;
        let peer_app = self.peer_app.clone();
        let owner_boot = self.owner_boot;
        let conn = self.clone();
        let weak_app = Arc::downgrade(app);
        pool.enqueue(
            Arc::as_ptr(&handler) as *const () as usize,
            reservation,
            move || {
                // Fast check before taking locks for final admission.
                let active_gate = if ff { &authority_gate } else { &gate };
                if !active_gate.load(Ordering::Acquire) {
                    conn.send_provider_error(
                        ff,
                        generation,
                        op_id,
                        return_code::NOT_READY,
                        SdkReplyFailure::HandlerMissing,
                    );
                    return;
                }
                if !method_gate.load(Ordering::Acquire) {
                    conn.send_provider_error(
                        ff,
                        generation,
                        op_id,
                        return_code::UNKNOWN_METHOD,
                        SdkReplyFailure::HandlerMissing,
                    );
                    return;
                }
                let Some(app) = weak_app.upgrade() else {
                    return;
                };
                // Final admission under the shared provider -> book guard right
                // before invoking user code, then release internal locks first.
                let final_check = if ff {
                    let provider = conn.provider.lock();
                    if !authority_gate.load(Ordering::Acquire)
                        || !method_gate.load(Ordering::Acquire)
                        || deadline.is_expired() != Some(false)
                    {
                        Err(None)
                    } else if let Some(entry) = provider.slots.get(&generation) {
                        let method_ok = entry.methods.get(&method).is_some_and(|m| {
                            m.generation == method_gen
                                && Arc::ptr_eq(&m.gate, &method_gate)
                                && m.gate.load(Ordering::Acquire)
                        });
                        if entry.key != grant_key || !method_ok || entry.cancelled.contains(op_id) {
                            Err(None)
                        } else if app.book.lock().request_still_admitted(
                            service,
                            method,
                            offer_generation,
                            &handler,
                        ) {
                            Ok(())
                        } else {
                            Err(None)
                        }
                    } else if app.book.lock().request_still_admitted(
                        service,
                        method,
                        offer_generation,
                        &handler,
                    ) {
                        Ok(())
                    } else {
                        Err(None)
                    }
                } else {
                    let provider = conn.provider.lock();
                    if conn.closed.load(Ordering::Acquire) || provider.closed {
                        Err(Some(return_code::NOT_READY))
                    } else if let Some(entry) = provider.slots.get(&generation) {
                        let method_ok = entry.methods.get(&method).is_some_and(|m| {
                            m.generation == method_gen
                                && Arc::ptr_eq(&m.gate, &method_gate)
                                && m.gate.load(Ordering::Acquire)
                        });
                        if entry.key != grant_key || !entry.open {
                            Err(Some(return_code::NOT_READY))
                        } else if !method_ok {
                            Err(Some(return_code::UNKNOWN_METHOD))
                        } else if entry.cancelled.contains(op_id)
                            || deadline.is_expired() != Some(false)
                        {
                            Err(None)
                        } else {
                            let book = app.book.lock();
                            if book.request_still_admitted(
                                service,
                                method,
                                offer_generation,
                                &handler,
                            ) {
                                Ok(())
                            } else {
                                Err(Some(return_code::NOT_READY))
                            }
                        }
                    } else {
                        Err(Some(return_code::NOT_READY))
                    }
                };
                match final_check {
                    Ok(()) => {}
                    Err(Some(code)) => {
                        conn.send_provider_error(
                            ff,
                            generation,
                            op_id,
                            code,
                            SdkReplyFailure::HandlerMissing,
                        );
                        return;
                    }
                    Err(None) => return,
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
                                session_id: conn.peer_session.id,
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
        generation: u64,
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
            generation,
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
                    generation,
                    None,
                    false,
                    stage,
                );
                drop(submit);
                if let Err(error) = result {
                    if error.code == ErrorCode::Transport {
                        self.fail_all("provider_error_reply", error)
                    } else {
                        static PROV_SEND_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::data_path();
                        if let Some(suppressed) = PROV_SEND_RATE.check() {
                            someipx_observability::warn(
                                "sdk.direct",
                                format_args!(
                                    "boot={} session={} app={} peer={} generation={generation} operation={op_id} stage={stage} rc=0x{return_code:02x} error={:?}{}",
                                    self.owner_boot,
                                    self.owner_session,
                                    self.owner_app,
                                    self.peer_app,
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
                            "boot={} session={} app={} peer={} generation={generation} operation={op_id} stage={stage} reason=reply_head_encode_failed error={error}{}",
                            self.owner_boot,
                            self.owner_session,
                            self.owner_app,
                            self.peer_app,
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
        generation: u64,
        op_id: u64,
        code: u8,
        cause: SdkReplyFailure,
    ) {
        if ff {
            return;
        }
        self.send_direct_reply_raw(
            generation,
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
