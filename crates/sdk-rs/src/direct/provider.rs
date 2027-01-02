//! Provider direct slot gates, cancel/dedup tracking, and final admission before invoking user handlers.

use super::*;

pub(super) type RetainedFfHandle = (GrantKey, u64, Arc<AtomicUsize>);

pub(super) struct ProviderMethodEntry {
    pub(super) generation: u64,
    pub(super) gate: Arc<AtomicBool>,
}

pub(super) struct ProviderSlotResources {
    pub(super) key: GrantKey,
    pub(super) service: ServiceId,
    pub(super) methods: HashMap<u16, ProviderMethodEntry>,
    // Grant-wide RR gate flipped false on any slot close (including peer EOF or
    // caller detach) so queued RR work does not run after its caller is gone.
    pub(super) gate: Arc<AtomicBool>,
    // Flipped false only on authority/provider/daemon revocation (`stop_offer`,
    // `unregister_request_handler`, `on_control_disconnect`, or hard daemon
    // `DirectDetach`), allowing already-transmitted Fire-and-Forget requests to
    // complete when the caller closes its token/socket immediately after send.
    pub(super) authority_gate: Arc<AtomicBool>,
    // Number of admitted FF tasks currently queued or executing for this grant
    // generation. A peer-detached slot retains its authority gate only while
    // `active_ff > 0` and reaps it immediately when the last task finishes.
    pub(super) active_ff: Arc<AtomicUsize>,
}

pub(super) struct RetainedAuthorityGate {
    key: GrantKey,
    service: ServiceId,
    methods: HashSet<u16>,
    gate: Arc<AtomicBool>,
    active_ff: Arc<AtomicUsize>,
}

struct FfWorkGuard {
    conn: Weak<DirectConnection>,
    generation: u64,
    active_ff: Arc<AtomicUsize>,
}

impl Drop for FfWorkGuard {
    fn drop(&mut self) {
        if self.active_ff.fetch_sub(1, Ordering::AcqRel) == 1
            && let Some(conn) = self.conn.upgrade()
        {
            let reaped_key = conn.provider.lock().reap_finished_ff_gate(self.generation);
            if let Some(key) = reaped_key
                && let Some(manager) = conn.manager.upgrade()
            {
                manager.unregister_ff_draining(key, self.generation);
            }
        }
    }
}

impl ProviderSlotResources {
    pub(super) fn new(key: GrantKey, service: ServiceId, method_ids: &HashSet<u16>) -> Self {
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
            gate: Arc::new(AtomicBool::new(true)),
            authority_gate: Arc::new(AtomicBool::new(true)),
            active_ff: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(super) fn close_peer_detached(&self) {
        self.gate.store(false, Ordering::Release);
    }

    pub(super) fn close_all(&self) {
        self.gate.store(false, Ordering::Release);
        self.authority_gate.store(false, Ordering::Release);
        for entry in self.methods.values() {
            entry.gate.store(false, Ordering::Release);
        }
    }
}

pub(super) struct ProviderState {
    pub(super) core: DirectProviderCore,
    pub(super) slot_resources: Option<(u64, ProviderSlotResources)>,
    // Retain authority gate of a peer-detached 1:1 slot ONLY while admitted FF
    // work for that generation is still queued or running (`active_ff > 0`),
    // so hard authority revocation overrides in-flight FF work without leaking
    // entries when idle or after work completes.
    pub(super) retained_authority_gate: Option<(u64, RetainedAuthorityGate)>,
}

impl ProviderState {
    pub(super) fn new() -> Self {
        Self {
            core: DirectProviderCore::new(),
            slot_resources: None,
            retained_authority_gate: None,
        }
    }

    pub(super) fn install_slot(
        &mut self,
        generation: u64,
        key: GrantKey,
        service: ServiceId,
        method_ids: &HashSet<u16>,
    ) {
        self.core.install_slot(
            generation,
            to_proto_grant_key(key),
            method_ids.iter().copied().collect(),
        );
        self.slot_resources = Some((
            generation,
            ProviderSlotResources::new(key, service, method_ids),
        ));
    }

    pub(super) fn close_peer_detached(&mut self, generation: u64) -> bool {
        if !self.core.close_peer_detached(generation) {
            return false;
        }
        if let Some((g, res)) = self.slot_resources.as_ref()
            && *g == generation
        {
            res.close_peer_detached();
        }
        true
    }

    fn retain_if_ff_active(
        &mut self,
        generation: u64,
        res: ProviderSlotResources,
    ) -> Option<RetainedFfHandle> {
        res.close_peer_detached();
        if res.active_ff.load(Ordering::Acquire) == 0 {
            return None;
        }
        let key = res.key;
        let methods: HashSet<u16> = res.methods.keys().copied().collect();
        let active_ff = Arc::clone(&res.active_ff);
        self.retained_authority_gate = Some((
            generation,
            RetainedAuthorityGate {
                key,
                service: res.service,
                methods,
                gate: res.authority_gate,
                active_ff: res.active_ff,
            },
        ));
        // Re-check after insert to close any concurrent race with `FfWorkGuard::drop`.
        if active_ff.load(Ordering::Acquire) == 0 {
            self.retained_authority_gate = None;
            None
        } else {
            Some((key, generation, active_ff))
        }
    }

    pub(super) fn reap_finished_ff_gate(&mut self, generation: u64) -> Option<GrantKey> {
        if self
            .retained_authority_gate
            .as_ref()
            .is_some_and(|(g, entry)| {
                *g == generation && entry.active_ff.load(Ordering::Acquire) == 0
            })
        {
            self.retained_authority_gate
                .take()
                .map(|(_, entry)| entry.key)
        } else {
            None
        }
    }

    pub(super) fn revoke_retained_generation(&mut self, generation: u64) -> Option<GrantKey> {
        if self
            .retained_authority_gate
            .as_ref()
            .is_some_and(|(g, _)| *g == generation)
        {
            self.retained_authority_gate.take().map(|(_, entry)| {
                entry.gate.store(false, Ordering::Release);
                entry.key
            })
        } else {
            None
        }
    }

    pub(super) fn revoke_retained_provider(
        &mut self,
        service: ServiceId,
        methods: Option<&[u16]>,
    ) -> Option<(GrantKey, u64)> {
        let matches = self
            .retained_authority_gate
            .as_ref()
            .is_some_and(|(_, entry)| {
                entry.service == service
                    && methods.is_none_or(|ms| ms.iter().any(|m| entry.methods.contains(m)))
            });
        if matches {
            let (generation, entry) = self.retained_authority_gate.take()?;
            entry.gate.store(false, Ordering::Release);
            Some((entry.key, generation))
        } else {
            None
        }
    }

    pub(super) fn close_all_gates(&mut self) {
        if let Some((_, res)) = self.slot_resources.as_ref() {
            res.close_all();
        }
        if let Some((_, entry)) = self.retained_authority_gate.take() {
            entry.gate.store(false, Ordering::Release);
        }
    }

    pub(super) fn fail_all(
        &mut self,
        peer_closed: bool,
    ) -> (Option<(u64, GrantKey)>, Option<RetainedFfHandle>) {
        let key = self
            .core
            .fail_all(peer_closed)
            .map(|(g, k)| (g, from_proto_grant_key(k)));
        let mut retained = None;
        if let Some((generation, res)) = self.slot_resources.take() {
            if peer_closed {
                retained = self.retain_if_ff_active(generation, res);
            } else {
                res.close_all();
            }
        }
        if !peer_closed && let Some((_, entry)) = self.retained_authority_gate.take() {
            entry.gate.store(false, Ordering::Release);
        }
        (key, retained)
    }
}

impl DirectConnection {
    pub(super) fn handle_cancel(&self, generation: u64, op_id: u64) {
        self.provider.lock().core.record_cancel(generation, op_id);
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
        let (
            grant_key,
            service,
            gate,
            authority_gate,
            ff_guard,
            method_entry,
            handler_opt,
            reject_code,
        ) = {
            let mut provider = self.provider.lock();
            let Some((_, res)) = provider
                .slot_resources
                .as_ref()
                .filter(|(g, _)| *g == generation)
            else {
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
            let service = res.service;
            let gate = res.gate.clone();
            let authority_gate = res.authority_gate.clone();
            let active_ff = res.active_ff.clone();
            let method_entry = res
                .methods
                .get(&method)
                .map(|m| (m.generation, m.gate.clone()));
            let (handler_opt, handler_available) =
                if rejection.is_none() && expired_check == Some(false) && method_entry.is_some() {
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
                generation,
                op_id,
                method,
                ff,
                expired_check,
                rejection.is_some(),
                handler_available,
            ) {
                DirectProviderAdmit::Admit { key } => {
                    // Increment `active_ff` while still holding `provider.lock()`
                    // so a concurrent `detach_slot` cannot observe `active_ff == 0`.
                    let ff_guard = if ff {
                        active_ff.fetch_add(1, Ordering::AcqRel);
                        Some(FfWorkGuard {
                            conn: Arc::downgrade(self),
                            generation,
                            active_ff,
                        })
                    } else {
                        None
                    };
                    (
                        from_proto_grant_key(key),
                        service,
                        gate,
                        authority_gate,
                        ff_guard,
                        method_entry,
                        handler_opt,
                        None,
                    )
                }
                DirectProviderAdmit::DropSilent => return,
                DirectProviderAdmit::Reject { return_code: code } => {
                    if expired_check.is_none() {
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
                        None,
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
                let _ff_guard = ff_guard;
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
                let final_decision = {
                    let provider = conn.provider.lock();
                    let expired = deadline.is_expired() != Some(false);
                    let method_gate_ok = provider
                        .slot_resources
                        .as_ref()
                        .filter(|(g, _)| *g == generation)
                        .map(|(_, res)| {
                            res.methods.get(&method).is_some_and(|m| {
                                m.generation == method_gen
                                    && Arc::ptr_eq(&m.gate, &method_gate)
                                    && m.gate.load(Ordering::Acquire)
                            })
                        })
                        .unwrap_or(ff && method_gate.load(Ordering::Acquire));
                    if !ff && conn.closed.load(Ordering::Acquire) {
                        DirectProviderFinalAdmit::Reject {
                            return_code: return_code::NOT_READY,
                        }
                    } else if !method_gate_ok {
                        if ff {
                            DirectProviderFinalAdmit::DropSilent
                        } else {
                            DirectProviderFinalAdmit::Reject {
                                return_code: return_code::UNKNOWN_METHOD,
                            }
                        }
                    } else {
                        let handler_still_admitted = app.book.lock().request_still_admitted(
                            service,
                            method,
                            offer_generation,
                            &handler,
                        );
                        provider.core.final_admit(
                            generation,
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
                        conn.send_provider_error(
                            ff,
                            generation,
                            op_id,
                            code,
                            SdkReplyFailure::HandlerMissing,
                        );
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
