mod runner;

use super::*;

// ============================================================================
// 7. Seeded Multi-Step Simulation, Normalized Trace Replay & Zero-Baseline Check
// ============================================================================

#[derive(Clone, Debug)]
enum SimEv {
    CentralizedReply {
        token: u64,
        provider: SessionId,
        msg_type: u8,
        rc: u8,
    },
    CentralizedCancel {
        caller: SessionId,
        op: u64,
    },
    OutboundSent {
        key: OutboundPendingKey,
        job_id: u64,
    },
    OutboundReply {
        key: OutboundPendingKey,
        received_at: FineMonoTime,
        msg_type: u8,
        rc: u8,
    },
    DirectFinish {
        key: DirectGrantKey,
        generation: u64,
        auth_gen: u64,
        outcome: DirectPairOutcome,
    },
    DirectReply {
        generation: u64,
        op_id: u64,
        msg_type: u8,
        rc: u8,
        body_rejected: bool,
    },
    DirectCancel {
        op_id: u64,
    },
    DirectReplyAck {
        generation: u64,
        op_id: u64,
        status: DirectAckStatus,
    },
}

struct Stage4SimWorld {
    clock: VirtualClock,
    queue: EventQueue<SimEv>,
    central_calls: CentralizedCallTable,
    admissions: BTreeMap<SessionId, SessionCallAdmission>,
    sdk_wait: SdkWaitTable,
    outbound: OutboundAssociationCore,
    client_ids: ClientIdLedger,
    active_cid: Option<u16>,
    direct_coord: DirectGrantCoordinator,
    direct_submit: DirectSubmitCore,
    direct_provider: DirectProviderCore,
    next_token: u64,
    next_op: u64,
    auth_gen: u64,
    active_direct_grants: Vec<(DirectGrantKey, u64)>,
    submitted_central: BTreeMap<u64, u32>,
    submitted_direct: BTreeMap<u64, u32>,
    submitted_direct_acks: BTreeMap<u64, u32>,
    trace: TraceLog,
}

impl Stage4SimWorld {
    fn new(tie_order: TieOrder) -> Self {
        let mut admissions = BTreeMap::new();
        admissions.insert(SessionId(1), SessionCallAdmission::new());
        admissions.insert(SessionId(2), SessionCallAdmission::new());
        let mut client_ids = ClientIdLedger::new();
        let active_cid = client_ids.allocate_at(0x0100, 0x01ff, MonoTime::ZERO).ok();
        Self {
            clock: VirtualClock::new(),
            queue: EventQueue::new(tie_order),
            central_calls: CentralizedCallTable::new(),
            admissions,
            sdk_wait: SdkWaitTable::new(16 * 1024),
            outbound: OutboundAssociationCore::new(1, 256, 64),
            client_ids,
            active_cid,
            direct_coord: DirectGrantCoordinator::new(0, 4, DEFAULT_MAX_DIRECT_GRANTS),
            direct_submit: DirectSubmitCore::new(1024, 128, 64),
            direct_provider: DirectProviderCore::new(),
            next_token: 1,
            next_op: 1,
            auth_gen: 1,
            active_direct_grants: Vec::new(),
            submitted_central: BTreeMap::new(),
            submitted_direct: BTreeMap::new(),
            submitted_direct_acks: BTreeMap::new(),
            trace: TraceLog::new(),
        }
    }

    fn record_trace(
        &mut self,
        step: usize,
        node: &str,
        identity: String,
        action: &str,
        outcome: &str,
    ) {
        self.trace.record(TraceEntry {
            step,
            node: node.to_owned(),
            time: self.clock.now(),
            identity,
            action: action.to_owned(),
            outcome: outcome.to_owned(),
            resources: BTreeMap::from([
                ("central_calls".into(), self.central_calls.len() as u64),
                ("sdk_wait".into(), self.sdk_wait.len() as u64),
                (
                    "outbound_pending".into(),
                    self.outbound.pending_len() as u64,
                ),
                (
                    "retired_outbound".into(),
                    self.outbound.retired_count() as u64,
                ),
                (
                    "direct_grants".into(),
                    self.direct_coord.grant_count() as u64,
                ),
                (
                    "unacked_fds".into(),
                    self.direct_coord.unacked_fd_count() as u64,
                ),
                (
                    "direct_pending_bytes".into(),
                    self.direct_submit.pending_bytes() as u64,
                ),
            ]),
        });
    }

    fn assert_invariants(&self, replay: &ReplayRecorder) {
        replay.assert_or_report(
            self.central_calls.check_invariants().is_ok(),
            "CentralizedCallTable invariants failed",
        );
        replay.assert_or_report(
            self.direct_coord.check_invariants().is_ok(),
            "DirectGrantCoordinator invariants failed",
        );
        for (&tok, &completions) in &self.submitted_central {
            replay.assert_or_report(
                completions <= 1,
                format!("centralized call token={tok} completed {completions} times"),
            );
        }
        for (&op, &completions) in &self.submitted_direct {
            replay.assert_or_report(
                completions <= 1,
                format!("direct call op={op} completed {completions} times"),
            );
        }
        for (&op, &completions) in &self.submitted_direct_acks {
            replay.assert_or_report(
                completions <= 1,
                format!("direct ack op={op} completed {completions} times"),
            );
        }
        let expected_in_flight: usize = self
            .admissions
            .values()
            .map(SessionCallAdmission::in_flight_count)
            .sum();
        replay.assert_or_report(
            expected_in_flight == self.central_calls.len(),
            format!(
                "in_flight_ops ({expected_in_flight}) != central_calls ({})",
                self.central_calls.len()
            ),
        );
    }

    fn drain_due_events(&mut self, step: usize, replay: &ReplayRecorder) {
        while let Some(ev) = self.queue.pop_due(self.clock.now()) {
            match ev.payload {
                SimEv::CentralizedReply {
                    token,
                    provider,
                    msg_type,
                    rc,
                } => {
                    let outcome = match validate_reply_header(msg_type, rc) {
                        Err(_) => "invalid_reply_header",
                        Ok(reply_kind) => {
                            if let Some(term) = self.central_calls.complete_reply(
                                token,
                                provider,
                                reply_kind,
                                self.clock.now(),
                            ) {
                                if let Some(adm) = self.admissions.get_mut(&term.record.caller) {
                                    adm.remove_in_flight(term.record.operation);
                                }
                                let _ = self.sdk_wait.complete(
                                    term.record.operation,
                                    SdkReplyInput::Success(reply_kind),
                                    self.clock.now(),
                                );
                                *self.submitted_central.entry(token).or_insert(0) += 1;
                                if term.terminal == TerminalKind::Timeout {
                                    "expired_on_reply"
                                } else {
                                    "completed"
                                }
                            } else {
                                "stale"
                            }
                        }
                    };
                    self.record_trace(step, "central", format!("tok={token}"), "reply", outcome);
                }
                SimEv::CentralizedCancel { caller, op } => {
                    let outcome = if let Some(term) =
                        self.central_calls
                            .cancel_by_caller_op(caller, op, false, self.clock.now())
                    {
                        if let Some(adm) = self.admissions.get_mut(&caller) {
                            adm.remove_in_flight(op);
                        }
                        let _ = self.sdk_wait.complete(
                            op,
                            SdkReplyInput::Error(TerminalKind::Cancelled),
                            self.clock.now(),
                        );
                        *self.submitted_central.entry(term.record.token).or_insert(0) += 1;
                        "cancelled"
                    } else {
                        "cancel_miss"
                    };
                    self.record_trace(step, "central", format!("op={op}"), "cancel", outcome);
                }
                SimEv::OutboundSent { key, job_id } => {
                    let ok = self.outbound.mark_send_completed(
                        key,
                        job_id,
                        FineMonoTime::from_mono_time(self.clock.now()),
                    );
                    self.record_trace(
                        step,
                        "outbound",
                        format!("sid={}", key.session_id),
                        "sent",
                        if ok { "marked_sent" } else { "stale_sent" },
                    );
                }
                SimEv::OutboundReply {
                    key,
                    received_at,
                    msg_type,
                    rc,
                } => {
                    let dec = self.outbound.on_response(
                        &wire_hdr(key, msg_type, rc),
                        received_at,
                        FineMonoTime::from_mono_time(self.clock.now()),
                    );
                    let outcome = match dec {
                        OutboundResponseDecision::Complete { .. } => "complete",
                        OutboundResponseDecision::Ignored(
                            ResponseMismatch::BeforeSendCompleted,
                        ) => "ignored_before_write",
                        OutboundResponseDecision::Ignored(_) => "ignored",
                    };
                    self.record_trace(
                        step,
                        "outbound",
                        format!("sid={}", key.session_id),
                        "response",
                        outcome,
                    );
                }
                SimEv::DirectFinish {
                    key,
                    generation,
                    auth_gen,
                    outcome,
                } => {
                    let recheck = DirectRecheckFacts {
                        stopping: false,
                        current_auth_gen: self.auth_gen,
                        method_paused: false,
                        domain_offline: false,
                        caller_alive: true,
                        provider_alive: true,
                        local_available: true,
                        sole_provider_valid: true,
                        token_valid: true,
                        scope_valid: true,
                    };
                    let dec = self.direct_coord.finish_attachment(
                        key,
                        generation,
                        auth_gen,
                        recheck,
                        outcome,
                        self.clock.now(),
                        MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS),
                    );
                    let label = match dec {
                        DirectFinishDecision::Deliver { .. } => {
                            if self.direct_submit.is_closed()
                                || self.direct_submit.generation().is_some()
                            {
                                let (_, call_ids, ack_ids) = self.direct_submit.fail_all();
                                for id in call_ids {
                                    *self.submitted_direct.entry(id).or_insert(0) += 1;
                                }
                                for id in ack_ids {
                                    *self.submitted_direct_acks.entry(id).or_insert(0) += 1;
                                }
                                self.direct_submit = DirectSubmitCore::new(16 * 1024, 128, 64);
                                self.direct_provider = DirectProviderCore::new();
                                self.active_direct_grants.clear();
                            }
                            self.direct_submit.install_grant(
                                generation,
                                Some(DirectCallerSlot {
                                    key,
                                    token_handle: HandleId(10),
                                    methods: BTreeSet::from([1, 2]),
                                    fire_and_forget: BTreeSet::from([2]),
                                    active: true,
                                }),
                            );
                            self.direct_provider.install_slot(
                                generation,
                                key,
                                BTreeSet::from([1, 2]),
                            );
                            self.active_direct_grants.push((key, generation));
                            "delivered"
                        }
                        DirectFinishDecision::Aborted => "aborted",
                    };
                    self.record_trace(
                        step,
                        "direct",
                        format!("gen={generation}"),
                        "finish_attach",
                        label,
                    );
                }
                SimEv::DirectReply {
                    generation,
                    op_id,
                    msg_type,
                    rc,
                    body_rejected,
                } => {
                    let outcome = match self.direct_submit.claim_reply_waiter(generation, op_id) {
                        DirectClaimDecision::Early => "early_ignored",
                        DirectClaimDecision::Missing => "missing",
                        DirectClaimDecision::Claimed { .. } => {
                            let eval = self.direct_submit.complete_claimed_reply(
                                generation,
                                op_id,
                                msg_type,
                                rc,
                                body_rejected,
                                self.clock.now(),
                            );
                            let _ = self.direct_submit.abort_claimed_reply(
                                generation,
                                op_id,
                                self.clock.now(),
                            );
                            if !matches!(eval, DirectClaimedReplyDecision::AlreadyTerminated { .. })
                            {
                                *self.submitted_direct.entry(op_id).or_insert(0) += 1;
                            }
                            match eval {
                                DirectClaimedReplyDecision::AlreadyTerminated { .. } => {
                                    "already_terminated"
                                }
                                DirectClaimedReplyDecision::ReadyToCommit { .. } => "committed",
                                DirectClaimedReplyDecision::BodyRejected { .. } => "body_rejected",
                                DirectClaimedReplyDecision::Expired { .. } => "expired",
                                DirectClaimedReplyDecision::InvalidHeader { .. } => {
                                    "invalid_header"
                                }
                            }
                        }
                    };
                    self.record_trace(step, "direct", format!("op={op_id}"), "reply", outcome);
                }
                SimEv::DirectCancel { op_id } => {
                    let outcome = if let Some(grant_gen) =
                        self.direct_submit.cancel_call(op_id, self.clock.now())
                    {
                        self.direct_provider.record_cancel(grant_gen, op_id);
                        *self.submitted_direct.entry(op_id).or_insert(0) += 1;
                        "cancelled"
                    } else {
                        "cancel_miss"
                    };
                    self.record_trace(step, "direct", format!("op={op_id}"), "cancel", outcome);
                }
                SimEv::DirectReplyAck {
                    generation,
                    op_id,
                    status,
                } => {
                    let dec = self.direct_submit.on_reply_ack(generation, op_id, status);
                    if !matches!(dec, DirectReplyAckDecision::Ignored) {
                        *self.submitted_direct_acks.entry(op_id).or_insert(0) += 1;
                    }
                    let outcome = match dec {
                        DirectReplyAckDecision::Accepted => "ack_accepted",
                        DirectReplyAckDecision::StaleHandle => "ack_stale",
                        DirectReplyAckDecision::ResourceExhausted => "ack_exhausted",
                        DirectReplyAckDecision::Rejected => "ack_rejected",
                        DirectReplyAckDecision::PrematureAck => "ack_premature",
                        DirectReplyAckDecision::Ignored => "ack_ignored",
                    };
                    self.record_trace(step, "direct", format!("ack={op_id}"), "reply_ack", outcome);
                }
            }
            self.assert_invariants(replay);
        }
    }
}
