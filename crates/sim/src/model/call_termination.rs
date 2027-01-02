//! Model 1: Call Termination (1 RR slot, Replier send->claim->prepare->commit->consume,
//! Canceller/Timeout, Disconnector, Old-Gen Probe).

use super::{ModelReport, ModelViolation, TerminalKindReport, run_bfs_prefix};
use someipx_protocol::call::{
    CallMode, CallSlotState, E2eTimeoutEffect, ReplyKind, SendGate, SendProgress, TerminalKind,
    TerminationState,
};
use someipx_protocol::direct::{
    DirectCallerSlot, DirectClaimDecision, DirectClaimedReplyDecision, DirectGrantKey,
    DirectSubmitCore,
};
use someipx_protocol::id::HandleId;
use someipx_protocol::time::{FineMonoTime, MonoTime};
use someipx_wire::protocol::{message_type, return_code};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CallStep {
    SendDone,
    ClaimReply,
    PrepareResult,
    CommitReply,
    AppConsume,
    Cancel,
    Timeout,
    Disconnect,
    OldGenProbe,
    Advance19,
    Advance20,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ReplierPc {
    NotSent,
    SentWaitingClaim,
    ClaimedPrePrepare,
    PreparedPreCommit,
    CommittedWaitingConsume,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ActorPc {
    Ready,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RecordedWinner {
    None,
    ReplyOk,
    Cancelled,
    Timeout,
    Disconnected,
}

struct CallTermWorld {
    now_us: u64,
    deadline_us: u64,
    replier: ReplierPc,
    canceller: ActorPc,
    disconnector: ActorPc,
    old_gen_probe: ActorPc,
    slot: CallSlotState,
    direct: DirectSubmitCore,
    winner: RecordedWinner,
    winner_time_us: Option<u64>,
    terminal_count: u8,
    committed_preserved: bool,
    app_observed_winner: Option<RecordedWinner>,
    layer_mismatch: Option<&'static str>,
    e2e_steps: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CallTermKey {
    now_us: u64,
    replier: ReplierPc,
    canceller: ActorPc,
    disconnector: ActorPc,
    old_gen_probe: ActorPc,
    slot_term: u8,
    direct_empty: bool,
    winner: RecordedWinner,
    winner_time_us: Option<u64>,
    terminal_count: u8,
    e2e_steps: u8,
    committed_preserved: bool,
    app_observed_winner: Option<RecordedWinner>,
    layer_mismatch: bool,
}

impl CallTermWorld {
    fn new(deadline_us: u64, grant_key: DirectGrantKey) -> Self {
        let mut direct = DirectSubmitCore::new(4096, 16, 16);
        assert!(direct.install_grant(
            2,
            Some(DirectCallerSlot {
                key: grant_key,
                token_handle: HandleId(1),
                methods: BTreeSet::from([1]),
                fire_and_forget: BTreeSet::new(),
                active: true,
                draining: false,
            }),
        ));
        assert!(
            direct
                .admit_call(10, grant_key, 2, MonoTime::from_micros(deadline_us), true)
                .is_ok()
        );
        Self {
            now_us: 10,
            deadline_us,
            replier: ReplierPc::NotSent,
            canceller: ActorPc::Ready,
            disconnector: ActorPc::Ready,
            old_gen_probe: ActorPc::Ready,
            slot: CallSlotState::new(
                CallMode::RequestResponse,
                SendGate::RequireComplete,
                FineMonoTime::from_mono_time(MonoTime::from_micros(deadline_us)),
                true,
            ),
            direct,
            winner: RecordedWinner::None,
            winner_time_us: None,
            terminal_count: 0,
            committed_preserved: true,
            app_observed_winner: None,
            layer_mismatch: None,
            e2e_steps: 0,
        }
    }

    fn apply(&mut self, step: CallStep, inject_bug: bool) {
        let now = MonoTime::from_micros(self.now_us);
        let fine_now = FineMonoTime::from_mono_time(now);
        match step {
            CallStep::SendDone => {
                self.replier = ReplierPc::SentWaitingClaim;
                self.slot
                    .record_send_progress(SendProgress::Complete(Some(fine_now)));
                self.direct.mark_call_sent(10, 2);
            }
            CallStep::ClaimReply => {
                let slot_ok = self.slot.claim_for_reply(Some(fine_now)).is_ok();
                let dir_ok = matches!(
                    self.direct.claim_reply_waiter(2, 10),
                    DirectClaimDecision::Claimed { .. }
                );
                if slot_ok != dir_ok {
                    self.layer_mismatch = Some("claim_disagreement");
                }
                self.replier = if slot_ok && dir_ok {
                    ReplierPc::ClaimedPrePrepare
                } else {
                    ReplierPc::Done
                };
            }
            CallStep::PrepareResult => self.apply_prepare_result(now),
            CallStep::CommitReply => self.apply_commit_reply(now, fine_now, inject_bug),
            CallStep::AppConsume => {
                // Application observes committed response; must NEVER be rolled back!
                if self.winner != RecordedWinner::ReplyOk {
                    self.committed_preserved = false;
                }
                self.app_observed_winner = Some(self.winner);
                self.replier = ReplierPc::Done;
            }
            CallStep::Cancel => {
                self.canceller = ActorPc::Done;
                let slot_ok = self
                    .slot
                    .decide_terminal(TerminalKind::Cancelled, fine_now, false)
                    .is_ok();
                let dir_ok = self.direct.cancel_call(10, now).is_some();
                if slot_ok != dir_ok {
                    self.layer_mismatch = Some("cancel_layer_disagreement");
                }
                if slot_ok && dir_ok {
                    self.winner = RecordedWinner::Cancelled;
                    self.winner_time_us = Some(self.now_us);
                    self.terminal_count = self.terminal_count.saturating_add(1);
                }
            }
            CallStep::Timeout => {
                self.canceller = ActorPc::Done;
                let slot_res = self
                    .slot
                    .decide_terminal(TerminalKind::Timeout, fine_now, false);
                let dir_res = self.direct.expire_call(10, now);
                if slot_res.is_ok() != dir_res.is_some() {
                    self.layer_mismatch = Some("timeout_layer_disagreement");
                }
                if let (Ok((_, e2e)), Some(_)) = (slot_res, dir_res) {
                    self.winner = RecordedWinner::Timeout;
                    self.winner_time_us = Some(self.now_us);
                    self.terminal_count = self.terminal_count.saturating_add(1);
                    if e2e == E2eTimeoutEffect::StepNoNewDataOnce {
                        self.e2e_steps = self.e2e_steps.saturating_add(1);
                    }
                }
            }
            CallStep::Disconnect => {
                self.disconnector = ActorPc::Done;
                let slot_ok = self
                    .slot
                    .decide_terminal(TerminalKind::Disconnected, fine_now, false)
                    .is_ok();
                let (_, calls, _) = self.direct.detach_grant(2);
                if slot_ok != !calls.is_empty() {
                    self.layer_mismatch = Some("disconnect_layer_disagreement");
                }
                if slot_ok && !calls.is_empty() {
                    self.winner = RecordedWinner::Disconnected;
                    self.winner_time_us = Some(self.now_us);
                    self.terminal_count = self.terminal_count.saturating_add(1);
                }
            }
            CallStep::OldGenProbe => {
                self.old_gen_probe = ActorPc::Done;
                if matches!(
                    self.direct.claim_reply_waiter(1, 10),
                    DirectClaimDecision::Claimed { .. }
                ) {
                    self.committed_preserved = false;
                }
            }
            CallStep::Advance19 => self.now_us = 19,
            CallStep::Advance20 => self.now_us = 20,
        }
    }

    fn apply_prepare_result(&mut self, now: MonoTime) {
        // Non-removing pre-check while Claimed (models unlocked E2E verify & result
        // byte reservation outside submit lock; cancel/timeout/disconnect remain active!).
        let insp = self.direct.inspect_claimed_reply(
            2,
            10,
            message_type::RESPONSE,
            return_code::OK,
            false,
            now,
        );
        match insp {
            DirectClaimedReplyDecision::ReadyToCommit { .. }
            | DirectClaimedReplyDecision::Expired { .. } => {
                self.replier = ReplierPc::PreparedPreCommit;
            }
            DirectClaimedReplyDecision::AlreadyTerminated { .. } => {
                if self.winner == RecordedWinner::None {
                    self.layer_mismatch = Some("prepare_already_terminated_without_winner");
                }
                self.replier = ReplierPc::PreparedPreCommit;
            }
            DirectClaimedReplyDecision::BodyRejected { .. } => {
                self.layer_mismatch = Some("unexpected_body_rejection");
                self.replier = ReplierPc::Done;
            }
            DirectClaimedReplyDecision::InvalidHeader { .. } => {
                self.layer_mismatch = Some("unexpected_invalid_header");
                self.replier = ReplierPc::Done;
            }
        }
    }

    fn apply_commit_reply(&mut self, now: MonoTime, fine_now: FineMonoTime, inject_bug: bool) {
        let slot_res = self
            .slot
            .finish_claimed_reply(Ok(ReplyKind::Response), fine_now);
        let dir_res = self.direct.complete_claimed_reply(
            2,
            10,
            message_type::RESPONSE,
            return_code::OK,
            false,
            now,
        );
        match (slot_res, dir_res) {
            (
                Ok((TerminalKind::Response(_), _)),
                DirectClaimedReplyDecision::ReadyToCommit { .. },
            ) => {
                self.winner = RecordedWinner::ReplyOk;
                self.winner_time_us = Some(self.now_us);
                self.terminal_count = self.terminal_count.saturating_add(1);
                self.replier = ReplierPc::CommittedWaitingConsume;
            }
            (Ok((TerminalKind::Timeout, e2e)), DirectClaimedReplyDecision::Expired { .. }) => {
                self.winner = RecordedWinner::Timeout;
                self.winner_time_us = Some(self.now_us);
                self.terminal_count = self.terminal_count.saturating_add(1);
                if e2e == E2eTimeoutEffect::StepNoNewDataOnce {
                    self.e2e_steps = self.e2e_steps.saturating_add(1);
                }
                self.replier = ReplierPc::Done;
            }
            (Err(_), DirectClaimedReplyDecision::AlreadyTerminated { .. }) => {
                if inject_bug && self.winner != RecordedWinner::None {
                    self.winner = RecordedWinner::ReplyOk;
                    self.terminal_count = self.terminal_count.saturating_add(1);
                }
                self.replier = ReplierPc::Done;
            }
            _ => {
                self.layer_mismatch = Some("commit_layer_disagreement");
                self.replier = ReplierPc::Done;
            }
        }
    }

    fn key(&self) -> CallTermKey {
        CallTermKey {
            now_us: self.now_us,
            replier: self.replier,
            canceller: self.canceller,
            disconnector: self.disconnector,
            old_gen_probe: self.old_gen_probe,
            slot_term: match self.slot.termination {
                TerminationState::Waiting => 0,
                TerminationState::Claimed => 1,
                TerminationState::Decided(_) => 2,
            },
            direct_empty: self.direct.is_empty(),
            winner: self.winner,
            winner_time_us: self.winner_time_us,
            terminal_count: self.terminal_count,
            e2e_steps: self.e2e_steps,
            committed_preserved: self.committed_preserved,
            app_observed_winner: self.app_observed_winner,
            layer_mismatch: self.layer_mismatch.is_some(),
        }
    }

    fn enabled(&self) -> Vec<(CallStep, String)> {
        let mut out = Vec::new();
        match self.replier {
            ReplierPc::NotSent => out.push((CallStep::SendDone, "replier:send_done".to_owned())),
            ReplierPc::SentWaitingClaim => {
                out.push((CallStep::ClaimReply, "replier:claim".to_owned()));
            }
            ReplierPc::ClaimedPrePrepare => {
                out.push((CallStep::PrepareResult, "replier:prepare".to_owned()));
            }
            ReplierPc::PreparedPreCommit => {
                out.push((CallStep::CommitReply, "replier:commit".to_owned()));
            }
            ReplierPc::CommittedWaitingConsume => {
                out.push((CallStep::AppConsume, "replier:app_consume".to_owned()));
            }
            ReplierPc::Done => {}
        }
        if self.canceller == ActorPc::Ready {
            out.push((CallStep::Cancel, "canceller:cancel".to_owned()));
            if self.now_us >= self.deadline_us {
                out.push((CallStep::Timeout, "clock:timeout".to_owned()));
            }
        }
        if self.disconnector == ActorPc::Ready {
            out.push((CallStep::Disconnect, "disconnector:hard_revoke".to_owned()));
        }
        if self.old_gen_probe == ActorPc::Ready {
            out.push((CallStep::OldGenProbe, "old_gen:reply_probe".to_owned()));
        }
        if self.now_us == 10 {
            out.push((CallStep::Advance19, "clock:19us".to_owned()));
        } else if self.now_us == 19 {
            out.push((CallStep::Advance20, "clock:20us_deadline".to_owned()));
        }
        out
    }
}

fn classify_call_transition(
    before: &CallTermWorld,
    step: &CallStep,
    after: &CallTermWorld,
) -> Result<Option<&'static str>, &'static str> {
    Ok(match step {
        CallStep::ClaimReply => Some(if after.replier == ReplierPc::ClaimedPrePrepare {
            "reply_claimed"
        } else {
            "reply_claim_rejected"
        }),
        CallStep::PrepareResult => Some("result_prepared"),
        CallStep::CommitReply => Some(
            if after.winner == RecordedWinner::ReplyOk && before.winner == RecordedWinner::None {
                "winner_reply_ok"
            } else if after.winner == RecordedWinner::Timeout
                && before.winner == RecordedWinner::None
            {
                "winner_timeout_at_commit"
            } else {
                "late_commit_after_terminal"
            },
        ),
        CallStep::AppConsume => Some("app_consumed_reply"),
        CallStep::Cancel => Some(
            if after.winner == RecordedWinner::Cancelled && before.winner == RecordedWinner::None {
                if before.slot.termination == TerminationState::Claimed {
                    "winner_cancel_post_claim"
                } else {
                    "winner_cancel_pre_claim"
                }
            } else {
                "cancel_after_terminal"
            },
        ),
        CallStep::Timeout => Some(
            if after.winner == RecordedWinner::Timeout && before.winner == RecordedWinner::None {
                "winner_timeout"
            } else {
                "timeout_after_terminal"
            },
        ),
        CallStep::Disconnect => Some(
            if after.winner == RecordedWinner::Disconnected && before.winner == RecordedWinner::None
            {
                if before.slot.termination == TerminationState::Claimed {
                    "winner_disconnect_post_claim"
                } else {
                    "winner_disconnect_pre_claim"
                }
            } else {
                "disconnect_after_terminal"
            },
        ),
        CallStep::OldGenProbe => Some("old_gen_probed"),
        _ => None,
    })
}

fn check_call_state(
    w: &CallTermWorld,
    is_terminal: bool,
    path: &[String],
) -> Result<TerminalKindReport, ModelViolation> {
    if let Some(reason) = w.layer_mismatch {
        return Err(ModelViolation {
            model: "CallTermination",
            property: "call_slot_and_direct_agreement",
            detail: format!("layer mismatch: {reason}"),
            schedule: path.to_vec(),
        });
    }
    if w.terminal_count > 1 {
        return Err(ModelViolation {
            model: "CallTermination",
            property: "single_terminal_outcome",
            detail: format!("terminal_count={} winner={:?}", w.terminal_count, w.winner),
            schedule: path.to_vec(),
        });
    }
    if !w.committed_preserved {
        return Err(ModelViolation {
            model: "CallTermination",
            property: "committed_result_and_old_gen_isolation",
            detail: "committed result overwritten or stale gen=1 claimed active waiter".to_owned(),
            schedule: path.to_vec(),
        });
    }
    if w.e2e_steps > 1 {
        return Err(ModelViolation {
            model: "CallTermination",
            property: "e2e_timeout_single_step",
            detail: format!("e2e_steps={}", w.e2e_steps),
            schedule: path.to_vec(),
        });
    }
    if w.winner == RecordedWinner::ReplyOk && w.winner_time_us.is_some_and(|t| t >= w.deadline_us) {
        return Err(ModelViolation {
            model: "CallTermination",
            property: "no_late_success_at_or_after_deadline",
            detail: format!(
                "ReplyOk committed at t={:?} >= deadline={}",
                w.winner_time_us, w.deadline_us
            ),
            schedule: path.to_vec(),
        });
    }
    if is_terminal {
        if w.terminal_count != 1 {
            return Err(ModelViolation {
                model: "CallTermination",
                property: "no_missing_termination",
                detail: format!("terminal_count={} at terminal", w.terminal_count),
                schedule: path.to_vec(),
            });
        }
        if w.winner == RecordedWinner::ReplyOk
            && w.app_observed_winner != Some(RecordedWinner::ReplyOk)
        {
            return Err(ModelViolation {
                model: "CallTermination",
                property: "committed_reply_consumed_by_app",
                detail: format!("app_observed_winner={:?}", w.app_observed_winner),
                schedule: path.to_vec(),
            });
        }
        if w.direct.pending_bytes() != 0 {
            return Err(ModelViolation {
                model: "CallTermination",
                property: "reclamation_at_terminal",
                detail: format!("direct pending_bytes={}", w.direct.pending_bytes()),
                schedule: path.to_vec(),
            });
        }
    }
    Ok(TerminalKindReport::QuiescentOk)
}

/// Exhaustively check call termination across pre-claim, post-claim, result
/// preparation (`inspect_claimed_reply`), commit, application consumption,
/// deadline equality (`now == deadline`), cancel, disconnect, and stale-gen
/// probe using real `CallSlotState` and `DirectSubmitCore`.
pub fn check_call_termination_model(inject_bug: bool) -> Result<ModelReport, ModelViolation> {
    let deadline_us = 20u64;
    let grant_key = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 1,
    };

    let replay = move |prefix: &[CallStep]| -> CallTermWorld {
        let mut w = CallTermWorld::new(deadline_us, grant_key);
        for &step in prefix {
            w.apply(step, inject_bug);
        }
        w
    };

    run_bfs_prefix(
        "CallTermination",
        "1 RR slot (gen=2), replier(send->claim->prepare->commit->consume), cancel/timeout, disconnect, old-gen(gen=1) probe; t in {10,19,20}us; max_depth=14".to_owned(),
        vec![
            ("replier:send_done", "CallSlotState::record_send_progress + DirectSubmitCore::mark_call_sent"),
            ("replier:claim", "CallSlotState::claim_for_reply + DirectSubmitCore::claim_reply_waiter"),
            ("replier:prepare", "DirectSubmitCore::inspect_claimed_reply (unlocked E2E & result budget stage)"),
            ("replier:commit", "CallSlotState::finish_claimed_reply + DirectSubmitCore::complete_claimed_reply"),
            ("replier:app_consume", "Application waiter consumes committed result slot (no rollback)"),
            ("canceller:cancel/timeout", "CallSlotState::decide_terminal + DirectSubmitCore::cancel_call/expire_call"),
            ("disconnector:disconnect", "CallSlotState::decide_terminal(Disconnected) + DirectSubmitCore::detach_grant"),
            ("old_gen_probe", "DirectSubmitCore::claim_reply_waiter(gen=1)"),
        ],
        vec![
            "No new calls submitted after initial slot admission",
            "Replier, canceller, disconnector, and clock advancement receive fair scheduling",
            "Send completes or transport disconnects within finite steps",
        ],
        vec![
            "Hardware memory ordering beyond single-mutex linearization of DirectSubmitCore",
            "Multi-call ByteBudget contention (covered in integrated_simulation and someipx-sdk)",
        ],
        14,
        65_536,
        false,
        replay,
        CallTermWorld::key,
        CallTermWorld::enabled,
        classify_call_transition,
        check_call_state,
    )
}
