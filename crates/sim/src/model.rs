//! Deterministic bounded explicit-state concurrency models (BFS) for Stage 5.
//!
//! Each model explores every legal interleaving within explicit, documented bounds
//! (participants, operations, faults, clock values, queue capacities, max depth),
//! instantiating fresh isolated REAL production protocol state machines
//! (`CallSlotState`, `DirectSubmitCore`, `DirectProviderCore`, `ServiceRegistry`,
//! `ConsumerGroupLedger`) from the initial state on each branch prefix so every
//! branch is 100% isolated and replayable from initial state.
//!
//! Design invariants enforced across all four models:
//! - Branch hit statistics are classified AFTER executing each transition against
//!   the actual resulting state (never predicted before execution).
//! - State deduplication keys include every piece of identity, clock, remaining
//!   obligation, capacity, program counter, and judgment history read by assertions;
//!   an unpruned cross-check mode verifies deduplication equivalence on small scopes.
//! - Core small scopes run to exhaustive completion with ZERO unexplained truncations,
//!   explicitly stating progress assumptions and uncovered surfaces.

use someipx_protocol::call::{
    CallMode, CallSlotState, E2eTimeoutEffect, ReplyKind, SendGate, SendProgress, TerminalKind,
    TerminationState,
};
use someipx_protocol::direct::{
    DirectCallerSlot, DirectClaimDecision, DirectClaimedReplyDecision, DirectGrantKey,
    DirectProviderAdmit, DirectProviderCore, DirectQueuedWriteCheck, DirectSubmitCore,
};
use someipx_protocol::id::{
    DomainServiceKey, HandleId, ProviderTransport, RemoteInterestPeriod, SdSubscriptionAttempt,
    SdSubscriptionGeneration, SessionId, SubscriptionPeriod,
};
use someipx_protocol::sd::{SdSubscriptionAttemptState, SubscriptionState as SdSubState};
use someipx_protocol::service::{ServiceRegistry, SessionRole};
use someipx_protocol::subscription::{ConsumerAction, ConsumerGroupLedger, EventMemberSpec};
use someipx_protocol::time::{FineMonoTime, MonoTime};
use someipx_wire::protocol::{message_type, return_code};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Classification of a state with zero enabled transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalKindReport {
    /// Legal quiescent end state: all obligations satisfied and resources reclaimed.
    QuiescentOk,
    /// Environment-blocked state (only possible under explicitly declared permanent block).
    EnvironmentBlocked,
    /// Deadlock: unfulfilled obligations remain with zero enabled transitions!
    Deadlock,
}

/// Model violation with exact replayable transition schedule from initial state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelViolation {
    pub model: &'static str,
    pub property: &'static str,
    pub detail: String,
    pub schedule: Vec<String>,
}

/// Explicit quantitative report produced by each bounded model check.
#[derive(Clone, Debug)]
pub struct ModelReport {
    pub name: &'static str,
    pub bounds: String,
    pub symbol_mapping: Vec<(&'static str, &'static str)>,
    pub progress_assumptions: Vec<&'static str>,
    pub uncovered_surfaces: Vec<&'static str>,
    pub states_visited: usize,
    pub transitions_explored: usize,
    pub deduplicated_hits: usize,
    pub terminal_quiescent: usize,
    pub terminal_env_blocked: usize,
    pub deadlocks: usize,
    pub truncations: usize,
    pub max_depth_reached: usize,
    pub branch_hits: BTreeMap<String, usize>,
}

impl ModelReport {
    pub fn format_summary(&self) -> String {
        format!(
            "[MODEL {}] bounds=({}) states={} transitions={} dedup={} terminal_ok={} env_blocked={} deadlocks={} truncations={} max_depth={} branches={:?}",
            self.name,
            self.bounds,
            self.states_visited,
            self.transitions_explored,
            self.deduplicated_hits,
            self.terminal_quiescent,
            self.terminal_env_blocked,
            self.deadlocks,
            self.truncations,
            self.max_depth_reached,
            self.branch_hits,
        )
    }
}

/// Generic deterministic BFS explicit-state explorer with exact state deduplication,
/// optional unpruned equivalence check (`disable_dedup`), and post-outcome branch
/// classification.
#[allow(clippy::too_many_arguments)]
fn run_bfs_prefix<Step, World, Key>(
    name: &'static str,
    bounds: String,
    symbol_mapping: Vec<(&'static str, &'static str)>,
    progress_assumptions: Vec<&'static str>,
    uncovered_surfaces: Vec<&'static str>,
    max_depth: usize,
    max_states: usize,
    disable_dedup: bool,
    mut replay_fn: impl FnMut(&[Step]) -> World,
    mut key_fn: impl FnMut(&World) -> Key,
    mut enabled_fn: impl FnMut(&World) -> Vec<(Step, String)>,
    mut check_transition: impl FnMut(
        &World,
        &Step,
        &World,
    ) -> Result<Option<&'static str>, &'static str>,
    mut check_fn: impl FnMut(&World, bool, &[String]) -> Result<TerminalKindReport, ModelViolation>,
) -> Result<ModelReport, ModelViolation>
where
    Step: Clone,
    Key: Ord,
{
    let mut visited: BTreeSet<Key> = BTreeSet::new();
    let mut queue: VecDeque<(Vec<Step>, Vec<String>)> = VecDeque::new();
    let init_world = replay_fn(&[]);
    if !disable_dedup {
        visited.insert(key_fn(&init_world));
    }
    queue.push_back((Vec::new(), Vec::new()));

    let mut report = ModelReport {
        name,
        bounds,
        symbol_mapping,
        progress_assumptions,
        uncovered_surfaces,
        states_visited: 0,
        transitions_explored: 0,
        deduplicated_hits: 0,
        terminal_quiescent: 0,
        terminal_env_blocked: 0,
        deadlocks: 0,
        truncations: 0,
        max_depth_reached: 0,
        branch_hits: BTreeMap::new(),
    };

    while let Some((prefix, labels)) = queue.pop_front() {
        let world = replay_fn(&prefix);
        report.states_visited += 1;
        report.max_depth_reached = report.max_depth_reached.max(prefix.len());

        let succs = enabled_fn(&world);
        let is_terminal = succs.is_empty();
        let term_kind = check_fn(&world, is_terminal, &labels)?;
        if is_terminal {
            match term_kind {
                TerminalKindReport::QuiescentOk => report.terminal_quiescent += 1,
                TerminalKindReport::EnvironmentBlocked => report.terminal_env_blocked += 1,
                TerminalKindReport::Deadlock => {
                    report.deadlocks += 1;
                    return Err(ModelViolation {
                        model: name,
                        property: "no_deadlock_with_pending_obligations",
                        detail: "zero enabled transitions while obligations remain".to_owned(),
                        schedule: labels,
                    });
                }
            }
            continue;
        }

        if prefix.len() >= max_depth {
            report.truncations += 1;
            continue;
        }

        for (step, label) in succs {
            report.transitions_explored += 1;
            let mut next_prefix = prefix.clone();
            next_prefix.push(step.clone());
            let next_world = replay_fn(&next_prefix);
            // Classify branch strictly AFTER observing the real post-step state!
            let branch = check_transition(&world, &step, &next_world).map_err(|property| {
                let mut schedule = labels.clone();
                schedule.push(label.clone());
                ModelViolation {
                    model: name,
                    property,
                    schedule,
                    detail: format!("illegal transition at {label}"),
                }
            })?;
            if let Some(tag) = branch {
                *report.branch_hits.entry(tag.to_owned()).or_insert(0) += 1;
            }
            if !disable_dedup {
                let k = key_fn(&next_world);
                if visited.contains(&k) {
                    report.deduplicated_hits += 1;
                    continue;
                }
                if visited.len() >= max_states {
                    report.truncations += 1;
                    continue;
                }
                visited.insert(k);
            } else if report.states_visited + queue.len() >= max_states {
                report.truncations += 1;
                continue;
            }
            let mut next_labels = labels.clone();
            next_labels.push(label);
            queue.push_back((next_prefix, next_labels));
        }
    }

    Ok(report)
}

// ============================================================================
// Model 1: Call Termination (1 RR slot, Replier send->claim->prepare->commit->consume,
//          Canceller/Timeout, Disconnector, Old-Gen Probe)
// ============================================================================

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
        let mut w = CallTermWorld {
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
        };

        for &step in prefix {
            let now = MonoTime::from_micros(w.now_us);
            let fine_now = FineMonoTime::from_mono_time(now);
            match step {
                CallStep::SendDone => {
                    w.replier = ReplierPc::SentWaitingClaim;
                    w.slot
                        .record_send_progress(SendProgress::Complete(Some(fine_now)));
                    w.direct.mark_call_sent(10, 2);
                }
                CallStep::ClaimReply => {
                    let slot_ok = w.slot.claim_for_reply(Some(fine_now)).is_ok();
                    let dir_ok = matches!(
                        w.direct.claim_reply_waiter(2, 10),
                        DirectClaimDecision::Claimed { .. }
                    );
                    if slot_ok != dir_ok {
                        w.layer_mismatch = Some("claim_disagreement");
                    }
                    w.replier = if slot_ok && dir_ok {
                        ReplierPc::ClaimedPrePrepare
                    } else {
                        ReplierPc::Done
                    };
                }
                CallStep::PrepareResult => {
                    // Non-removing pre-check while Claimed (models unlocked E2E verify & result
                    // byte reservation outside submit lock; cancel/timeout/disconnect remain active!).
                    let insp = w.direct.inspect_claimed_reply(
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
                            w.replier = ReplierPc::PreparedPreCommit;
                        }
                        DirectClaimedReplyDecision::AlreadyTerminated { .. } => {
                            if w.winner == RecordedWinner::None {
                                w.layer_mismatch =
                                    Some("prepare_already_terminated_without_winner");
                            }
                            w.replier = ReplierPc::PreparedPreCommit;
                        }
                        DirectClaimedReplyDecision::BodyRejected { .. } => {
                            w.layer_mismatch = Some("unexpected_body_rejection");
                            w.replier = ReplierPc::Done;
                        }
                        DirectClaimedReplyDecision::InvalidHeader { .. } => {
                            w.layer_mismatch = Some("unexpected_invalid_header");
                            w.replier = ReplierPc::Done;
                        }
                    }
                }
                CallStep::CommitReply => {
                    let slot_res = w
                        .slot
                        .finish_claimed_reply(Ok(ReplyKind::Response), fine_now);
                    let dir_res = w.direct.complete_claimed_reply(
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
                            w.winner = RecordedWinner::ReplyOk;
                            w.winner_time_us = Some(w.now_us);
                            w.terminal_count = w.terminal_count.saturating_add(1);
                            w.replier = ReplierPc::CommittedWaitingConsume;
                        }
                        (
                            Ok((TerminalKind::Timeout, e2e)),
                            DirectClaimedReplyDecision::Expired { .. },
                        ) => {
                            w.winner = RecordedWinner::Timeout;
                            w.winner_time_us = Some(w.now_us);
                            w.terminal_count = w.terminal_count.saturating_add(1);
                            if e2e == E2eTimeoutEffect::StepNoNewDataOnce {
                                w.e2e_steps = w.e2e_steps.saturating_add(1);
                            }
                            w.replier = ReplierPc::Done;
                        }
                        (Err(_), DirectClaimedReplyDecision::AlreadyTerminated { .. }) => {
                            if inject_bug && w.winner != RecordedWinner::None {
                                w.winner = RecordedWinner::ReplyOk;
                                w.terminal_count = w.terminal_count.saturating_add(1);
                            }
                            w.replier = ReplierPc::Done;
                        }
                        _ => {
                            w.layer_mismatch = Some("commit_layer_disagreement");
                            w.replier = ReplierPc::Done;
                        }
                    }
                }
                CallStep::AppConsume => {
                    // Application observes committed response; must NEVER be rolled back!
                    if w.winner != RecordedWinner::ReplyOk {
                        w.committed_preserved = false;
                    }
                    w.app_observed_winner = Some(w.winner);
                    w.replier = ReplierPc::Done;
                }
                CallStep::Cancel => {
                    w.canceller = ActorPc::Done;
                    let slot_ok = w
                        .slot
                        .decide_terminal(TerminalKind::Cancelled, fine_now, false)
                        .is_ok();
                    let dir_ok = w.direct.cancel_call(10, now).is_some();
                    if slot_ok != dir_ok {
                        w.layer_mismatch = Some("cancel_layer_disagreement");
                    }
                    if slot_ok && dir_ok {
                        w.winner = RecordedWinner::Cancelled;
                        w.winner_time_us = Some(w.now_us);
                        w.terminal_count = w.terminal_count.saturating_add(1);
                    }
                }
                CallStep::Timeout => {
                    w.canceller = ActorPc::Done;
                    let slot_res = w
                        .slot
                        .decide_terminal(TerminalKind::Timeout, fine_now, false);
                    let dir_res = w.direct.expire_call(10, now);
                    if slot_res.is_ok() != dir_res.is_some() {
                        w.layer_mismatch = Some("timeout_layer_disagreement");
                    }
                    if let (Ok((_, e2e)), Some(_)) = (slot_res, dir_res) {
                        w.winner = RecordedWinner::Timeout;
                        w.winner_time_us = Some(w.now_us);
                        w.terminal_count = w.terminal_count.saturating_add(1);
                        if e2e == E2eTimeoutEffect::StepNoNewDataOnce {
                            w.e2e_steps = w.e2e_steps.saturating_add(1);
                        }
                    }
                }
                CallStep::Disconnect => {
                    w.disconnector = ActorPc::Done;
                    let slot_ok = w
                        .slot
                        .decide_terminal(TerminalKind::Disconnected, fine_now, false)
                        .is_ok();
                    let (_, calls, _) = w.direct.detach_grant(2);
                    if slot_ok != !calls.is_empty() {
                        w.layer_mismatch = Some("disconnect_layer_disagreement");
                    }
                    if slot_ok && !calls.is_empty() {
                        w.winner = RecordedWinner::Disconnected;
                        w.winner_time_us = Some(w.now_us);
                        w.terminal_count = w.terminal_count.saturating_add(1);
                    }
                }
                CallStep::OldGenProbe => {
                    w.old_gen_probe = ActorPc::Done;
                    if matches!(
                        w.direct.claim_reply_waiter(1, 10),
                        DirectClaimDecision::Claimed { .. }
                    ) {
                        w.committed_preserved = false;
                    }
                }
                CallStep::Advance19 => w.now_us = 19,
                CallStep::Advance20 => w.now_us = 20,
            }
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
        |w| CallTermKey {
            now_us: w.now_us,
            replier: w.replier,
            canceller: w.canceller,
            disconnector: w.disconnector,
            old_gen_probe: w.old_gen_probe,
            slot_term: match w.slot.termination {
                TerminationState::Waiting => 0,
                TerminationState::Claimed => 1,
                TerminationState::Decided(_) => 2,
            },
            direct_empty: w.direct.is_empty(),
            winner: w.winner,
            winner_time_us: w.winner_time_us,
            terminal_count: w.terminal_count,
            e2e_steps: w.e2e_steps,
            committed_preserved: w.committed_preserved,
            app_observed_winner: w.app_observed_winner,
            layer_mismatch: w.layer_mismatch.is_some(),
        },
        |w| {
            let mut out = Vec::new();
            match w.replier {
                ReplierPc::NotSent => {
                    out.push((CallStep::SendDone, "replier:send_done".to_owned()));
                }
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
            if w.canceller == ActorPc::Ready {
                out.push((CallStep::Cancel, "canceller:cancel".to_owned()));
                if w.now_us >= w.deadline_us {
                    out.push((CallStep::Timeout, "clock:timeout".to_owned()));
                }
            }
            if w.disconnector == ActorPc::Ready {
                out.push((CallStep::Disconnect, "disconnector:hard_revoke".to_owned()));
            }
            if w.old_gen_probe == ActorPc::Ready {
                out.push((CallStep::OldGenProbe, "old_gen:reply_probe".to_owned()));
            }
            if w.now_us == 10 {
                out.push((CallStep::Advance19, "clock:19us".to_owned()));
            } else if w.now_us == 19 {
                out.push((CallStep::Advance20, "clock:20us_deadline".to_owned()));
            }
            out
        },
        |before, step, after| Ok(match step {
            CallStep::ClaimReply => Some(if after.replier == ReplierPc::ClaimedPrePrepare {
                "reply_claimed"
            } else {
                "reply_claim_rejected"
            }),
            CallStep::PrepareResult => Some("result_prepared"),
            CallStep::CommitReply => Some(if after.winner == RecordedWinner::ReplyOk && before.winner == RecordedWinner::None {
                "winner_reply_ok"
            } else if after.winner == RecordedWinner::Timeout && before.winner == RecordedWinner::None {
                "winner_timeout_at_commit"
            } else {
                "late_commit_after_terminal"
            }),
            CallStep::AppConsume => Some("app_consumed_reply"),
            CallStep::Cancel => Some(if after.winner == RecordedWinner::Cancelled && before.winner == RecordedWinner::None {
                if before.slot.termination == TerminationState::Claimed {
                    "winner_cancel_post_claim"
                } else {
                    "winner_cancel_pre_claim"
                }
            } else {
                "cancel_after_terminal"
            }),
            CallStep::Timeout => Some(if after.winner == RecordedWinner::Timeout && before.winner == RecordedWinner::None {
                "winner_timeout"
            } else {
                "timeout_after_terminal"
            }),
            CallStep::Disconnect => Some(if after.winner == RecordedWinner::Disconnected && before.winner == RecordedWinner::None {
                if before.slot.termination == TerminationState::Claimed {
                    "winner_disconnect_post_claim"
                } else {
                    "winner_disconnect_pre_claim"
                }
            } else {
                "disconnect_after_terminal"
            }),
            CallStep::OldGenProbe => Some("old_gen_probed"),
            _ => None,
        }),
        |w, is_terminal, path| {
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
                    detail: "committed result overwritten or stale gen=1 claimed active waiter"
                        .to_owned(),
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
            if w.winner == RecordedWinner::ReplyOk
                && w.winner_time_us.is_some_and(|t| t >= w.deadline_us)
            {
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
        },
    )
}

// ============================================================================
// Model 2: Cross-Shard Close (faithful shard-lock critical sections matching
//          crates/runtime/src/routing.rs:2559,2619,1394 & global.rs:154,
//          repeated touch on already-touched shard, unlocked direct recheck,
//          duplicate close, same-name reconnect, and isolated sibling)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CrossShardStep {
    Sub0Enqueue,
    /// Submitter 0 acquires shard0 lock, performs `mark_shard_touched(0)` (SeqCst store mask
    /// + SeqCst load alive) and commits first call under the SAME shard0 lock!
    Sub0LockTouchAndCommit,
    /// Submitter 0 acquires shard0 lock a SECOND time (shard0 already touched) to verify
    /// repeated submit on an already-touched shard cannot commit after close.
    Sub0SecondSubmit,
    Sub0LateResult,
    /// Submitter 1 acquires shard1 lock, performs `mark_shard_touched(1)` and plans direct
    /// attachment, then drops shard1 lock (unlocked socketpair creation).
    Sub1LockTouchAndPlanDirect,
    /// Submitter 1 reacquires shard1 lock after unlocked socketpair creation and rechecks
    /// `alive && planned` (`finish_attachment`).
    Sub1LockFinishDirect,
    CloserClearAlive,
    CloserLoadMask,
    CloserCleanShard0,
    CloserCleanShard1,
    CloserRemoveName,
    CloserFinish,
    DupCloserClearAlive,
    DupCloserFinish,
    ReconnectAttach,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Sub0Pc {
    Start,
    Queued,
    FirstCommitted,
    SecondDone,
    LateResultDone,
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Sub1Pc {
    Start,
    PlannedDirectUnlocked,
    Committed,
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CloserPc {
    Start,
    AliveCleared,
    MaskLoaded,
    NameRemoved,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DupCloserPc {
    Start,
    AliveCleared,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ReconnectPc {
    Waiting,
    AttachedFresh,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CrossShardState {
    alive: bool,
    touched_mask: u8,
    cleaned_up: bool,
    old_name_registered: bool,
    new_session_id: Option<u8>,
    tx_cleared: bool,
    shard0_old_res: u8,
    shard0_old_call: bool,
    shard1_old_planned_direct: bool,
    shard1_old_active_direct: bool,
    shard0_sibling_res: u8,
    shard1_sibling_res: u8,
    shard0_new_res: u8,
    closer_mask: u8,
    new_session_inherited_old: bool,
    sub0: Sub0Pc,
    sub1: Sub1Pc,
    closer: CloserPc,
    dup_closer: DupCloserPc,
    reconnector: ReconnectPc,
}

/// Explore submission, owner execution, unordered cleanup acknowledgements
/// and same-name reconnect. The first closer owns the mask, all others return.
pub fn check_cross_shard_close_model() -> Result<ModelReport, ModelViolation> {
    check_cross_shard_close_model_inner(false)
}

pub fn check_cross_shard_close_model_with_bug(
    inject_skip_alive_check: bool,
) -> Result<ModelReport, ModelViolation> {
    check_cross_shard_close_model_inner(inject_skip_alive_check)
}

fn check_cross_shard_close_model_inner(
    inject_skip_alive_check: bool,
) -> Result<ModelReport, ModelViolation> {
    let replay = move |prefix: &[CrossShardStep]| -> CrossShardState {
        let mut s = CrossShardState {
            alive: true,
            touched_mask: 0,
            cleaned_up: false,
            old_name_registered: true,
            new_session_id: None,
            tx_cleared: false,
            shard0_old_res: 0,
            shard0_old_call: false,
            shard1_old_planned_direct: false,
            shard1_old_active_direct: false,
            shard0_sibling_res: 1,
            shard1_sibling_res: 1,
            shard0_new_res: 0,
            closer_mask: 0,
            new_session_inherited_old: false,
            sub0: Sub0Pc::Start,
            sub1: Sub1Pc::Start,
            closer: CloserPc::Start,
            dup_closer: DupCloserPc::Start,
            reconnector: ReconnectPc::Waiting,
        };
        for &step in prefix {
            match step {
                CrossShardStep::Sub0Enqueue => s.sub0 = Sub0Pc::Queued,
                CrossShardStep::Sub0LockTouchAndCommit => {
                    // Atomic under shard0 lock: `mark_shard_touched(0)` sets bit 0 (SeqCst)
                    // then checks `alive` (SeqCst); if alive, commits under the same shard0 lock!
                    s.touched_mask |= 1 << 0;
                    let ok = if inject_skip_alive_check {
                        true
                    } else {
                        s.alive
                    };
                    if ok {
                        s.shard0_old_res += 1;
                        s.shard0_old_call = true;
                        s.sub0 = Sub0Pc::FirstCommitted;
                    } else {
                        s.sub0 = Sub0Pc::Rejected;
                    }
                }
                CrossShardStep::Sub0SecondSubmit => {
                    // Repeated submit on an already-touched shard under shard0 lock:
                    // MUST still check `alive` so post-close calls cannot resurrect shard0!
                    let ok = if inject_skip_alive_check {
                        true
                    } else {
                        s.alive
                    };
                    if ok {
                        s.shard0_old_res += 1;
                    }
                    s.sub0 = Sub0Pc::SecondDone;
                }
                CrossShardStep::Sub0LateResult => {
                    s.shard0_old_call = false;
                    s.sub0 = Sub0Pc::LateResultDone;
                }
                CrossShardStep::Sub1LockTouchAndPlanDirect => {
                    // Under shard1 lock: `mark_shard_touched(1)` + plan direct, then drop lock.
                    s.touched_mask |= 1 << 1;
                    if s.alive {
                        s.shard1_old_planned_direct = true;
                        s.sub1 = Sub1Pc::PlannedDirectUnlocked;
                    } else {
                        s.sub1 = Sub1Pc::Rejected;
                    }
                }
                CrossShardStep::Sub1LockFinishDirect => {
                    // Reacquire shard1 lock after unlocked socketpair creation and recheck!
                    if s.shard1_old_planned_direct && s.alive {
                        s.shard1_old_planned_direct = false;
                        s.shard1_old_active_direct = true;
                        s.sub1 = Sub1Pc::Committed;
                    } else {
                        s.shard1_old_planned_direct = false;
                        s.sub1 = Sub1Pc::Rejected;
                    }
                }
                CrossShardStep::CloserClearAlive => {
                    s.alive = false;
                    s.closer = CloserPc::AliveCleared;
                }
                CrossShardStep::CloserLoadMask => {
                    s.closer_mask = s.touched_mask;
                    s.closer = CloserPc::MaskLoaded;
                }
                CrossShardStep::CloserCleanShard0 => {
                    if (s.closer_mask & (1 << 0)) != 0 {
                        s.shard0_old_res = 0;
                        s.shard0_old_call = false;
                    }
                    s.closer_mask &= !1;
                }
                CrossShardStep::CloserCleanShard1 => {
                    if (s.closer_mask & (1 << 1)) != 0 {
                        s.shard1_old_planned_direct = false;
                        s.shard1_old_active_direct = false;
                    }
                    s.closer_mask &= !2;
                }
                CrossShardStep::CloserRemoveName => {
                    s.tx_cleared = true;
                    s.old_name_registered = false;
                    s.closer = CloserPc::NameRemoved;
                }
                CrossShardStep::CloserFinish => {
                    s.cleaned_up = true;
                    s.closer = CloserPc::Done;
                }
                CrossShardStep::DupCloserClearAlive => {
                    s.alive = false;
                    s.dup_closer = DupCloserPc::AliveCleared;
                }
                CrossShardStep::DupCloserFinish => {
                    s.dup_closer = DupCloserPc::Done;
                }
                CrossShardStep::ReconnectAttach => {
                    if s.shard0_old_res != 0
                        || s.shard0_old_call
                        || s.shard1_old_planned_direct
                        || s.shard1_old_active_direct
                    {
                        s.new_session_inherited_old = true;
                    }
                    s.new_session_id = Some(2);
                    s.shard0_new_res = 1;
                    s.reconnector = ReconnectPc::AttachedFresh;
                }
            }
        }
        s
    };

    run_bfs_prefix(
        "CrossShardClose",
        "2 shards (shard-lock critical sections), 2 cross-shard submitters (sub0: enqueue+first-touch+second-submit+late-result; sub1: first-touch+unlocked-direct-plan+recheck), closer, duplicate closer, same-name reconnect, 1 isolated sibling; max_depth=24".to_owned(),
        vec![
            ("sub0:lock_touch_commit", "shards[0].lock() + SessionRecord::mark_shard_touched(0) + execute_call"),
            ("sub0:second_submit", "shards[0].lock() repeated submit on already-touched shard checking alive"),
            ("sub1:lock_touch_plan", "shards[1].lock() + mark_shard_touched(1) + DirectGrantCoordinator::propose_for_token"),
            ("sub1:lock_finish_direct", "shards[1].lock() + DirectGrantCoordinator::finish_attachment recheck"),
            ("closer:clear_alive..finish", "Runtime::disconnect_with_reason (SeqCst alive.swap(false), touched_shards, unordered cleanup acks, remove_name)"),
            ("dup_closer", "Concurrent duplicate disconnect_with_reason"),
            ("reconnector:same_name_attach", "Fresh session attach reusing app name after name release"),
        ],
        vec![
            "No infinite stream of new submitters",
            "Both owners eventually process queued work and cleanup",
        ],
        vec![
            "Worker thread panic/crash mid-cleanup",
            "Weak-memory non-SeqCst orderings (production uses SeqCst for both alive and touched_shards)",
        ],
        24,
        131_072,
        false,
        replay,
        |s| s.clone(),
        |s| {
            let mut out = Vec::new();
            match s.sub0 {
                Sub0Pc::Start => out.push((CrossShardStep::Sub0Enqueue,"sub0:enqueue".to_owned())),
                Sub0Pc::Queued => {
                    out.push((
                        CrossShardStep::Sub0LockTouchAndCommit,
                        "sub0:lock_touch_commit".to_owned(),
                    ));
                }
                Sub0Pc::FirstCommitted => {
                    out.push((
                        CrossShardStep::Sub0SecondSubmit,
                        "sub0:second_submit".to_owned(),
                    ));
                }
                Sub0Pc::SecondDone => {
                    out.push((
                        CrossShardStep::Sub0LateResult,
                        "sub0:late_result".to_owned(),
                    ));
                }
                Sub0Pc::LateResultDone | Sub0Pc::Rejected => {}
            }
            match s.sub1 {
                Sub1Pc::Start => {
                    out.push((
                        CrossShardStep::Sub1LockTouchAndPlanDirect,
                        "sub1:lock_touch_plan".to_owned(),
                    ));
                }
                Sub1Pc::PlannedDirectUnlocked => {
                    out.push((
                        CrossShardStep::Sub1LockFinishDirect,
                        "sub1:lock_finish_direct".to_owned(),
                    ));
                }
                Sub1Pc::Committed | Sub1Pc::Rejected => {}
            }
            match s.closer {
                CloserPc::Start => out.push((
                    CrossShardStep::CloserClearAlive,
                    "closer:clear_alive".to_owned(),
                )),
                CloserPc::AliveCleared => out.push((CrossShardStep::CloserLoadMask,"closer:load_mask".to_owned())),
                CloserPc::MaskLoaded => {
                    if s.closer_mask & 1 != 0 {out.push((CrossShardStep::CloserCleanShard0,"owner0:cleanup_ack".to_owned()));}
                    if s.closer_mask & 2 != 0 {out.push((CrossShardStep::CloserCleanShard1,"owner1:cleanup_ack".to_owned()));}
                    if s.closer_mask==0 {out.push((CrossShardStep::CloserRemoveName,"closer:remove_name".to_owned()));}
                }
                CloserPc::NameRemoved => {
                    out.push((CrossShardStep::CloserFinish, "closer:finish".to_owned()));
                }
                _ => {}
            }
            match s.dup_closer {
                DupCloserPc::Start if !s.alive => out.push((
                    CrossShardStep::DupCloserClearAlive,
                    "dup_closer:clear_alive".to_owned(),
                )),
                DupCloserPc::AliveCleared => out.push((
                    CrossShardStep::DupCloserFinish,
                    "dup_closer:already_closing".to_owned(),
                )),
                _ => {}
            }
            if s.reconnector == ReconnectPc::Waiting && !s.old_name_registered {
                out.push((
                    CrossShardStep::ReconnectAttach,
                    "reconnector:same_name_attach".to_owned(),
                ));
            }
            out
        },
        |before, step, after| Ok(match step {
            CrossShardStep::Sub0LockTouchAndCommit => Some(if after.sub0 == Sub0Pc::FirstCommitted {
                "sub0_first_touch_committed"
            } else {
                "sub0_first_touch_rejected"
            }),
            CrossShardStep::Sub0SecondSubmit => Some(if after.shard0_old_res > before.shard0_old_res {
                "sub0_second_committed"
            } else {
                "sub0_second_rejected_after_close"
            }),
            CrossShardStep::Sub0LateResult => Some(if before.shard0_old_call {
                "late_result_live"
            } else {
                "late_result_after_cleanup"
            }),
            CrossShardStep::Sub1LockTouchAndPlanDirect => {
                Some(if after.sub1 == Sub1Pc::PlannedDirectUnlocked {
                    "direct_planned"
                } else {
                    "sub1_rejected_dekker"
                })
            }
            CrossShardStep::Sub1LockFinishDirect => Some(if after.sub1 == Sub1Pc::Committed {
                "direct_finish_committed"
            } else {
                "direct_finish_aborted_recheck"
            }),
            CrossShardStep::CloserCleanShard1 if before.closer_mask==3 => Some("shard1_ack_first"),
            CrossShardStep::CloserCleanShard0 if before.closer_mask==3 => Some("shard0_ack_first"),
            CrossShardStep::CloserClearAlive if before.sub0==Sub0Pc::Queued => Some("closed_with_queued_work"),
            CrossShardStep::CloserFinish => Some("close_completed"),
            CrossShardStep::DupCloserFinish => Some("dup_close_idempotent"),
            CrossShardStep::ReconnectAttach => Some("same_name_reconnected"),
            _ => None,
        }),
        |s, is_terminal, path| {
            if s.shard0_sibling_res != 1 || s.shard1_sibling_res != 1 {
                return Err(ModelViolation {
                    model: "CrossShardClose",
                    property: "sibling_session_isolation",
                    detail: "unrelated sibling session resources were disturbed".to_owned(),
                    schedule: path.to_vec(),
                });
            }
            if s.new_session_inherited_old {
                return Err(ModelViolation {
                    model: "CrossShardClose",
                    property: "no_stale_work_inherited_on_same_name_reconnect",
                    detail: "same-name reconnect observed leftover old session shard state"
                        .to_owned(),
                    schedule: path.to_vec(),
                });
            }
            if s.cleaned_up
                && (s.shard0_old_res != 0
                    || s.shard0_old_call
                    || s.shard1_old_planned_direct
                    || s.shard1_old_active_direct)
            {
                return Err(ModelViolation {
                    model: "CrossShardClose",
                    property: "no_leak_or_resurrection_after_close",
                    detail: format!(
                        "leaked old state after cleaned_up=true: s0_res={} s0_call={} s1_plan={} s1_act={}",
                        s.shard0_old_res,
                        s.shard0_old_call,
                        s.shard1_old_planned_direct,
                        s.shard1_old_active_direct
                    ),
                    schedule: path.to_vec(),
                });
            }
            if is_terminal
                && (!s.cleaned_up
                    || s.old_name_registered
                    || !s.tx_cleared
                    || s.new_session_id != Some(2)
                    || s.shard0_old_res != 0
                    || s.shard0_old_call
                    || s.shard1_old_planned_direct
                    || s.shard1_old_active_direct)
            {
                return Err(ModelViolation {
                    model: "CrossShardClose",
                    property: "complete_reclamation_and_reconnect",
                    detail: format!("incomplete terminal state: {s:?}"),
                    schedule: path.to_vec(),
                });
            }
            Ok(TerminalKindReport::QuiescentOk)
        },
    )
}

// ============================================================================
// Model 3: Shared Subscription (2 consumers, 2 overlapping groups, 1 pre-ACK sample,
//          complete judgment history in dedup key + exact mandatory flush assertion)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SharedSubStep {
    SampleEvB,
    C1Leave,
    C2ReenterH3,
    ReplaceAttemptG1,
    AckG1,
    AckG2,
}

struct SharedSubWorld {
    ledger: ConsumerGroupLedger,
    c1_present: bool,
    c1_left: bool,
    c2_reentered: bool,
    sample_arrived: bool,
    /// True iff `SampleEvB` arrived while neither G1 nor G2 was active yet (so it entered
    /// the pre-ACK buffer under `admitted_g1` and `admitted_g2`).
    sample_buffered_pre_ack: bool,
    sample_admitted_g1: Option<(u64, u64)>,
    sample_admitted_g2: Option<(u64, u64)>,
    sample_flushed: bool,
    attempt_replaced: bool,
    g1_acked: bool,
    g2_acked: bool,
    gen_g1: u64,
    gen_g2: u64,
    dp_g1: someipx_protocol::id::EventgroupDemandPeriod,
    dp_g2: someipx_protocol::id::EventgroupDemandPeriod,
    attempt_g1: u64,
    pre_ack_admitted_handles: BTreeSet<HandleId>,
    flushed_recipients: BTreeSet<HandleId>,
    live_delivered_recipients: BTreeSet<HandleId>,
    missing_required_flush: bool,
    illegal_transfer: bool,
    missing_active_status: bool,
}

/// Complete state deduplication key containing ALL judgment history read by
/// invariants (`pre_ack_admitted_handles`, admission generations/attempts, flush history, etc.)
/// so no two distinguishable histories are ever merged.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SharedSubKey {
    c1_present: bool,
    c1_left: bool,
    c2_reentered: bool,
    sample_arrived: bool,
    sample_buffered_pre_ack: bool,
    sample_admitted_g1: Option<(u64, u64)>,
    sample_admitted_g2: Option<(u64, u64)>,
    sample_flushed: bool,
    attempt_replaced: bool,
    g1_acked: bool,
    g2_acked: bool,
    gen_g1: u64,
    gen_g2: u64,
    attempt_g1: u64,
    pending_count: usize,
    active_groups: BTreeSet<u16>,
    pre_ack_admitted_handles: BTreeSet<HandleId>,
    flushed_recipients: BTreeSet<HandleId>,
    live_delivered_recipients: BTreeSet<HandleId>,
    missing_required_flush: bool,
    illegal_transfer: bool,
    missing_active_status: bool,
}

/// Exhaustively check shared subscription across 2 consumers, 2 overlapping eventgroups
/// (`G1={evA, evB, fieldN}`, `G2={evB, evC}`), and 1 pre-ACK sample interleaved with
/// consumer leave, consumer re-enter, SD ACK, and attempt replacement using REAL
/// `ServiceRegistry` and `ConsumerGroupLedger`.
pub fn check_shared_subscription_model() -> Result<ModelReport, ModelViolation> {
    check_shared_subscription_model_opts(false, false)
}

/// Configurable entry point supporting unpruned equivalence verification
/// (`disable_dedup = true`) and negative self-check (`inject_drop_flush = true`).
pub fn check_shared_subscription_model_opts(
    disable_dedup: bool,
    inject_drop_flush: bool,
) -> Result<ModelReport, ModelViolation> {
    let dom = DomainServiceKey::new("ecu", 0x1234, 1, 1);
    let members = vec![
        EventMemberSpec {
            id: 0x8001,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: false,
        },
        EventMemberSpec {
            id: 0x8002,
            transport: ProviderTransport::Tcp,
            groups: BTreeSet::from([1, 2]),
            is_field_notifier: false,
        },
        EventMemberSpec {
            id: 0x8003,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: true,
        },
        EventMemberSpec {
            id: 0x8004,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([2]),
            is_field_notifier: false,
        },
    ];

    let replay = move |prefix: &[SharedSubStep]| -> SharedSubWorld {
        let mut reg = ServiceRegistry::new(16);
        reg.ensure_session(
            SessionId(1),
            SessionRole::Local,
            BTreeMap::new(),
            BTreeMap::new(),
        );
        reg.ensure_session(
            SessionId(2),
            SessionRole::Local,
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let empty = BTreeSet::new();
        let mut sactions = Vec::new();
        reg.register_subscription(
            HandleId(1),
            SessionId(1),
            dom.clone(),
            BTreeSet::from([0x8001, 0x8002, 0x8003]),
            BTreeSet::from([1, 2]),
            None,
            &empty,
            &empty,
            &mut sactions,
        )
        .unwrap();
        reg.register_subscription(
            HandleId(2),
            SessionId(2),
            dom.clone(),
            BTreeSet::from([0x8002, 0x8004]),
            BTreeSet::from([1, 2]),
            None,
            &empty,
            &empty,
            &mut sactions,
        )
        .unwrap();
        let mut ledger = ConsumerGroupLedger::new(
            RemoteInterestPeriod(1),
            SubscriptionPeriod(1),
            false,
            64 * 1024,
        );
        let mut cactions = Vec::new();
        let dp = reg.service_group_demand_periods(&dom);
        ledger.bind_dynamic_group(
            1,
            dp[&1],
            SdSubscriptionGeneration(1),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut cactions,
        );
        ledger.bind_dynamic_group(
            2,
            dp[&2],
            SdSubscriptionGeneration(2),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut cactions,
        );
        ledger.sync_groups_and_events(
            &members,
            BTreeSet::from([0x8001, 0x8002, 0x8003, 0x8004]),
            &BTreeSet::from([1, 2]),
            &dp,
            &BTreeSet::from([HandleId(1), HandleId(2)]),
            &mut cactions,
        );

        let mut w = SharedSubWorld {
            ledger,
            c1_present: true,
            c1_left: false,
            c2_reentered: false,
            sample_arrived: false,
            sample_buffered_pre_ack: false,
            sample_admitted_g1: None,
            sample_admitted_g2: None,
            sample_flushed: false,
            attempt_replaced: false,
            g1_acked: false,
            g2_acked: false,
            gen_g1: 1,
            gen_g2: 2,
            dp_g1: dp[&1],
            dp_g2: dp[&2],
            attempt_g1: 1,
            pre_ack_admitted_handles: BTreeSet::new(),
            flushed_recipients: BTreeSet::new(),
            live_delivered_recipients: BTreeSet::new(),
            missing_required_flush: false,
            illegal_transfer: false,
            missing_active_status: false,
        };

        let now = MonoTime::from_micros(5_000);
        for &step in prefix {
            let live_handles = |st: &SharedSubWorld| -> BTreeSet<HandleId> {
                let mut h = BTreeSet::new();
                if st.c1_present {
                    h.insert(HandleId(1));
                }
                h.insert(if st.c2_reentered {
                    HandleId(3)
                } else {
                    HandleId(2)
                });
                h
            };
            let all_consumers = |st: &SharedSubWorld| -> BTreeMap<HandleId, Vec<u16>> {
                let mut m = BTreeMap::new();
                if st.c1_present {
                    m.insert(HandleId(1), vec![0x8001, 0x8002, 0x8003]);
                }
                let h = if st.c2_reentered {
                    HandleId(3)
                } else {
                    HandleId(2)
                };
                m.insert(h, vec![0x8002, 0x8004]);
                m
            };

            match step {
                SharedSubStep::SampleEvB => {
                    w.sample_arrived = true;
                    let consumers = all_consumers(&w);
                    let live = live_handles(&w);
                    let mut ca = Vec::new();
                    w.ledger
                        .on_notification(now, &members[1], 32, &consumers, &mut ca);
                    if w.g1_acked || w.g2_acked {
                        // Already active on at least one covering group -> MUST deliver live!
                        let delivered = ca
                            .iter()
                            .any(|a| matches!(a, ConsumerAction::DeliverLive { event_id: 0x8002 }));
                        if delivered {
                            w.live_delivered_recipients = live;
                        } else {
                            w.missing_required_flush = true;
                        }
                    } else if w.ledger.pending_sample_count() > 0 {
                        w.sample_buffered_pre_ack = true;
                        w.sample_admitted_g1 = Some((w.gen_g1, w.attempt_g1));
                        w.sample_admitted_g2 = Some((w.gen_g2, 1));
                        w.pre_ack_admitted_handles = live;
                    } else {
                        // Neither group active and both groups pre_ack_eligible -> MUST buffer!
                        w.missing_required_flush = true;
                    }
                }
                SharedSubStep::C1Leave => {
                    w.c1_present = false;
                    w.c1_left = true;
                    let _ = reg.release(SessionId(1), HandleId(1), &empty, &empty, &mut sactions);
                    let dp = reg.service_group_demand_periods(&dom);
                    let tg: BTreeSet<u16> = dp.keys().copied().collect();
                    let live = live_handles(&w);
                    let mut ca = Vec::new();
                    w.ledger.sync_groups_and_events(
                        &members,
                        BTreeSet::from([0x8001, 0x8002, 0x8003, 0x8004]),
                        &tg,
                        &dp,
                        &live,
                        &mut ca,
                    );
                }
                SharedSubStep::C2ReenterH3 => {
                    w.c2_reentered = true;
                    let _ = reg.release(SessionId(2), HandleId(2), &empty, &empty, &mut sactions);
                    let _ = reg.register_subscription(
                        HandleId(3),
                        SessionId(2),
                        dom.clone(),
                        BTreeSet::from([0x8002, 0x8004]),
                        BTreeSet::from([1, 2]),
                        None,
                        &empty,
                        &empty,
                        &mut sactions,
                    );
                    let dp = reg.service_group_demand_periods(&dom);
                    let tg: BTreeSet<u16> = dp.keys().copied().collect();
                    let live = live_handles(&w);
                    let mut ca = Vec::new();
                    w.ledger.sync_groups_and_events(
                        &members,
                        BTreeSet::from([0x8001, 0x8002, 0x8003, 0x8004]),
                        &tg,
                        &dp,
                        &live,
                        &mut ca,
                    );
                    // When c1 had already left before h2 released, demand temporarily dropped to 0,
                    // advancing EventgroupDemandPeriod. Mirror event_bridge binding the new SD
                    // generation for the fresh demand period.
                    if dp[&1] != w.dp_g1 {
                        w.dp_g1 = dp[&1];
                        w.gen_g1 = w.gen_g1.max(w.gen_g2) + 1;
                        w.attempt_g1 = 1;
                        w.g1_acked = false;
                        w.ledger.bind_dynamic_group(
                            1,
                            w.dp_g1,
                            SdSubscriptionGeneration(w.gen_g1),
                            Some(SdSubscriptionAttemptState {
                                attempt: SdSubscriptionAttempt(1),
                                pre_ack_eligible: true,
                            }),
                            &mut ca,
                        );
                    }
                    if dp[&2] != w.dp_g2 {
                        w.dp_g2 = dp[&2];
                        w.gen_g2 = w.gen_g1.max(w.gen_g2) + 1;
                        w.g2_acked = false;
                        w.ledger.bind_dynamic_group(
                            2,
                            w.dp_g2,
                            SdSubscriptionGeneration(w.gen_g2),
                            Some(SdSubscriptionAttemptState {
                                attempt: SdSubscriptionAttempt(1),
                                pre_ack_eligible: true,
                            }),
                            &mut ca,
                        );
                    }
                }
                SharedSubStep::ReplaceAttemptG1 => {
                    w.attempt_replaced = true;
                    w.attempt_g1 += 1;
                    let mut ca = Vec::new();
                    w.ledger.sync_group_attempt(
                        1,
                        SdSubscriptionGeneration(w.gen_g1),
                        Some(SdSubscriptionAttemptState {
                            attempt: SdSubscriptionAttempt(w.attempt_g1),
                            pre_ack_eligible: true,
                        }),
                        &mut ca,
                    );
                }
                SharedSubStep::AckG1 => {
                    w.g1_acked = true;
                    let live = live_handles(&w);
                    let mut ca = Vec::new();
                    let applied = w.ledger.on_sd_subscription_state(
                        &members,
                        1,
                        SdSubscriptionGeneration(w.gen_g1),
                        SdSubscriptionAttempt(w.attempt_g1),
                        SdSubState::Active,
                        &live,
                        &mut ca,
                    );
                    if !applied {
                        w.missing_active_status = true;
                    }
                    let actions_iter: Vec<ConsumerAction> =
                        if inject_drop_flush { Vec::new() } else { ca };
                    let mut got_active = false;
                    let mut actual_flush: BTreeSet<HandleId> = BTreeSet::new();
                    for a in actions_iter {
                        match a {
                            ConsumerAction::SetStatus {
                                state: someipx_protocol::service::SubscriptionStatus::Active,
                                ..
                            } => got_active = true,
                            ConsumerAction::FlushPendingSample { recipients, .. } => {
                                for h in recipients {
                                    if !w.pre_ack_admitted_handles.contains(&h)
                                        || !live.contains(&h)
                                    {
                                        w.illegal_transfer = true;
                                    }
                                    actual_flush.insert(h);
                                }
                            }
                            _ => {}
                        }
                    }
                    if !got_active && !inject_drop_flush {
                        w.missing_active_status = true;
                    }
                    // Independent exact expectation for pre-ACK flush on G1 ACK:
                    let expected_flush: BTreeSet<HandleId> = if w.sample_buffered_pre_ack
                        && !w.sample_flushed
                        && w.sample_admitted_g1 == Some((w.gen_g1, w.attempt_g1))
                    {
                        w.pre_ack_admitted_handles
                            .intersection(&live)
                            .copied()
                            .collect()
                    } else {
                        BTreeSet::new()
                    };
                    if actual_flush != expected_flush {
                        w.missing_required_flush = true;
                    }
                    if !actual_flush.is_empty() {
                        w.sample_flushed = true;
                        w.flushed_recipients.extend(actual_flush);
                    }
                }
                SharedSubStep::AckG2 => {
                    w.g2_acked = true;
                    let live = live_handles(&w);
                    let mut ca = Vec::new();
                    let applied = w.ledger.on_sd_subscription_state(
                        &members,
                        2,
                        SdSubscriptionGeneration(w.gen_g2),
                        SdSubscriptionAttempt(1),
                        SdSubState::Active,
                        &live,
                        &mut ca,
                    );
                    if !applied {
                        w.missing_active_status = true;
                    }
                    let actions_iter: Vec<ConsumerAction> =
                        if inject_drop_flush { Vec::new() } else { ca };
                    let mut got_active = false;
                    let mut actual_flush: BTreeSet<HandleId> = BTreeSet::new();
                    for a in actions_iter {
                        match a {
                            ConsumerAction::SetStatus {
                                state: someipx_protocol::service::SubscriptionStatus::Active,
                                ..
                            } => got_active = true,
                            ConsumerAction::FlushPendingSample { recipients, .. } => {
                                for h in recipients {
                                    if !w.pre_ack_admitted_handles.contains(&h)
                                        || !live.contains(&h)
                                    {
                                        w.illegal_transfer = true;
                                    }
                                    actual_flush.insert(h);
                                }
                            }
                            _ => {}
                        }
                    }
                    if !got_active && !inject_drop_flush {
                        w.missing_active_status = true;
                    }
                    // Independent exact expectation for pre-ACK flush on G2 ACK:
                    // Even if G1 attempt was replaced, G2 (gen_g2, attempt=1) STILL covers evB!
                    let expected_flush: BTreeSet<HandleId> = if w.sample_buffered_pre_ack
                        && !w.sample_flushed
                        && w.sample_admitted_g2 == Some((w.gen_g2, 1))
                    {
                        w.pre_ack_admitted_handles
                            .intersection(&live)
                            .copied()
                            .collect()
                    } else {
                        BTreeSet::new()
                    };
                    if actual_flush != expected_flush {
                        w.missing_required_flush = true;
                    }
                    if !actual_flush.is_empty() {
                        w.sample_flushed = true;
                        w.flushed_recipients.extend(actual_flush);
                    }
                }
            }
        }
        w
    };

    run_bfs_prefix(
        "SharedSubscription",
        "2 consumers (c1={evA,evB,fieldN}, c2={evB,evC}), 2 overlapping groups G1/G2, 1 pre-ACK evB sample, c1 leave, c2 leave+re-enter (HandleId 3), G1 attempt replacement, G1/G2 ACKs; max_depth=10".to_owned(),
        vec![
            ("sample:pre_ack_evB", "ConsumerGroupLedger::on_notification"),
            ("c1:leave", "ServiceRegistry::release + ConsumerGroupLedger::sync_groups_and_events"),
            ("c2:replace_h2_with_h3", "ServiceRegistry::release(h2) + register_subscription(h3)"),
            ("sd:replace_attempt_g1", "ConsumerGroupLedger::sync_group_attempt(attempt=2)"),
            ("sd:ack_g1/g2", "ConsumerGroupLedger::on_sd_subscription_state(Active)"),
        ],
        vec![
            "Finite subscription transitions; ACK eventually arrives for live attempts",
            "Demand period computed strictly by ServiceRegistry",
        ],
        vec![
            "32-entry pending buffer overflow (verified in integrated_simulation and dynamic_field_capacity.py)",
            "4-bit SD Counter wraparound across 32+ cycles (verified in integrated_simulation)",
        ],
        10,
        65_536,
        disable_dedup,
        replay,
        |w| SharedSubKey {
            c1_present: w.c1_present,
            c1_left: w.c1_left,
            c2_reentered: w.c2_reentered,
            sample_arrived: w.sample_arrived,
            sample_buffered_pre_ack: w.sample_buffered_pre_ack,
            sample_admitted_g1: w.sample_admitted_g1,
            sample_admitted_g2: w.sample_admitted_g2,
            sample_flushed: w.sample_flushed,
            attempt_replaced: w.attempt_replaced,
            g1_acked: w.g1_acked,
            g2_acked: w.g2_acked,
            gen_g1: w.gen_g1,
            gen_g2: w.gen_g2,
            attempt_g1: w.attempt_g1,
            pending_count: w.ledger.pending_sample_count(),
            active_groups: w.ledger.active_groups().clone(),
            pre_ack_admitted_handles: w.pre_ack_admitted_handles.clone(),
            flushed_recipients: w.flushed_recipients.clone(),
            live_delivered_recipients: w.live_delivered_recipients.clone(),
            missing_required_flush: w.missing_required_flush,
            illegal_transfer: w.illegal_transfer,
            missing_active_status: w.missing_active_status,
        },
        |w| {
            let mut out = Vec::new();
            if !w.sample_arrived {
                out.push((SharedSubStep::SampleEvB, "sample:evB".to_owned()));
            }
            if w.c1_present && !w.c1_left {
                out.push((SharedSubStep::C1Leave, "c1:leave".to_owned()));
            }
            if !w.c2_reentered {
                out.push((SharedSubStep::C2ReenterH3, "c2:reenter_h3".to_owned()));
            }
            if !w.attempt_replaced && !w.g1_acked {
                out.push((
                    SharedSubStep::ReplaceAttemptG1,
                    "sd:replace_attempt_g1".to_owned(),
                ));
            }
            if !w.g1_acked {
                out.push((SharedSubStep::AckG1, "sd:ack_g1".to_owned()));
            }
            if !w.g2_acked {
                out.push((SharedSubStep::AckG2, "sd:ack_g2".to_owned()));
            }
            out
        },
        |before, step, after| Ok(match step {
            SharedSubStep::SampleEvB => Some(if after.sample_buffered_pre_ack {
                "sample_buffered_pre_ack"
            } else {
                "sample_delivered_live"
            }),
            SharedSubStep::C1Leave => Some("c1_left"),
            SharedSubStep::C2ReenterH3 => Some("c2_reentered"),
            SharedSubStep::ReplaceAttemptG1 => Some("g1_attempt_replaced"),
            SharedSubStep::AckG1 => Some(if !before.sample_flushed && after.sample_flushed {
                "g1_ack_flushed_sample"
            } else {
                "g1_acked"
            }),
            SharedSubStep::AckG2 => Some(if !before.sample_flushed && after.sample_flushed {
                "g2_ack_flushed_sample"
            } else {
                "g2_acked"
            }),
        }),
        |w, is_terminal, path| {
            if w.illegal_transfer {
                return Err(ModelViolation {
                    model: "SharedSubscription",
                    property: "no_historical_sample_transfer",
                    detail: format!(
                        "pre_ack sample delivered outside admitted∩live set: admitted={:?} c1={} c2_reentered={}",
                        w.pre_ack_admitted_handles, w.c1_present, w.c2_reentered
                    ),
                    schedule: path.to_vec(),
                });
            }
            if w.missing_required_flush {
                return Err(ModelViolation {
                    model: "SharedSubscription",
                    property: "required_pre_ack_flush_delivered",
                    detail: format!(
                        "expected pre-ACK flush or live delivery missing/mismatched: admitted={:?} flushed={:?}",
                        w.pre_ack_admitted_handles, w.flushed_recipients
                    ),
                    schedule: path.to_vec(),
                });
            }
            if w.missing_active_status {
                return Err(ModelViolation {
                    model: "SharedSubscription",
                    property: "active_status_projected_on_ack",
                    detail: "Active SetStatus missing after valid SD ACK".to_owned(),
                    schedule: path.to_vec(),
                });
            }
            if is_terminal && w.ledger.pending_sample_count() != 0 {
                return Err(ModelViolation {
                    model: "SharedSubscription",
                    property: "no_stale_pending_sample_retained_after_ack",
                    detail: format!("pending_sample_count={}", w.ledger.pending_sample_count()),
                    schedule: path.to_vec(),
                });
            }
            Ok(TerminalKindReport::QuiescentOk)
        },
    )
}

// ============================================================================
// Model 4: Direct Drain (2 grant generations, real `check_queued_request_before_write`,
//          partial-write frame vs EOF abort, real `try_complete_soft_drain`, FF gate,
//          sibling generation preservation)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DrainStep {
    PartialStartOrDrop,
    PartialFinishOrAbort,
    ZeroWorkSendOrDrop,
    NormalSoftDrain,
    TryEmitGrantDrained,
    HardRevokeG1,
    HardRevokeOverride,
    Eof,
    Gen2SiblingRr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PartialFramePc {
    QueuedZeroBytes,
    FirstBytesWritten,
    FrameCompleted,
    AbortedByEof,
    DroppedBeforeWire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ZeroWorkPc {
    QueuedZeroBytes,
    SentOnWire,
    DroppedBeforeWire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DrainCtrlPc {
    Active,
    SoftDrainQueued,
    GrantDrainedEmitted,
    HardRevoked,
    EofClosed,
}

struct DirectDrainWorld {
    submit: DirectSubmitCore,
    provider: DirectProviderCore,
    partial_frame: PartialFramePc,
    zero_work: ZeroWorkPc,
    ctrl: DrainCtrlPc,
    gen2_rr_done: bool,
    drain_overtook_write: bool,
    gen2_broken: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DirectDrainKey {
    partial_frame: PartialFramePc,
    zero_work: ZeroWorkPc,
    ctrl: DrainCtrlPc,
    gen2_rr_done: bool,
    out_writes_g1: usize,
    out_writes_g2: usize,
    submit_empty: bool,
    provider_empty: bool,
    drain_overtook_write: bool,
    gen2_broken: bool,
}

/// Exhaustively check shared-connection direct drain across 2 grant generations
/// (`gen=1` draining/revoked, `gen=2` sibling), 1 partial-write RR frame (`op=40`),
/// 1 queued one-way frame, normal drain, hard revocation and EOF.
/// The FF owns one outstanding write and no reply waiter.
pub fn check_direct_drain_model() -> Result<ModelReport, ModelViolation> {
    let key1 = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 1,
    };
    let key2 = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 2,
    };

    let replay = move |prefix: &[DrainStep]| -> DirectDrainWorld {
        let now = MonoTime::from_micros(1_000);
        let dl = MonoTime::from_micros(5_000);
        let mut submit = DirectSubmitCore::new(16 * 1024, 32, 32);
        submit.install_grant(
            1,
            Some(DirectCallerSlot {
                key: key1,
                token_handle: HandleId(1),
                methods: BTreeSet::from([1, 2]),
                fire_and_forget: BTreeSet::from([2]),
                active: true,
                draining: false,
            }),
        );
        submit.install_grant(
            2,
            Some(DirectCallerSlot {
                key: key2,
                token_handle: HandleId(2),
                methods: BTreeSet::from([1]),
                fire_and_forget: BTreeSet::new(),
                active: true,
                draining: false,
            }),
        );
        submit.admit_call(40, key1, 1, dl, false).unwrap();
        submit.record_write_queued(1);
        assert_eq!(
            submit.check_caller_route(1, key1, 2, false),
            someipx_protocol::direct::DirectRouteDecision::Admit { is_ff: true }
        );
        submit.record_write_queued(1);

        let mut provider = DirectProviderCore::new();
        provider.install_slot(1, key1, BTreeSet::from([1, 2]));
        provider.install_slot(2, key2, BTreeSet::from([1]));

        let mut w = DirectDrainWorld {
            submit,
            provider,
            partial_frame: PartialFramePc::QueuedZeroBytes,
            zero_work: ZeroWorkPc::QueuedZeroBytes,
            ctrl: DrainCtrlPc::Active,
            gen2_rr_done: false,
            drain_overtook_write: false,
            gen2_broken: false,
        };

        for &step in prefix {
            match step {
                DrainStep::PartialStartOrDrop => {
                    // Invoke REAL `check_queued_request_before_write` at zero-byte boundary!
                    match w
                        .submit
                        .check_queued_request_before_write(40, 1, now, false)
                    {
                        DirectQueuedWriteCheck::Proceed => {
                            w.partial_frame = PartialFramePc::FirstBytesWritten;
                        }
                        DirectQueuedWriteCheck::DropNotPending
                        | DirectQueuedWriteCheck::ExpireBeforeWrite { .. } => {
                            w.partial_frame = PartialFramePc::DroppedBeforeWire;
                            w.submit.record_write_finished(1);
                        }
                    }
                }
                DrainStep::PartialFinishOrAbort => {
                    if w.ctrl == DrainCtrlPc::EofClosed {
                        // Connection closed mid-frame: partial write MUST abort, NEVER complete!
                        w.partial_frame = PartialFramePc::AbortedByEof;
                        if w.submit.outstanding_write_count(1) > 0 {
                            w.submit.record_write_finished(1);
                        }
                    } else {
                        w.partial_frame = PartialFramePc::FrameCompleted;
                        w.submit.mark_call_sent(40, 1);
                        w.submit.record_write_finished(1);
                        // Complete op=40 reply on gen=1 if still pending (or hard-revoked mid-frame).
                        if matches!(
                            w.submit.claim_reply_waiter(1, 40),
                            DirectClaimDecision::Claimed { .. }
                        ) {
                            let _ = w.submit.complete_claimed_reply(
                                1,
                                40,
                                message_type::RESPONSE,
                                return_code::OK,
                                false,
                                now,
                            );
                            let _ = w.submit.abort_claimed_reply(1, 40, now);
                        }
                    }
                }
                DrainStep::ZeroWorkSendOrDrop => {
                    // A queued one-way write survives soft detach, but not
                    // hard revocation, connection failure or deadline expiry.
                    let eligible = !w.submit.is_closed()
                        && now < dl
                        && w.submit.lookup_incoming(1)
                            == someipx_protocol::direct::DirectIncomingLookup::Active;
                    w.zero_work = if eligible
                        && matches!(
                            w.provider
                                .admit_request(1, 50, 2, true, Some(false), false, true),
                            DirectProviderAdmit::Admit { .. }
                        ) {
                        ZeroWorkPc::SentOnWire
                    } else {
                        ZeroWorkPc::DroppedBeforeWire
                    };
                    if !w.submit.is_closed() {
                        w.submit.record_write_finished(1);
                    }
                }
                DrainStep::NormalSoftDrain => {
                    w.ctrl = DrainCtrlPc::SoftDrainQueued;
                    let _ = w.submit.begin_soft_drain(1);
                    w.provider.close_peer_detached(1);
                }
                DrainStep::TryEmitGrantDrained => {
                    // Guard is NOT pre-assumed: ask REAL `DirectSubmitCore::try_complete_soft_drain(1)`!
                    let had_writes = w.submit.outstanding_write_count(1) > 0;
                    if w.submit.try_complete_soft_drain(1).is_some() {
                        if had_writes {
                            w.drain_overtook_write = true;
                        }
                        w.ctrl = DrainCtrlPc::GrantDrainedEmitted;
                        w.provider.detach_slot(1, false);
                    }
                }
                DrainStep::HardRevokeG1 | DrainStep::HardRevokeOverride => {
                    w.ctrl = DrainCtrlPc::HardRevoked;
                    let _ = w.submit.detach_grant(1);
                    w.provider.detach_slot(1, true);
                }
                DrainStep::Eof => {
                    w.ctrl = DrainCtrlPc::EofClosed;
                    let _ = w.submit.fail_all();
                    w.provider.detach_slot(1, true);
                    w.provider.detach_slot(2, true);
                    w.gen2_rr_done = true;
                }
                DrainStep::Gen2SiblingRr => {
                    let admit = w
                        .provider
                        .admit_request(2, 99, 1, false, Some(false), false, true);
                    let ok = w.submit.admit_call(99, key2, 2, dl, false).is_ok();
                    if matches!(admit, DirectProviderAdmit::Admit { .. }) && ok {
                        w.submit.mark_call_sent(99, 2);
                        let _ = w.submit.claim_reply_waiter(2, 99);
                        let _ = w.submit.complete_claimed_reply(
                            2,
                            99,
                            message_type::RESPONSE,
                            return_code::OK,
                            false,
                            now,
                        );
                        let _ = w.submit.abort_claimed_reply(2, 99, now);
                    } else {
                        w.gen2_broken = true;
                    }
                    w.gen2_rr_done = true;
                }
            }
        }
        w
    };

    run_bfs_prefix(
        "DirectDrain",
        "2 grant generations (gen=1, gen=2) on 1 shared direct conn, 1 partial-write frame (op=40) + 1 queued FF (op=50) with write-only ownership and try_complete_soft_drain, hard revoke / EOF; max_depth=12".to_owned(),
        vec![
            ("partial:start_or_drop", "DirectSubmitCore::check_queued_request_before_write(40) + first-bytes write"),
            ("partial:finish_or_abort", "Finish frame boundary on live conn OR abort cleanly on EOF"),
            ("zero_work:send_or_revoke", "one-way deadline and grant gate + DirectProviderCore::admit_request"),
            ("ctrl:normal_drain", "DirectSubmitCore::begin_soft_drain + DirectProviderCore::close_peer_detached"),
            ("ctrl:try_emit_grant_drained", "DirectSubmitCore::try_complete_soft_drain(1) -> FIFO GrantDrained"),
            ("ctrl:hard_revoke", "DirectSubmitCore::detach_grant(1) + DirectProviderCore::detach_slot(1, true)"),
            ("ctrl:eof", "DirectSubmitCore::fail_all + DirectProviderCore::detach_slot"),
        ],
        vec![
            "Non-blocking writer eventually becomes writable or encounters EOF",
            "Single-frame serialization under connection submit lock",
        ],
        vec![
            "Kernel socketpair buffer sizing and OS SCM_RIGHTS FD transfer (verified in `someipx-sdk` `batch_ff_send_eligibility` and `direct_rr.py`)",
        ],
        12,
        65_536,
        false,
        replay,
        |w| DirectDrainKey {
            partial_frame: w.partial_frame,
            zero_work: w.zero_work,
            ctrl: w.ctrl,
            gen2_rr_done: w.gen2_rr_done,
            out_writes_g1: w.submit.outstanding_write_count(1),
            out_writes_g2: w.submit.outstanding_write_count(2),
            submit_empty: w.submit.is_empty(),
            provider_empty: w.provider.is_empty(),
            drain_overtook_write: w.drain_overtook_write,
            gen2_broken: w.gen2_broken,
        },
        |w| {
            let mut out = Vec::new();
            match w.partial_frame {
                PartialFramePc::QueuedZeroBytes => {
                    out.push((
                        DrainStep::PartialStartOrDrop,
                        "partial:start_or_drop".to_owned(),
                    ));
                }
                PartialFramePc::FirstBytesWritten => {
                    out.push((
                        DrainStep::PartialFinishOrAbort,
                        "partial:finish_or_abort".to_owned(),
                    ));
                }
                PartialFramePc::FrameCompleted
                | PartialFramePc::AbortedByEof
                | PartialFramePc::DroppedBeforeWire => {}
            }
            if w.zero_work == ZeroWorkPc::QueuedZeroBytes
                && w.partial_frame != PartialFramePc::FirstBytesWritten
            {
                out.push((
                    DrainStep::ZeroWorkSendOrDrop,
                    "zero_work:send_or_revoke".to_owned(),
                ));
            }
            match w.ctrl {
                DrainCtrlPc::Active => {
                    out.push((
                        DrainStep::NormalSoftDrain,
                        "ctrl:normal_soft_drain".to_owned(),
                    ));
                    out.push((DrainStep::HardRevokeG1, "ctrl:hard_revoke_g1".to_owned()));
                    out.push((DrainStep::Eof, "ctrl:eof".to_owned()));
                }
                DrainCtrlPc::SoftDrainQueued => {
                    // Always allow probing `try_complete_soft_drain(1)` (not pre-gated by 0 writes!)
                    // while avoiding infinite self-loop once writes are finished.
                    if w.partial_frame != PartialFramePc::FirstBytesWritten {
                        out.push((
                            DrainStep::TryEmitGrantDrained,
                            "ctrl:try_emit_grant_drained".to_owned(),
                        ));
                    }
                    out.push((
                        DrainStep::HardRevokeOverride,
                        "ctrl:hard_overrides_soft".to_owned(),
                    ));
                    out.push((DrainStep::Eof, "ctrl:eof_during_drain".to_owned()));
                }
                DrainCtrlPc::GrantDrainedEmitted
                | DrainCtrlPc::HardRevoked
                | DrainCtrlPc::EofClosed => {}
            }
            if !w.gen2_rr_done
                && w.ctrl != DrainCtrlPc::EofClosed
                && w.partial_frame != PartialFramePc::FirstBytesWritten
            {
                out.push((DrainStep::Gen2SiblingRr, "gen2:sibling_rr".to_owned()));
            }
            out
        },
        |before, step, after| {
            // Check the actual edge even if the destination was already visited.
            if *step == DrainStep::PartialFinishOrAbort {
                let expected = if before.ctrl == DrainCtrlPc::EofClosed {
                    PartialFramePc::AbortedByEof
                } else { PartialFramePc::FrameCompleted };
                if before.partial_frame != PartialFramePc::FirstBytesWritten || after.partial_frame != expected {
                    return Err("partial_frame_aborts_on_eof");
                }
            } else if *step != DrainStep::PartialStartOrDrop && before.partial_frame != after.partial_frame {
                return Err("partial_frame_changed_without_writer");
            }
            if *step == DrainStep::ZeroWorkSendOrDrop {
                let allowed = matches!(before.ctrl,DrainCtrlPc::Active | DrainCtrlPc::SoftDrainQueued);
                if (after.zero_work == ZeroWorkPc::SentOnWire) != allowed || after.zero_work == ZeroWorkPc::QueuedZeroBytes {
                    return Err("one_way_write_eligibility");
                }
            }
            Ok(match step {
            DrainStep::PartialStartOrDrop => Some(
                if after.partial_frame == PartialFramePc::FirstBytesWritten {
                    "partial_started"
                } else {
                    "partial_dropped_pre_wire"
                },
            ),
            DrainStep::PartialFinishOrAbort => Some(
                if after.partial_frame == PartialFramePc::AbortedByEof {
                    "partial_aborted_by_eof"
                } else {
                    "partial_boundary_preserved"
                },
            ),
            DrainStep::ZeroWorkSendOrDrop => Some(if after.zero_work == ZeroWorkPc::SentOnWire {
                "winner_send_over_drain"
            } else {
                "winner_revoke_over_zero_work"
            }),
            DrainStep::NormalSoftDrain => Some("branch_normal_drain"),
            DrainStep::TryEmitGrantDrained => Some(
                if after.ctrl == DrainCtrlPc::GrantDrainedEmitted {
                    "grant_drained_completed"
                } else {
                    "grant_drained_waited_for_writes"
                },
            ),
            DrainStep::HardRevokeG1 => Some("branch_hard_revoke"),
            DrainStep::HardRevokeOverride => Some("hard_overrides_soft_drain"),
            DrainStep::Eof => Some("branch_eof"),
            DrainStep::Gen2SiblingRr => Some("sibling_gen2_served"),
        })},
        |w, is_terminal, path| {
            if w.drain_overtook_write {
                return Err(ModelViolation {
                    model: "DirectDrain",
                    property: "grant_drained_fifo_order",
                    detail: "GrantDrained overtook unfinished same-gen write".to_owned(),
                    schedule: path.to_vec(),
                });
            }
            if w.gen2_broken {
                return Err(ModelViolation {
                    model: "DirectDrain",
                    property: "sibling_generation_preserved",
                    detail: "gen=1 drain/revoke broke healthy sibling gen=2".to_owned(),
                    schedule: path.to_vec(),
                });
            }
            if is_terminal {
                if w.ctrl == DrainCtrlPc::EofClosed {
                    if w.submit.outstanding_write_count(1) != 0
                        || w.submit.pending_bytes() != 0
                        || !w.submit.is_empty()
                        || !w.provider.is_empty()
                    {
                        return Err(ModelViolation {
                            model: "DirectDrain",
                            property: "queue_and_gate_reclamation",
                            detail: format!(
                                "unreclaimed EOF state: out_w1={} pending_bytes={} submit_empty={} provider_empty={}",
                                w.submit.outstanding_write_count(1),
                                w.submit.pending_bytes(),
                                w.submit.is_empty(),
                                w.provider.is_empty()
                            ),
                            schedule: path.to_vec(),
                        });
                    }
                } else {
                    if w.submit.outstanding_write_count(1) != 0
                        || w.submit.pending_bytes() != 0
                        || w.submit.has_soft_draining()
                        || w.submit.lookup_incoming(1)
                            != someipx_protocol::direct::DirectIncomingLookup::Detached
                        || w.submit.lookup_incoming(2)
                            != someipx_protocol::direct::DirectIncomingLookup::Active
                    {
                        return Err(ModelViolation {
                            model: "DirectDrain",
                            property: "queue_and_gate_reclamation",
                            detail: format!(
                                "unreclaimed gen=1 or broken gen=2 at terminal: out_w1={} pending_bytes={} soft_draining={} g1={:?} g2={:?}",
                                w.submit.outstanding_write_count(1),
                                w.submit.pending_bytes(),
                                w.submit.has_soft_draining(),
                                w.submit.lookup_incoming(1),
                                w.submit.lookup_incoming(2)
                            ),
                            schedule: path.to_vec(),
                        });
                    }
                    if !w.gen2_rr_done {
                        return Err(ModelViolation {
                            model: "DirectDrain",
                            property: "sibling_gen2_liveness",
                            detail: "sibling gen=2 failed to complete in non-EOF terminal"
                                .to_owned(),
                            schedule: path.to_vec(),
                        });
                    }
                }
            }
            Ok(TerminalKindReport::QuiescentOk)
        },
    )
}
