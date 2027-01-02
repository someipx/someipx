//! Model 2: Cross-Shard Close (faithful shard-lock critical sections matching
//! `crates/runtime/src/routing.rs` & `global.rs`, repeated touch on already-touched
//! shard, unlocked direct recheck, duplicate close, same-name reconnect, and
//! isolated sibling).

use super::{ModelReport, ModelViolation, TerminalKindReport, run_bfs_prefix};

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

impl CrossShardState {
    fn initial() -> Self {
        Self {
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
        }
    }

    fn apply(&mut self, step: CrossShardStep, inject_skip_alive_check: bool) {
        match step {
            CrossShardStep::Sub0Enqueue => self.sub0 = Sub0Pc::Queued,
            CrossShardStep::Sub0LockTouchAndCommit => {
                // Atomic under shard0 lock: `mark_shard_touched(0)` sets bit 0 (SeqCst)
                // then checks `alive` (SeqCst); if alive, commits under the same shard0 lock!
                self.touched_mask |= 1 << 0;
                if inject_skip_alive_check || self.alive {
                    self.shard0_old_res += 1;
                    self.shard0_old_call = true;
                    self.sub0 = Sub0Pc::FirstCommitted;
                } else {
                    self.sub0 = Sub0Pc::Rejected;
                }
            }
            CrossShardStep::Sub0SecondSubmit => {
                // Repeated submit on an already-touched shard under shard0 lock:
                // MUST still check `alive` so post-close calls cannot resurrect shard0!
                if inject_skip_alive_check || self.alive {
                    self.shard0_old_res += 1;
                }
                self.sub0 = Sub0Pc::SecondDone;
            }
            CrossShardStep::Sub0LateResult => {
                self.shard0_old_call = false;
                self.sub0 = Sub0Pc::LateResultDone;
            }
            CrossShardStep::Sub1LockTouchAndPlanDirect => {
                // Under shard1 lock: `mark_shard_touched(1)` + plan direct, then drop lock.
                self.touched_mask |= 1 << 1;
                if self.alive {
                    self.shard1_old_planned_direct = true;
                    self.sub1 = Sub1Pc::PlannedDirectUnlocked;
                } else {
                    self.sub1 = Sub1Pc::Rejected;
                }
            }
            CrossShardStep::Sub1LockFinishDirect => {
                // Reacquire shard1 lock after unlocked socketpair creation and recheck!
                if self.shard1_old_planned_direct && self.alive {
                    self.shard1_old_planned_direct = false;
                    self.shard1_old_active_direct = true;
                    self.sub1 = Sub1Pc::Committed;
                } else {
                    self.shard1_old_planned_direct = false;
                    self.sub1 = Sub1Pc::Rejected;
                }
            }
            CrossShardStep::CloserClearAlive => {
                self.alive = false;
                self.closer = CloserPc::AliveCleared;
            }
            CrossShardStep::CloserLoadMask => {
                self.closer_mask = self.touched_mask;
                self.closer = CloserPc::MaskLoaded;
            }
            CrossShardStep::CloserCleanShard0 => {
                if (self.closer_mask & (1 << 0)) != 0 {
                    self.shard0_old_res = 0;
                    self.shard0_old_call = false;
                }
                self.closer_mask &= !1;
            }
            CrossShardStep::CloserCleanShard1 => {
                if (self.closer_mask & (1 << 1)) != 0 {
                    self.shard1_old_planned_direct = false;
                    self.shard1_old_active_direct = false;
                }
                self.closer_mask &= !2;
            }
            CrossShardStep::CloserRemoveName => {
                self.tx_cleared = true;
                self.old_name_registered = false;
                self.closer = CloserPc::NameRemoved;
            }
            CrossShardStep::CloserFinish => {
                self.cleaned_up = true;
                self.closer = CloserPc::Done;
            }
            CrossShardStep::DupCloserClearAlive => {
                self.alive = false;
                self.dup_closer = DupCloserPc::AliveCleared;
            }
            CrossShardStep::DupCloserFinish => {
                self.dup_closer = DupCloserPc::Done;
            }
            CrossShardStep::ReconnectAttach => {
                if self.shard0_old_res != 0
                    || self.shard0_old_call
                    || self.shard1_old_planned_direct
                    || self.shard1_old_active_direct
                {
                    self.new_session_inherited_old = true;
                }
                self.new_session_id = Some(2);
                self.shard0_new_res = 1;
                self.reconnector = ReconnectPc::AttachedFresh;
            }
        }
    }

    fn enabled(&self) -> Vec<(CrossShardStep, String)> {
        let mut out = Vec::new();
        match self.sub0 {
            Sub0Pc::Start => out.push((CrossShardStep::Sub0Enqueue, "sub0:enqueue".to_owned())),
            Sub0Pc::Queued => out.push((
                CrossShardStep::Sub0LockTouchAndCommit,
                "sub0:lock_touch_commit".to_owned(),
            )),
            Sub0Pc::FirstCommitted => out.push((
                CrossShardStep::Sub0SecondSubmit,
                "sub0:second_submit".to_owned(),
            )),
            Sub0Pc::SecondDone => {
                out.push((
                    CrossShardStep::Sub0LateResult,
                    "sub0:late_result".to_owned(),
                ));
            }
            Sub0Pc::LateResultDone | Sub0Pc::Rejected => {}
        }
        match self.sub1 {
            Sub1Pc::Start => out.push((
                CrossShardStep::Sub1LockTouchAndPlanDirect,
                "sub1:lock_touch_plan".to_owned(),
            )),
            Sub1Pc::PlannedDirectUnlocked => out.push((
                CrossShardStep::Sub1LockFinishDirect,
                "sub1:lock_finish_direct".to_owned(),
            )),
            Sub1Pc::Committed | Sub1Pc::Rejected => {}
        }
        match self.closer {
            CloserPc::Start => out.push((
                CrossShardStep::CloserClearAlive,
                "closer:clear_alive".to_owned(),
            )),
            CloserPc::AliveCleared => {
                out.push((
                    CrossShardStep::CloserLoadMask,
                    "closer:load_mask".to_owned(),
                ));
            }
            CloserPc::MaskLoaded => {
                if self.closer_mask & 1 != 0 {
                    out.push((
                        CrossShardStep::CloserCleanShard0,
                        "owner0:cleanup_ack".to_owned(),
                    ));
                }
                if self.closer_mask & 2 != 0 {
                    out.push((
                        CrossShardStep::CloserCleanShard1,
                        "owner1:cleanup_ack".to_owned(),
                    ));
                }
                if self.closer_mask == 0 {
                    out.push((
                        CrossShardStep::CloserRemoveName,
                        "closer:remove_name".to_owned(),
                    ));
                }
            }
            CloserPc::NameRemoved => {
                out.push((CrossShardStep::CloserFinish, "closer:finish".to_owned()));
            }
            CloserPc::Done => {}
        }
        match self.dup_closer {
            DupCloserPc::Start if !self.alive => out.push((
                CrossShardStep::DupCloserClearAlive,
                "dup_closer:clear_alive".to_owned(),
            )),
            DupCloserPc::AliveCleared => out.push((
                CrossShardStep::DupCloserFinish,
                "dup_closer:already_closing".to_owned(),
            )),
            _ => {}
        }
        if self.reconnector == ReconnectPc::Waiting && !self.old_name_registered {
            out.push((
                CrossShardStep::ReconnectAttach,
                "reconnector:same_name_attach".to_owned(),
            ));
        }
        out
    }
}

fn classify_cross_shard_transition(
    before: &CrossShardState,
    step: &CrossShardStep,
    after: &CrossShardState,
) -> Result<Option<&'static str>, &'static str> {
    Ok(match step {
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
        CrossShardStep::CloserCleanShard1 if before.closer_mask == 3 => Some("shard1_ack_first"),
        CrossShardStep::CloserCleanShard0 if before.closer_mask == 3 => Some("shard0_ack_first"),
        CrossShardStep::CloserClearAlive if before.sub0 == Sub0Pc::Queued => {
            Some("closed_with_queued_work")
        }
        CrossShardStep::CloserFinish => Some("close_completed"),
        CrossShardStep::DupCloserFinish => Some("dup_close_idempotent"),
        CrossShardStep::ReconnectAttach => Some("same_name_reconnected"),
        _ => None,
    })
}

fn check_cross_shard_state(
    s: &CrossShardState,
    is_terminal: bool,
    path: &[String],
) -> Result<TerminalKindReport, ModelViolation> {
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
            detail: "same-name reconnect observed leftover old session shard state".to_owned(),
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
        let mut s = CrossShardState::initial();
        for &step in prefix {
            s.apply(step, inject_skip_alive_check);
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
        Clone::clone,
        CrossShardState::enabled,
        classify_cross_shard_transition,
        check_cross_shard_state,
    )
}
