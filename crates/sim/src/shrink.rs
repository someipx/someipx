//! Decoupled deterministic failure shrinker for Stage 5 simulation scenarios.
//!
//! Takes any failing [`SimScenario`], records its root-cause
//! [`FailureFingerprint`], and systematically reduces the input by re-executing
//! each candidate from the identical initial state:
//! 1. Chunk deletion (binary-halving blocks of steps)
//! 2. Single-step deletion (preserving valid causal references)
//! 3. Fault-rule deletion
//! 4. Parameter simplification (time deltas, payload sizes)
//!
//! Guarantees:
//! - Preserves valid causal references (`SimScenario::validate_references()`).
//! - Preserves the exact root-cause [`FailureFingerprint`] (never shrinks into
//!   a decode error, a different assertion, zero steps, or `BoundExceeded`).
//! - Proves 1-minimality (`ShrinkStatus::OneMinimal`) when budget allows: deleting
//!   any single remaining step no longer reproduces the same failure fingerprint.
//! - Marks `ShrinkStatus::Incomplete` if the evaluation budget is exhausted.

use crate::oracle::FailureFingerprint;
use crate::scenario::{SimAction, SimScenario};
use crate::world::{IntegratedWorld, SyntheticSimBug, WorldFailure};

/// Outcome status of a shrink run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShrinkStatus {
    /// Verified that deleting any single remaining step does not reproduce the
    /// same failure fingerprint (1-minimal, not claimed globally shortest).
    OneMinimal,
    /// Evaluation budget exhausted before completing 1-minimality verification.
    Incomplete,
}

/// Complete report returned by [`shrink_scenario`].
#[derive(Clone, Debug)]
pub struct ShrinkReport {
    pub status: ShrinkStatus,
    pub fingerprint: FailureFingerprint,
    pub original_steps: usize,
    pub shrunk_steps: usize,
    pub original_faults: usize,
    pub shrunk_faults: usize,
    pub evaluations: usize,
    pub shrunk_scenario: SimScenario,
    pub shrunk_failure: WorldFailure,
}

impl ShrinkReport {
    pub fn replay_command(&self, replay_file_path: &str) -> String {
        format!(
            "SOMEIPX_SIM_REPLAY_FILE={replay_file_path} cargo test --locked -p someipx-sim --test integrated_simulation replay_from_env_file -- --nocapture"
        )
    }
}

fn eval_candidate(
    cand: &SimScenario,
    target_fp: &FailureFingerprint,
    evaluations: &mut usize,
    budget: usize,
    synthetic_bug: &Option<SyntheticSimBug>,
) -> Option<WorldFailure> {
    if *evaluations >= budget || cand.steps.is_empty() || cand.validate_references().is_err() {
        return None;
    }
    *evaluations += 1;
    let world = match IntegratedWorld::new(cand.clone()) {
        Ok(w) => match synthetic_bug {
            Some(b) => w.with_synthetic_bug(b.clone()),
            None => w,
        },
        Err(_) => return None,
    };
    match world.run_to_completion() {
        Ok(_) => None,
        Err(fail) if fail.fingerprint() == *target_fp => Some(fail),
        Err(_) => None,
    }
}

/// Shrink a failing [`SimScenario`] while preserving `expected_failure.fingerprint()`.
pub fn shrink_scenario(
    original: &SimScenario,
    expected_failure: &WorldFailure,
    max_evaluations: usize,
    synthetic_bug: Option<SyntheticSimBug>,
) -> ShrinkReport {
    let target_fp = expected_failure.fingerprint();
    let mut best = original.clone();
    let mut best_failure = expected_failure.clone();
    let mut evaluations = 0usize;
    let budget = max_evaluations.max(1);

    // Phase 1: Chunk deletion (halving granularity down to 2).
    let mut chunk = best.steps.len() / 2;
    while chunk >= 2 && evaluations < budget {
        let mut idx = 0usize;
        while idx < best.steps.len() && evaluations < budget {
            let end = (idx + chunk).min(best.steps.len());
            let mut cand = best.clone();
            cand.steps.drain(idx..end);
            if let Some(fail) =
                eval_candidate(&cand, &target_fp, &mut evaluations, budget, &synthetic_bug)
            {
                best = cand;
                best_failure = fail;
            } else {
                idx += chunk;
            }
        }
        chunk /= 2;
    }

    // Phase 2: Iterative single-step deletion until a full pass removes nothing.
    loop {
        if evaluations >= budget {
            break;
        }
        let mut removed_any = false;
        let mut idx = 0usize;
        while idx < best.steps.len() && evaluations < budget {
            let mut cand = best.clone();
            cand.steps.remove(idx);
            if let Some(fail) =
                eval_candidate(&cand, &target_fp, &mut evaluations, budget, &synthetic_bug)
            {
                best = cand;
                best_failure = fail;
                removed_any = true;
            } else {
                idx += 1;
            }
        }
        if !removed_any {
            break;
        }
    }

    // Phase 3: Remove unneeded fault rules.
    let mut fidx = 0usize;
    while fidx < best.faults.len() && evaluations < budget {
        let mut cand = best.clone();
        cand.faults.remove(fidx);
        if let Some(fail) =
            eval_candidate(&cand, &target_fp, &mut evaluations, budget, &synthetic_bug)
        {
            best = cand;
            best_failure = fail;
        } else {
            fidx += 1;
        }
    }

    // Phase 4: Simplify time deltas and payload sizes on remaining steps.
    for idx in 0..best.steps.len() {
        if evaluations >= budget {
            break;
        }
        let simplified = match best.steps[idx].action.clone() {
            SimAction::AdvanceUs { delta_us } if delta_us > 10_000 => Some(SimAction::AdvanceUs {
                delta_us: (delta_us / 2).max(1_000),
            }),
            SimAction::PublishEvent {
                event,
                payload_len,
                tag,
                extra_delay_us,
            } if payload_len > 32 || extra_delay_us > 0 => Some(SimAction::PublishEvent {
                event,
                payload_len: payload_len.min(32),
                tag,
                extra_delay_us: 0,
            }),
            SimAction::CallMethod {
                op_label,
                consumer,
                transport,
                fire_and_forget,
                payload_len,
                timeout_ms,
                use_direct,
                reply_rc,
                fine_shift_ns,
            } if payload_len > 32 => Some(SimAction::CallMethod {
                op_label,
                consumer,
                transport,
                fire_and_forget,
                payload_len: 32,
                timeout_ms,
                use_direct,
                reply_rc,
                fine_shift_ns,
            }),
            _ => None,
        };
        if let Some(new_act) = simplified {
            let mut cand = best.clone();
            cand.steps[idx].action = new_act;
            if let Some(fail) =
                eval_candidate(&cand, &target_fp, &mut evaluations, budget, &synthetic_bug)
            {
                best = cand;
                best_failure = fail;
            }
        }
    }

    // Phase 5: One more cleanup pass in case fault removal or simplification made a step redundant.
    loop {
        if evaluations >= budget {
            break;
        }
        let mut removed_any = false;
        let mut idx = 0usize;
        while idx < best.steps.len() && evaluations < budget {
            let mut cand = best.clone();
            cand.steps.remove(idx);
            if let Some(fail) =
                eval_candidate(&cand, &target_fp, &mut evaluations, budget, &synthetic_bug)
            {
                best = cand;
                best_failure = fail;
                removed_any = true;
            } else {
                idx += 1;
            }
        }
        if !removed_any {
            break;
        }
    }

    // Verify 1-minimality across every remaining deletable step and fault rule!
    let mut verified_one_minimal = true;
    for idx in 0..best.steps.len() {
        let mut cand = best.clone();
        cand.steps.remove(idx);
        if cand.steps.is_empty() || cand.validate_references().is_err() {
            continue;
        }
        if evaluations >= budget {
            verified_one_minimal = false;
            break;
        }
        if eval_candidate(&cand, &target_fp, &mut evaluations, budget, &synthetic_bug).is_some() {
            verified_one_minimal = false;
            break;
        }
    }
    if verified_one_minimal {
        for fidx in 0..best.faults.len() {
            let mut cand = best.clone();
            cand.faults.remove(fidx);
            if evaluations >= budget {
                verified_one_minimal = false;
                break;
            }
            if eval_candidate(&cand, &target_fp, &mut evaluations, budget, &synthetic_bug).is_some()
            {
                verified_one_minimal = false;
                break;
            }
        }
    }

    best.name = format!("{}-shrunk", original.name);
    ShrinkReport {
        status: if verified_one_minimal {
            ShrinkStatus::OneMinimal
        } else {
            ShrinkStatus::Incomplete
        },
        fingerprint: target_fp,
        original_steps: original.steps.len(),
        shrunk_steps: best.steps.len(),
        original_faults: original.faults.len(),
        shrunk_faults: best.faults.len(),
        evaluations,
        shrunk_scenario: best,
        shrunk_failure: best_failure,
    }
}
