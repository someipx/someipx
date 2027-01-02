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

struct ShrinkState {
    target_fp: FailureFingerprint,
    best: SimScenario,
    best_failure: WorldFailure,
    evaluations: usize,
    budget: usize,
    synthetic_bug: Option<SyntheticSimBug>,
}

impl ShrinkState {
    fn eval_candidate(&mut self, cand: &SimScenario) -> Option<WorldFailure> {
        if self.evaluations >= self.budget
            || cand.steps.is_empty()
            || cand.validate_references().is_err()
        {
            return None;
        }
        self.evaluations += 1;
        let world = match IntegratedWorld::new(cand.clone()) {
            Ok(w) => match &self.synthetic_bug {
                Some(b) => w.with_synthetic_bug(b.clone()),
                None => w,
            },
            Err(_) => return None,
        };
        match world.run_to_completion() {
            Ok(_) => None,
            Err(fail) if fail.fingerprint() == self.target_fp => Some(fail),
            Err(_) => None,
        }
    }

    fn try_accept(&mut self, cand: SimScenario) -> bool {
        if let Some(fail) = self.eval_candidate(&cand) {
            self.best = cand;
            self.best_failure = fail;
            true
        } else {
            false
        }
    }

    /// Phase 1: Chunk deletion (halving granularity down to 2).
    fn shrink_chunks(&mut self) {
        let mut chunk = self.best.steps.len() / 2;
        while chunk >= 2 && self.evaluations < self.budget {
            let mut idx = 0usize;
            while idx < self.best.steps.len() && self.evaluations < self.budget {
                let end = (idx + chunk).min(self.best.steps.len());
                let mut cand = self.best.clone();
                cand.steps.drain(idx..end);
                if !self.try_accept(cand) {
                    idx += chunk;
                }
            }
            chunk /= 2;
        }
    }

    /// Phases 2 & 5: Iterative single-step deletion until a full pass removes nothing.
    fn shrink_single_steps(&mut self) {
        loop {
            if self.evaluations >= self.budget {
                break;
            }
            let mut removed_any = false;
            let mut idx = 0usize;
            while idx < self.best.steps.len() && self.evaluations < self.budget {
                let mut cand = self.best.clone();
                cand.steps.remove(idx);
                if self.try_accept(cand) {
                    removed_any = true;
                } else {
                    idx += 1;
                }
            }
            if !removed_any {
                break;
            }
        }
    }

    /// Phase 3: Remove unneeded fault rules.
    fn shrink_faults(&mut self) {
        let mut fidx = 0usize;
        while fidx < self.best.faults.len() && self.evaluations < self.budget {
            let mut cand = self.best.clone();
            cand.faults.remove(fidx);
            if !self.try_accept(cand) {
                fidx += 1;
            }
        }
    }

    /// Phase 4: Simplify time deltas and payload sizes on remaining steps.
    fn simplify_parameters(&mut self) {
        for idx in 0..self.best.steps.len() {
            if self.evaluations >= self.budget {
                break;
            }
            if let Some(new_act) = simplify_action(self.best.steps[idx].action.clone()) {
                let mut cand = self.best.clone();
                cand.steps[idx].action = new_act;
                self.try_accept(cand);
            }
        }
    }

    /// Verify 1-minimality across every remaining deletable step and fault rule.
    fn verify_one_minimal(&mut self) -> bool {
        for idx in 0..self.best.steps.len() {
            let mut cand = self.best.clone();
            cand.steps.remove(idx);
            if cand.steps.is_empty() || cand.validate_references().is_err() {
                continue;
            }
            if self.evaluations >= self.budget || self.eval_candidate(&cand).is_some() {
                return false;
            }
        }
        for fidx in 0..self.best.faults.len() {
            let mut cand = self.best.clone();
            cand.faults.remove(fidx);
            if self.evaluations >= self.budget || self.eval_candidate(&cand).is_some() {
                return false;
            }
        }
        true
    }
}

fn simplify_action(action: SimAction) -> Option<SimAction> {
    match action {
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
    }
}

/// Shrink a failing [`SimScenario`] while preserving `expected_failure.fingerprint()`.
pub fn shrink_scenario(
    original: &SimScenario,
    expected_failure: &WorldFailure,
    max_evaluations: usize,
    synthetic_bug: Option<SyntheticSimBug>,
) -> ShrinkReport {
    let mut state = ShrinkState {
        target_fp: expected_failure.fingerprint(),
        best: original.clone(),
        best_failure: expected_failure.clone(),
        evaluations: 0,
        budget: max_evaluations.max(1),
        synthetic_bug,
    };

    state.shrink_chunks();
    state.shrink_single_steps();
    state.shrink_faults();
    state.simplify_parameters();
    state.shrink_single_steps();

    let verified_one_minimal = state.verify_one_minimal();
    state.best.name = format!("{}-shrunk", original.name);
    ShrinkReport {
        status: if verified_one_minimal {
            ShrinkStatus::OneMinimal
        } else {
            ShrinkStatus::Incomplete
        },
        fingerprint: state.target_fp,
        original_steps: original.steps.len(),
        shrunk_steps: state.best.steps.len(),
        original_faults: original.faults.len(),
        shrunk_faults: state.best.faults.len(),
        evaluations: state.evaluations,
        shrunk_scenario: state.best,
        shrunk_failure: state.best_failure,
    }
}
