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

mod call_termination;
mod cross_shard_close;
mod direct_drain;
mod shared_subscription;

pub use self::call_termination::check_call_termination_model;
pub use self::cross_shard_close::{
    check_cross_shard_close_model, check_cross_shard_close_model_with_bug,
};
pub use self::direct_drain::check_direct_drain_model;
pub use self::shared_subscription::{
    check_shared_subscription_model, check_shared_subscription_model_opts,
};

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
pub(super) fn run_bfs_prefix<Step, World, Key>(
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
