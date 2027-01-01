//! Stage 5 Bounded Explicit-State Concurrency Models test entry point.
//!
//! Runs all four required small-scope concurrency models to exhaustive completion
//! with ZERO unexplained truncations, verifying safety invariants on every prefix,
//! liveness/reclamation at every terminal state, post-outcome branch hits,
//! unpruned deduplication equivalence, and counterexample schedule generation on
//! injected model bugs.

use someipx_sim::model::{
    check_call_termination_model, check_cross_shard_close_model,
    check_cross_shard_close_model_with_bug, check_direct_drain_model,
    check_shared_subscription_model, check_shared_subscription_model_opts,
};

#[test]
fn bounded_model_call_termination_exhaustive() {
    let report = check_call_termination_model(false)
        .expect("CallTermination model must satisfy all invariants");
    println!("{}", report.format_summary());
    assert_eq!(
        report.truncations, 0,
        "core small scope must have 0 truncations"
    );
    assert_eq!(report.deadlocks, 0, "no deadlock permitted");
    assert!(report.states_visited > 50);
    assert!(report.terminal_quiescent > 0);
    for branch in [
        "reply_claimed",
        "result_prepared",
        "winner_reply_ok",
        "app_consumed_reply",
        "winner_cancel_pre_claim",
        "winner_cancel_post_claim",
        "winner_disconnect_post_claim",
        "winner_timeout",
        "cancel_after_terminal",
        "old_gen_probed",
    ] {
        assert!(
            report.branch_hits.get(branch).copied().unwrap_or(0) > 0,
            "missing branch '{branch}' in {:?}",
            report.branch_hits
        );
    }

    // Negative check: injecting a double-termination bug MUST be caught with a replayable schedule!
    let violation = check_call_termination_model(true)
        .expect_err("injected double-termination bug must fail model check");
    assert_eq!(violation.property, "single_terminal_outcome");
    assert!(!violation.schedule.is_empty());
    println!(
        "[MODEL CallTermination negative-check] caught {} via schedule={:?}",
        violation.property, violation.schedule
    );
}

#[test]
fn bounded_model_cross_shard_close_exhaustive() {
    let report = check_cross_shard_close_model()
        .expect("CrossShardClose model must satisfy all shard-lock/cleanup invariants");
    println!("{}", report.format_summary());
    assert_eq!(
        report.truncations, 0,
        "core small scope must have 0 truncations"
    );
    assert_eq!(report.deadlocks, 0);
    assert!(report.states_visited > 100);
    assert!(report.terminal_quiescent > 0);
    for branch in [
        "shard1_ack_first",
        "shard0_ack_first",
        "closed_with_queued_work",
        "sub0_first_touch_committed",
        "sub0_first_touch_rejected",
        "sub0_second_committed",
        "sub0_second_rejected_after_close",
        "direct_planned",
        "direct_finish_committed",
        "direct_finish_aborted_recheck",
        "dup_close_idempotent",
        "same_name_reconnected",
    ] {
        assert!(
            report.branch_hits.get(branch).copied().unwrap_or(0) > 0,
            "missing branch '{branch}' in {:?}",
            report.branch_hits
        );
    }

    // Negative check: omitting the `alive` check inside `mark_shard_touched` MUST fail!
    let violation = check_cross_shard_close_model_with_bug(true)
        .expect_err("skipping alive check in mark_shard_touched must be caught");
    assert_eq!(violation.property, "no_leak_or_resurrection_after_close");
    assert!(!violation.schedule.is_empty());
    println!(
        "[MODEL CrossShardClose negative-check] caught {} via schedule={:?}",
        violation.property, violation.schedule
    );
}

#[test]
fn bounded_model_shared_subscription_exhaustive() {
    let report = check_shared_subscription_model()
        .expect("SharedSubscription model must preserve exact recipients and attempt isolation");
    println!("{}", report.format_summary());
    assert_eq!(
        report.truncations, 0,
        "core small scope must have 0 truncations"
    );
    assert_eq!(report.deadlocks, 0);
    assert!(report.states_visited > 100);
    assert!(report.terminal_quiescent > 0);
    for branch in [
        "sample_buffered_pre_ack",
        "sample_delivered_live",
        "c1_left",
        "c2_reentered",
        "g1_attempt_replaced",
        "g1_ack_flushed_sample",
        "g2_ack_flushed_sample",
    ] {
        assert!(
            report.branch_hits.get(branch).copied().unwrap_or(0) > 0,
            "missing branch '{branch}' in {:?}",
            report.branch_hits
        );
    }

    // Unpruned equivalence verification (`disable_dedup = true`): zero missed violations and
    // zero truncations on the full unpruned tree!
    let unpruned = check_shared_subscription_model_opts(true, false)
        .expect("unpruned SharedSubscription tree must also satisfy all invariants");
    assert_eq!(unpruned.truncations, 0);
    assert_eq!(unpruned.deadlocks, 0);
    println!(
        "[MODEL SharedSubscription unpruned-check] states={} transitions={} terminal_ok={}",
        unpruned.states_visited, unpruned.transitions_explored, unpruned.terminal_quiescent
    );

    // Negative check: dropping all pre-ACK flush outputs MUST fail immediately!
    let violation = check_shared_subscription_model_opts(false, true)
        .expect_err("dropping FlushPendingSample outputs must fail model check");
    assert_eq!(violation.property, "required_pre_ack_flush_delivered");
    assert!(!violation.schedule.is_empty());
    println!(
        "[MODEL SharedSubscription negative-check] caught {} via schedule={:?}",
        violation.property, violation.schedule
    );
}

#[test]
fn bounded_model_direct_drain_exhaustive() {
    let report = check_direct_drain_model()
        .expect("DirectDrain model must preserve frame boundaries, drain order, and sibling gen");
    println!("{}", report.format_summary());
    assert_eq!(
        report.truncations, 0,
        "core small scope must have 0 truncations"
    );
    assert_eq!(report.deadlocks, 0);
    assert!(report.states_visited > 50);
    assert!(report.terminal_quiescent > 0);
    for branch in [
        "partial_started",
        "partial_boundary_preserved",
        "partial_aborted_by_eof",
        "partial_dropped_pre_wire",
        "winner_send_over_drain",
        "winner_revoke_over_zero_work",
        "branch_normal_drain",
        "branch_hard_revoke",
        "branch_eof",
        "grant_drained_completed",
        "grant_drained_waited_for_writes",
        "hard_overrides_soft_drain",
        "sibling_gen2_served",
    ] {
        assert!(
            report.branch_hits.get(branch).copied().unwrap_or(0) > 0,
            "missing branch '{branch}' in {:?}",
            report.branch_hits
        );
    }
}
