//! Stage 5 Integrated Multi-ECU Offline Simulation test suite.
//!
//! Exercises the real `someipx-protocol` and `someipx-wire` state machines end to end
//! in one unified deterministic world with:
//! - Fault-free baseline, isolated single-fault controls, and mandatory 5-fault composite timeline
//!   (dropped Subscribe ACK, provider restart, late stale notification, TCP short write, UDP TP reorder);
//! - Overlapping eventgroups (A in G1, B in G1/G2, C in G2 + Field notifier), 4-bit SD subscribe
//!   Counter wraparound across >= 2 full cycles (15 -> 0), effective-config late arrival/replace/remove
//!   with budget rejection & recovery, and Field Setter CommitAndNotify/CommitSilent/DoNotCommit;
//! - Real wire TP segmentation/reassembly (1399/1400/1401/3+ segments, 1392B non-final, DTLS
//!   tightened budget, ordering/overlap/timeout/session-supersede/cross-peer/slice-lifetime budget)
//!   routed into real OutboundAssociationCore & ConsumerGroupLedger, plus TcpDecoder framing;
//! - Independent oracle negative self-tests (proving detection of every defect class);
//! - Decoupled failure shrinking (noise removal, fingerprint preservation, 1-minimality, and
//!   cross-process `SOMEIPX_SIM_REPLAY_FILE` replay);
//! - Cross-process deterministic trace identity across `fifo`, `lifo`, and `seeded:37` + explicit
//!   simultaneous-event tie-order branch divergence;
//! - Multi-seed sweep (`SOMEIPX_SIM_SEEDS`, `SOMEIPX_SIM_STEPS`, `SOMEIPX_SIM_REPLAY_SEED`,
//!   `SOMEIPX_SIM_TIE_ORDER`, `SOMEIPX_SIM_DUMP_TRACE`) and long-horizon churn accounting.

mod fault_timelines;
mod protocol_regressions;
mod subscriptions_and_fields;
mod transport_and_oracle;

use someipx_sim::scenario::{EventKind, ScenarioStep, SimAction, SimScenario};
use someipx_sim::shrink::{ShrinkStatus, shrink_scenario};
use someipx_sim::world::{IntegratedWorld, SyntheticSimBug, WorldReport};
use someipx_sim::{ReplayRecorder, SimConfig, TieOrder};
use std::process::Command;

pub(crate) fn run_timeline(steps: &str) -> WorldReport {
    let input = format!(
        "SOMEIPX_SIM_SCENARIO_V1\nname endpoint-lifecycle\nseed 0x50001\ntie_order fifo\n{steps}\n"
    );
    let scenario = SimScenario::from_replay_text(&input).unwrap();
    IntegratedWorld::new(scenario)
        .unwrap()
        .run_to_completion()
        .unwrap()
}

#[test]
fn failure_shrinking_one_minimal_and_cross_process_file_replay() {
    // Child-process handler for independent-process replay verification!
    if let Ok(path) = std::env::var("SOMEIPX_SIM_TEST_CHILD_SYNTH_REPLAY") {
        let text = std::fs::read_to_string(&path).expect("read replay file");
        let scenario = SimScenario::from_replay_text(&text).expect("parse replay file");
        let err = IntegratedWorld::new(scenario)
            .unwrap()
            .with_synthetic_bug(SyntheticSimBug::DuplicateCallAfterEvA)
            .run_to_completion()
            .expect_err("synthetic counterexample must fail identically in child process");
        println!(
            "CHILD_FP:{}:{}",
            err.fingerprint().property,
            err.fingerprint().kind_tag
        );
        return;
    }

    // Build a noisy failing scenario (baseline + 8 irrelevant noise steps + extra ops).
    let mut noisy = SimScenario::fault_free_baseline(TieOrder::Fifo);
    noisy.name = "noisy-shrink-target".to_owned();
    let mut next_id = noisy.steps.len() as u64 + 1;
    for tag in 1..=8u32 {
        noisy.steps.insert(
            1,
            ScenarioStep {
                action_id: next_id,
                action: SimAction::NoopNoise { tag },
            },
        );
        next_id += 1;
    }
    // Add an EvA publish AFTER the calls have completed so the synthetic duplicate-call bug fires.
    noisy.steps.push(ScenarioStep {
        action_id: next_id,
        action: SimAction::PublishEvent {
            event: EventKind::EvA,
            payload_len: 128,
            tag: 0x42,
            extra_delay_us: 0,
        },
    });
    let orig_err = IntegratedWorld::new(noisy.clone())
        .unwrap()
        .with_synthetic_bug(SyntheticSimBug::DuplicateCallAfterEvA)
        .run_to_completion()
        .expect_err("noisy scenario must fail with duplicate call terminal");
    assert_eq!(orig_err.fingerprint().property, "call_single_terminal");

    let shrink_rep = shrink_scenario(
        &noisy,
        &orig_err,
        512,
        Some(SyntheticSimBug::DuplicateCallAfterEvA),
    );
    assert_eq!(shrink_rep.status, ShrinkStatus::OneMinimal);
    assert!(
        shrink_rep.shrunk_steps < shrink_rep.original_steps,
        "shrinker must strictly shorten noisy scenario: {} -> {}",
        shrink_rep.original_steps,
        shrink_rep.shrunk_steps
    );
    assert_eq!(
        shrink_rep.shrunk_failure.fingerprint(),
        orig_err.fingerprint()
    );
    assert!(
        !shrink_rep
            .shrunk_scenario
            .steps
            .iter()
            .any(|s| matches!(s.action, SimAction::NoopNoise { .. })),
        "all unrelated NoopNoise steps must be stripped"
    );

    // Verify independent child-process file replay of BOTH original and shrunk scenarios!
    let tmp_dir = std::env::temp_dir().join(format!("someipx-shrink-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let orig_path = tmp_dir.join("orig.replay");
    let shrunk_path = tmp_dir.join("shrunk.replay");
    std::fs::write(&orig_path, noisy.to_replay_text()).unwrap();
    std::fs::write(&shrunk_path, shrink_rep.shrunk_scenario.to_replay_text()).unwrap();

    let exe = std::env::current_exe().unwrap();
    let run_child = |p: &std::path::Path| -> String {
        let out = Command::new(&exe)
            .args([
                "--exact",
                "failure_shrinking_one_minimal_and_cross_process_file_replay",
                "--nocapture",
            ])
            .env("SOMEIPX_SIM_TEST_CHILD_SYNTH_REPLAY", p)
            .output()
            .expect("spawn child");
        assert!(out.status.success(), "child failed: {out:?}");
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("CHILD_FP:").map(str::to_owned))
            .expect("child must print fingerprint")
    };
    let fp_orig = run_child(&orig_path);
    let fp_shrunk = run_child(&shrunk_path);
    assert_eq!(fp_orig, fp_shrunk);
    assert!(fp_orig.starts_with("call_single_terminal:"));
    let cmd = shrink_rep.replay_command(shrunk_path.to_str().unwrap());
    assert!(cmd.contains("SOMEIPX_SIM_REPLAY_FILE="));
    let detailed =
        orig_err.format_detailed(&noisy, &ReplayRecorder::new(noisy.seed, noisy.tie_order));
    assert!(detailed.contains("call_single_terminal"));
    assert!(detailed.contains("noisy-shrink-target"));

    // Verify Seeded tie-order stability when an unrelated early noise step is deleted!
    let seeded_a = SimScenario::simultaneous_tie_race(TieOrder::Seeded(37));
    let mut seeded_b = seeded_a.clone();
    let max_id = seeded_b
        .steps
        .iter()
        .map(|s| s.action_id)
        .max()
        .unwrap_or(0);
    seeded_b.steps.insert(
        0,
        ScenarioStep {
            action_id: max_id + 1,
            action: SimAction::NoopNoise { tag: 777 },
        },
    );
    let ra = IntegratedWorld::new(seeded_a)
        .unwrap()
        .run_to_completion()
        .unwrap();
    let rb = IntegratedWorld::new(seeded_b)
        .unwrap()
        .run_to_completion()
        .unwrap();
    assert_eq!(
        ra.simultaneous_race_winner, rb.simultaneous_race_winner,
        "Seeded(37) tie-breaking must stay stable when unrelated noise steps are deleted"
    );

    // Verify malformed / dangling-reference replay files are rejected with clear errors!
    assert!(SimScenario::from_replay_text("BAD_HEADER\n").is_err());
    let dangling = "SOMEIPX_SIM_SCENARIO_V1\nstep id=1 unsubscribe label=999\n";
    assert!(SimScenario::from_replay_text(dangling).is_err());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn cross_process_determinism_all_tie_orders_and_simultaneous_race_divergence() {
    if let Ok(order_str) = std::env::var("SOMEIPX_SIM_TEST_CHILD_TIE") {
        let tie = TieOrder::parse(&order_str).unwrap();
        let rep = IntegratedWorld::new(SimScenario::composite_fault_timeline(tie))
            .unwrap()
            .run_to_completion()
            .unwrap();
        for line in rep.trace.render_lines() {
            println!("TRACE:{line}");
        }
        return;
    }

    let exe = std::env::current_exe().unwrap();
    for order in ["fifo", "lifo", "seeded:37"] {
        let run_once = || -> Vec<String> {
            let out = Command::new(&exe)
                .args([
                    "--exact",
                    "cross_process_determinism_all_tie_orders_and_simultaneous_race_divergence",
                    "--nocapture",
                ])
                .env("SOMEIPX_SIM_TEST_CHILD_TIE", order)
                .output()
                .expect("spawn replay child");
            assert!(out.status.success(), "child failed for {order}: {out:?}");
            String::from_utf8(out.stdout)
                .unwrap()
                .lines()
                .filter_map(|l| l.strip_prefix("TRACE:").map(str::to_owned))
                .collect()
        };
        let t1 = run_once();
        let t2 = run_once();
        assert!(!t1.is_empty(), "trace for {order} must be non-empty");
        assert_eq!(
            t1, t2,
            "independent processes diverged for tie_order={order}"
        );
    }

    // Prove switching tie_order genuinely explores DIFFERENT legal simultaneous branches!
    let rep_fifo = IntegratedWorld::new(SimScenario::simultaneous_tie_race(TieOrder::Fifo))
        .unwrap()
        .run_to_completion()
        .unwrap();
    let rep_lifo = IntegratedWorld::new(SimScenario::simultaneous_tie_race(TieOrder::Lifo))
        .unwrap()
        .run_to_completion()
        .unwrap();
    assert_eq!(rep_fifo.simultaneous_race_winner.as_deref(), Some("reply"));
    assert_eq!(rep_lifo.simultaneous_race_winner.as_deref(), Some("cancel"));
}

#[test]
fn replay_from_env_file() {
    if let Some(path) = SimConfig::replay_file_from_env() {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading SOMEIPX_SIM_REPLAY_FILE={path}: {e}"));
        let scenario = SimScenario::from_replay_text(&text)
            .unwrap_or_else(|e| panic!("invalid replay file {path}: {e}"));
        let rep = IntegratedWorld::new(scenario)
            .unwrap()
            .run_to_completion()
            .unwrap_or_else(|e| panic!("replay file {path} failed: {e:?}"));
        if SimConfig::dump_trace_from_env() {
            for line in rep.trace.render_lines() {
                println!("{line}");
            }
        }
    }
}
