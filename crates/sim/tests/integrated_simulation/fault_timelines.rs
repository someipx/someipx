//! Fault-free baseline, isolated single-fault controls, composite 5-fault
//! timeline, multi-seed sweep, and long-horizon churn tests.

use someipx_sim::oracle::OracleCallOutcome;
use someipx_sim::scenario::{
    ConsumerSlot, EventKind, NodeId, ScenarioStep, SimAction, SimScenario, SimTransport,
};
use someipx_sim::world::{IntegratedWorld, WorldFailure};
use someipx_sim::{SimConfig, TieOrder};

#[test]
fn fault_free_baseline_and_isolated_single_fault_controls() {
    let cfg = SimConfig::from_env(1, 64);

    // 1. Fault-free baseline control: all real paths hit with zero faults.
    let baseline = IntegratedWorld::new(SimScenario::fault_free_baseline(cfg.tie_order))
        .unwrap()
        .run_to_completion()
        .expect("fault-free baseline must pass");
    assert!(baseline.sd_packets_sent >= 4);
    assert!(baseline.verified_notifications >= 3);
    assert!(baseline.verified_remote_notifications >= 2);
    assert!(baseline.verified_tp_deliveries >= 2);
    assert!(baseline.verified_call_terminals >= 4);
    assert!(baseline.verified_field_commits >= 1);
    assert!(baseline.verified_field_gets >= 1);
    assert!(baseline.direct_calls_completed >= 1);
    assert!(baseline.isolated_domain_deliveries >= 1);
    assert_eq!(
        baseline.call_outcomes.get(&11),
        Some(&OracleCallOutcome::ResponseOk)
    );
    assert_eq!(
        baseline.call_outcomes.get(&12),
        Some(&OracleCallOutcome::ResponseOk)
    );
    assert_eq!(
        baseline.call_outcomes.get(&13),
        Some(&OracleCallOutcome::FfSent)
    );
    assert_eq!(
        baseline.call_outcomes.get(&14),
        Some(&OracleCallOutcome::ResponseOk)
    );
    assert!(!baseline.trace.is_empty());

    // 2. Isolated single-fault controls (preventing one fault from masking another).
    for which in [
        "drop-ack",
        "provider-restart",
        "late-stale-notif",
        "tcp-short-write",
        "udp-tp-reorder",
        "local-sd-send-fail",
    ] {
        let rep = IntegratedWorld::new(SimScenario::single_fault_control(which, cfg.tie_order))
            .unwrap()
            .run_to_completion()
            .unwrap_or_else(|e| panic!("single-fault control '{which}' failed: {e:?}"));
        match which {
            "drop-ack" => {
                assert!(rep.sd_acks_dropped >= 1, "drop-ack must hit dropped ACK");
                assert!(
                    rep.verified_remote_notifications >= 1,
                    "drop-ack must recover remote notification via SD retry"
                );
            }
            "provider-restart" => {
                assert_eq!(rep.provider_restarts, 1);
                assert!(
                    rep.verified_remote_notifications >= 3,
                    "provider-restart must deliver post-restart remote notification too"
                );
            }
            "late-stale-notif" => {
                assert!(rep.verified_remote_notifications >= 2);
            }
            "tcp-short-write" => {
                assert!(rep.tcp_short_writes >= 1);
                assert_eq!(
                    rep.call_outcomes.get(&12),
                    Some(&OracleCallOutcome::ResponseOk),
                    "TCP RR under short write must return ResponseOk"
                );
                assert_eq!(
                    rep.call_outcomes.get(&13),
                    Some(&OracleCallOutcome::FfSent),
                    "TCP FF under short write must complete FfSent"
                );
            }
            "udp-tp-reorder" => {
                assert!(rep.udp_tp_reordered >= 1);
                assert!(rep.verified_tp_deliveries >= 2);
                assert_eq!(
                    rep.call_outcomes.get(&11),
                    Some(&OracleCallOutcome::ResponseOk),
                    "3-segment UDP TP RR under reorder must return ResponseOk"
                );
            }
            "local-sd-send-fail" => {
                assert_eq!(rep.fault_stats[&1].injected, 1);
                assert_eq!(rep.fault_stats[&2].injected, 1);
                assert_eq!(rep.fault_stats[&1].observed, 1);
                assert_eq!(rep.fault_stats[&2].observed, 1);
                assert!(rep.verified_remote_notifications >= 2);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn composite_fault_timeline_all_five_faults_and_recovery() {
    let cfg = SimConfig::from_env(1, 64);
    let mut scenario = SimScenario::composite_fault_timeline(cfg.tie_order);
    // Also add an explicit cross-ECU direct attempt to verify cross-ECU direct is forbidden.
    let next_id = scenario.steps.len() as u64 + 1;
    scenario.steps.push(ScenarioStep {
        action_id: next_id,
        action: SimAction::CallMethod {
            op_label: 777,
            consumer: ConsumerSlot::RemoteC1,
            transport: SimTransport::Udp,
            fire_and_forget: false,
            payload_len: 32,
            timeout_ms: 500,
            use_direct: true,
            reply_rc: 0,
            fine_shift_ns: 0,
        },
    });

    // Verify canonical serialization round-trip preserves exact scenario.
    let text = scenario.to_replay_text();
    let parsed = SimScenario::from_replay_text(&text).expect("composite replay text must parse");
    assert_eq!(parsed, scenario);

    let rep = IntegratedWorld::new(parsed)
        .unwrap()
        .run_to_completion()
        .expect("composite 5-fault timeline must pass and recover cleanly");

    // Assert EVERY mandatory fault in the single composite timeline actually fired & recovered!
    assert!(
        rep.sd_acks_dropped >= 1,
        "1. dropped Subscribe ACK must fire"
    );
    assert!(rep.provider_restarts >= 1, "2. provider restart must fire");
    assert!(
        rep.stale_notifications_blocked >= 1,
        "3. late stale pre-restart notification must be blocked"
    );
    assert!(rep.tcp_short_writes >= 1, "4. TCP short write must fire");
    assert!(
        rep.udp_tp_reordered >= 1,
        "5. UDP TP out-of-order must fire"
    );
    assert!(
        rep.direct_calls_completed >= 1,
        "local direct call on ECU-A must succeed"
    );
    assert!(
        rep.cross_ecu_direct_denied >= 1,
        "cross-ECU direct must be denied"
    );
    assert!(
        rep.verified_tp_deliveries >= 3,
        "pre-restart and post-restart TP calls + Field must reassemble"
    );
    assert!(
        rep.verified_field_commits >= 1,
        "post-restart Field Setter must commit"
    );
    assert!(
        rep.verified_field_gets >= 1,
        "post-restart Field Getter must return exact committed cache"
    );
    assert!(
        rep.verified_remote_notifications >= 2,
        "both pre-restart and post-restart remote notifications must deliver"
    );
    // Explicit post-recovery per-operation checks (never masked by pre-fault totals):
    assert_eq!(
        rep.call_outcomes.get(&20),
        Some(&OracleCallOutcome::ResponseOk),
        "pre-restart TCP RR (op=20) under short write must succeed"
    );
    assert_eq!(
        rep.call_outcomes.get(&21),
        Some(&OracleCallOutcome::ResponseOk),
        "pre-restart UDP TP RR (op=21) under reorder must succeed"
    );
    assert_eq!(
        rep.call_outcomes.get(&22),
        Some(&OracleCallOutcome::ResponseOk),
        "local sole-provider direct RR (op=22) must succeed"
    );
    assert_eq!(
        rep.call_outcomes.get(&24),
        Some(&OracleCallOutcome::FfSent),
        "post-restart TCP FF (op=24) must complete FfSent"
    );
    assert_eq!(
        rep.call_outcomes.get(&25),
        Some(&OracleCallOutcome::ResponseOk),
        "post-restart TCP RR (op=25) must recover and return ResponseOk"
    );
    assert_eq!(
        rep.call_outcomes.get(&27),
        Some(&OracleCallOutcome::ResponseOk),
        "post-restart 3-segment UDP TP RR (op=27) must recover and return ResponseOk"
    );
    assert_eq!(
        rep.call_outcomes.get(&777),
        Some(&OracleCallOutcome::Rejected),
        "cross-ECU direct RR (op=777) must be denied"
    );
    assert!(
        rep.isolated_domain_deliveries >= 1,
        "isolated ECU-C domain verified"
    );

    for (rule_id, st) in &rep.fault_stats {
        assert!(
            st.injected >= 1 && st.observed >= 1,
            "fault rule {rule_id} was planned but never hit: {st:?}"
        );
    }

    if SimConfig::dump_trace_from_env() {
        for line in rep.trace.render_lines() {
            println!("{line}");
        }
    }
}

#[test]
fn multi_seed_sweep_and_concrete_replay_parity() {
    let cfg = SimConfig::from_env(8, 96);
    let seeds = cfg.seeds(0x50_0001, 0x9e37_79b9_7f4a_7c15);
    let mut total_sd = 0usize;
    let mut total_calls = 0usize;
    let mut total_notifs = 0usize;
    let mut total_actions = 0usize;
    let mut min_actions = usize::MAX;
    let mut max_actions = 0usize;
    let seed_count = seeds.len();
    let mut captured_scenario: Option<(SimScenario, Vec<String>)> = None;

    for seed in seeds {
        let scenario = SimScenario::generate(seed, cfg.steps, cfg.tie_order);
        let step_count = scenario.steps.len();
        total_actions += step_count;
        min_actions = min_actions.min(step_count);
        max_actions = max_actions.max(step_count);
        let rep = IntegratedWorld::new(scenario.clone())
            .unwrap()
            .run_to_completion()
            .unwrap_or_else(|e| {
                if SimConfig::dump_trace_from_env() {
                    eprintln!(
                        "=== FAILING SCENARIO 0x{seed:016x} ===\n{}",
                        scenario.to_replay_text()
                    );
                }
                panic!("seed 0x{seed:016x} failed: {e:?}");
            });
        total_sd += rep.sd_packets_sent;
        total_calls += rep.verified_call_terminals;
        total_notifs += rep.verified_notifications;
        if captured_scenario.is_none() {
            captured_scenario = Some((scenario, rep.trace.render_lines()));
        }
    }
    println!(
        "[SWEEP] tie_order={} seeds={} step_budget={} actions_total={} actions_min={} actions_max={} sd_pkts={} calls={} notifs={}",
        cfg.tie_order.label(),
        seed_count,
        cfg.steps,
        total_actions,
        min_actions,
        max_actions,
        total_sd,
        total_calls,
        total_notifs
    );
    assert!(total_sd > 0 && total_calls > 0 && total_notifs > 0);

    // Replay the captured multi-seed scenario verbatim via text serialization (zero PRNG needed)
    // and assert line-by-line trace identity!
    let (scen, orig_lines) = captured_scenario.unwrap();
    let parsed = SimScenario::from_replay_text(&scen.to_replay_text()).unwrap();
    let replayed = IntegratedWorld::new(parsed)
        .unwrap()
        .run_to_completion()
        .unwrap();
    assert_eq!(orig_lines, replayed.trace.render_lines());
}

#[test]
fn long_horizon_churn_fixed_and_fresh_identities_bounded_reclamation() {
    // 1. Fixed identity set repeated churn (64 rounds of subscribe/publish/call/unsubscribe).
    let mut fixed = SimScenario::fault_free_baseline(TieOrder::Fifo);
    fixed.name = "churn-fixed-identities".to_owned();
    fixed.budgets.max_events = 65_536;
    fixed.budgets.max_trace_entries = 65_536;
    let mut next_id = fixed.steps.len() as u64 + 1;
    for r in 0..32u32 {
        let next_op = 200 + r;
        let sub_lbl = 100 + r;
        fixed.steps.push(ScenarioStep {
            action_id: next_id,
            action: SimAction::Subscribe {
                label: sub_lbl,
                consumer: ConsumerSlot::RemoteC3,
                events: vec![EventKind::EvA, EventKind::EvC],
            },
        });
        next_id += 1;
        fixed.steps.push(ScenarioStep {
            action_id: next_id,
            action: SimAction::AdvanceUs { delta_us: 20_000 },
        });
        next_id += 1;
        fixed.steps.push(ScenarioStep {
            action_id: next_id,
            action: SimAction::CallMethod {
                op_label: next_op,
                consumer: ConsumerSlot::RemoteC1,
                transport: if r % 2 == 0 {
                    SimTransport::Udp
                } else {
                    SimTransport::Tcp
                },
                fire_and_forget: false,
                payload_len: if r % 4 == 0 { 2_900 } else { 64 },
                timeout_ms: 400,
                use_direct: false,
                reply_rc: 0,
                fine_shift_ns: 0,
            },
        });
        next_id += 1;
        fixed.steps.push(ScenarioStep {
            action_id: next_id,
            action: SimAction::Unsubscribe { label: sub_lbl },
        });
        next_id += 1;
        fixed.steps.push(ScenarioStep {
            action_id: next_id,
            action: SimAction::AdvanceUs { delta_us: 20_000 },
        });
        next_id += 1;
    }
    let rep_fixed = IntegratedWorld::new(fixed)
        .unwrap()
        .run_to_completion()
        .expect("fixed-identity long-horizon churn must reclaim cleanly");
    assert!(rep_fixed.verified_call_terminals >= 32);

    // 2. Continuously fresh identities + config churn + restarts across 16 cycles.
    let mut fresh = SimScenario::fault_free_baseline(TieOrder::Fifo);
    fresh.name = "churn-fresh-identities".to_owned();
    fresh.budgets.max_events = 65_536;
    fresh.budgets.max_trace_entries = 65_536;
    let mut fid = fresh.steps.len() as u64 + 1;
    for r in 0..16u32 {
        let fop = 1_000 + r;
        fresh.steps.push(ScenarioStep {
            action_id: fid,
            action: SimAction::UpdateEffectiveGroups {
                mode: (r % 3) as u8,
                reject_budget: r % 3 == 1,
            },
        });
        fid += 1;
        fresh.steps.push(ScenarioStep {
            action_id: fid,
            action: SimAction::PublishEvent {
                event: EventKind::EvA,
                payload_len: 1_500,
                tag: (r & 0xff) as u8,
                extra_delay_us: 0,
            },
        });
        fid += 1;
        fresh.steps.push(ScenarioStep {
            action_id: fid,
            action: SimAction::CallMethod {
                op_label: fop,
                consumer: ConsumerSlot::RemoteC2,
                transport: SimTransport::Udp,
                fire_and_forget: false,
                payload_len: 1_600,
                timeout_ms: 500,
                use_direct: false,
                reply_rc: 0,
                fine_shift_ns: 0,
            },
        });
        fid += 1;
        if r % 4 == 3 {
            fresh.steps.push(ScenarioStep {
                action_id: fid,
                action: SimAction::RestartNode { node: NodeId::EcuA },
            });
            fid += 1;
            fresh.steps.push(ScenarioStep {
                action_id: fid,
                action: SimAction::StartProviders { with_p2: true },
            });
            fid += 1;
        }
        fresh.steps.push(ScenarioStep {
            action_id: fid,
            action: SimAction::AdvanceUs { delta_us: 120_000 },
        });
        fid += 1;
    }
    let rep_fresh = IntegratedWorld::new(fresh)
        .unwrap()
        .run_to_completion()
        .expect("fresh-identity long-horizon churn must reclaim cleanly");
    assert_eq!(rep_fresh.provider_restarts, 4);
    assert!(rep_fresh.verified_tp_deliveries >= 10);

    // 3. Explicit execution bound enforcement check (never silently truncates as pass!).
    let mut bounded = SimScenario::fault_free_baseline(TieOrder::Fifo);
    bounded.budgets.max_events = 2;
    let bound_err = IntegratedWorld::new(bounded)
        .unwrap()
        .run_to_completion()
        .expect_err("hitting max_events must fail explicitly with BoundExceeded");
    assert!(matches!(
        bound_err,
        WorldFailure::BoundExceeded {
            bound: "max_events",
            ..
        }
    ));
}
