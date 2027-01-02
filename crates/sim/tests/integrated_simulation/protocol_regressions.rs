//! Targeted protocol regression tests: TP epoch isolation, TCP writer/EOF/link
//! gating, call admission & association reclamation, direct grant revocation,
//! observable receiver port isolation, and endpoint retirement lifecycle.

use crate::run_timeline;
use someipx_sim::TieOrder;
use someipx_sim::oracle::OracleCallOutcome;
use someipx_sim::scenario::{ScenarioStep, SimAction, SimScenario};
use someipx_sim::world::IntegratedWorld;
use std::fmt::Write;

#[test]
fn p1_1_tp_epoch_isolation_across_provider_restart_and_gap_control() {
    // 9-step minimal TP restart scenario (pre-restart 2-segment UDP TP FF + ECU-A restart +
    // immediate post-restart 1401B UDP TP FF): rotating ECU-B UDP source port and placing the
    // retired ClientId in datagram cooldown prevents pre/post-restart TP segment mixing across
    // all three tie orders.
    let minimal_tp = |tie: &str| {
        format!(
            "SOMEIPX_SIM_SCENARIO_V1
name tp-epoch-restart-minimal
seed 0x0000000000000001
tie_order {tie}
step id=1 start_providers with_p2=true
step id=2 advance_us 15000
step id=3 call op=1 consumer=c1 transport=udp ff=true len=3200 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=4 restart node=ecu-a
step id=5 start_providers with_p2=true
step id=6 advance_us 15000
step id=7 call op=2 consumer=c1 transport=udp ff=true len=1401 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=8 advance_us 150000
step id=9 noop tag=1
"
        )
    };
    for tie in ["fifo", "lifo", "seeded:37"] {
        let sc = SimScenario::from_replay_text(&minimal_tp(tie)).unwrap();
        let rep = IntegratedWorld::new(sc)
            .unwrap()
            .run_to_completion()
            .unwrap_or_else(|e| panic!("tp restart minimal failed under {tie}: {e:?}"));
        assert_eq!(rep.provider_restarts, 1);
        assert_eq!(rep.call_outcomes.get(&2), Some(&OracleCallOutcome::FfSent));
        assert!(rep.verified_tp_deliveries >= 1);
    }

    // Gap control (+2ms separation between restart and next TP FF) also passes cleanly.
    let gap_tp = "SOMEIPX_SIM_SCENARIO_V1
name tp-epoch-restart-gap-control
seed 0x0000000000000002
tie_order fifo
step id=1 start_providers with_p2=true
step id=2 advance_us 15000
step id=3 call op=1 consumer=c1 transport=udp ff=true len=3200 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=4 advance_us 2000
step id=5 restart node=ecu-a
step id=6 start_providers with_p2=true
step id=7 advance_us 15000
step id=8 call op=2 consumer=c1 transport=udp ff=true len=1401 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=9 advance_us 150000
";
    let sc_gap = SimScenario::from_replay_text(gap_tp).unwrap();
    let rep_gap = IntegratedWorld::new(sc_gap)
        .unwrap()
        .run_to_completion()
        .expect("tp gap control must pass");
    assert_eq!(
        rep_gap.call_outcomes.get(&2),
        Some(&OracleCallOutcome::FfSent)
    );
}

#[test]
fn p1_2_tcp_short_write_wouldblock_half_eof_return_code_and_link_gating() {
    // 1. Two concurrent TCP RR calls with a short write on frame #1: BOTH must complete ResponseOk!
    let dual_short = "SOMEIPX_SIM_SCENARIO_V1
name tcp-dual-rr-short-write
seed 0x1201
tie_order fifo
fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_short_write:7
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 call op=1 consumer=c1 transport=tcp ff=false len=96 timeout_ms=800 direct=false rc=0 fine_shift=0
step id=4 call op=2 consumer=c2 transport=tcp ff=false len=96 timeout_ms=800 direct=false rc=0 fine_shift=0
step id=5 advance_us 200000
";
    let rep_dual = IntegratedWorld::new(SimScenario::from_replay_text(dual_short).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("dual TCP RR under short write must both succeed");
    assert_eq!(rep_dual.tcp_short_writes, 1);
    assert_eq!(
        rep_dual.call_outcomes.get(&1),
        Some(&OracleCallOutcome::ResponseOk)
    );
    assert_eq!(
        rep_dual.call_outcomes.get(&2),
        Some(&OracleCallOutcome::ResponseOk)
    );

    // 2. Return code fidelity: rc=0 -> RESPONSE (128) ResponseOk; rc=1 -> ERROR (129) ResponseError(1).
    let rc_check = "SOMEIPX_SIM_SCENARIO_V1
name return-code-fidelity
seed 0x1202
tie_order fifo
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 call op=1 consumer=c1 transport=tcp ff=false len=48 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=4 call op=2 consumer=c1 transport=tcp ff=false len=48 timeout_ms=500 direct=false rc=1 fine_shift=0
step id=5 advance_us 150000
";
    let rep_rc = IntegratedWorld::new(SimScenario::from_replay_text(rc_check).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("rc=0 and rc=1 calls must match exact wire message type and return code");
    assert_eq!(
        rep_rc.call_outcomes.get(&1),
        Some(&OracleCallOutcome::ResponseOk)
    );
    assert_eq!(
        rep_rc.call_outcomes.get(&2),
        Some(&OracleCallOutcome::ResponseError(1))
    );
    let trace_lines = rep_rc.trace.render_lines();
    assert!(
        trace_lines
            .iter()
            .any(|l| l.contains("op=1") && l.contains("type=128") && l.contains("rc=0")),
        "trace must record RESPONSE (128) rc=0 for op=1"
    );
    assert!(
        trace_lines
            .iter()
            .any(|l| l.contains("op=2") && l.contains("type=129") && l.contains("rc=1")),
        "trace must record ERROR (129) rc=1 for op=2"
    );

    // 3. TcpWouldBlock pauses serial writer without corrupting or timing out the call.
    let wb = "SOMEIPX_SIM_SCENARIO_V1
name tcp-would-block
seed 0x1203
tie_order fifo
fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_would_block
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 call op=1 consumer=c1 transport=tcp ff=false len=80 timeout_ms=800 direct=false rc=0 fine_shift=0
step id=4 advance_us 150000
";
    let rep_wb = IntegratedWorld::new(SimScenario::from_replay_text(wb).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("TcpWouldBlock must resume and complete ResponseOk");
    assert_eq!(rep_wb.fault_stats[&1].injected, 1);
    assert_eq!(rep_wb.fault_stats[&1].observed, 1);
    assert_eq!(
        rep_wb.call_outcomes.get(&1),
        Some(&OracleCallOutcome::ResponseOk)
    );

    // 4. ResourceReject rejects TCP admission and increments both injected and observed.
    let rr_rej = "SOMEIPX_SIM_SCENARIO_V1
name tcp-resource-reject
seed 0x1204
tie_order fifo
fault id=1 target=tcp_frame occ=1 max_hits=1 kind=resource_reject
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 call op=1 consumer=c1 transport=tcp ff=false len=80 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=4 advance_us 100000
";
    let rep_rej = IntegratedWorld::new(SimScenario::from_replay_text(rr_rej).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("ResourceReject must terminate call cleanly as Rejected");
    assert_eq!(rep_rej.fault_stats[&1].injected, 1);
    assert_eq!(rep_rej.fault_stats[&1].observed, 1);
    assert_eq!(
        rep_rej.call_outcomes.get(&1),
        Some(&OracleCallOutcome::Rejected)
    );

    // 5. TcpHalfFrameEof during TCP FF must fail with Disconnected, NEVER FfSent!
    let half_eof = "SOMEIPX_SIM_SCENARIO_V1
name tcp-half-eof-ff
seed 0x1205
tie_order fifo
fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_half_eof
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 call op=1 consumer=c1 transport=tcp ff=true len=80 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=4 advance_us 100000
";
    let rep_eof = IntegratedWorld::new(SimScenario::from_replay_text(half_eof).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("TcpHalfFrameEof on FF must terminate as Disconnected");
    assert_eq!(rep_eof.fault_stats[&1].injected, 1);
    assert_eq!(rep_eof.fault_stats[&1].observed, 1);
    assert_eq!(
        rep_eof.call_outcomes.get(&1),
        Some(&OracleCallOutcome::Disconnected)
    );

    // 6. SetLinkReadiness { udp_ready: false } must gate UDP calls (Rejected, never ResponseOk).
    let udp_down = "SOMEIPX_SIM_SCENARIO_V1
name udp-link-down-gating
seed 0x1206
tie_order fifo
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 set_link_readiness node=ecu-b tcp=true udp=false sec=true
step id=4 call op=1 consumer=c1 transport=udp ff=false len=48 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=5 set_link_readiness node=ecu-b tcp=true udp=true sec=true
step id=6 call op=2 consumer=c1 transport=udp ff=false len=48 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=7 advance_us 100000
";
    let rep_link = IntegratedWorld::new(SimScenario::from_replay_text(udp_down).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("UDP link gating must reject while down and recover once ready");
    assert_eq!(
        rep_link.call_outcomes.get(&1),
        Some(&OracleCallOutcome::Rejected)
    );
    assert_eq!(
        rep_link.call_outcomes.get(&2),
        Some(&OracleCallOutcome::ResponseOk)
    );

    // 7. Invalid (target, kind) fault rule must be rejected during scenario validation.
    let invalid_fault = "SOMEIPX_SIM_SCENARIO_V1
name invalid-fault-pair
seed 0x1207
tie_order fifo
fault id=1 target=sd_ack occ=1 max_hits=1 kind=tcp_short_write:7
step id=1 noop tag=1
";
    assert!(
        SimScenario::from_replay_text(invalid_fault).is_err(),
        "invalid (sd_ack, tcp_short_write) fault pair must be rejected"
    );
}

#[test]
fn p1_3_call_admission_and_transport_association_reclamation() {
    // 1. 128 consecutive simultaneous call races: `adm_local` and `central_calls` MUST both drain to 0!
    let mut adm = SimScenario::fault_free_baseline(TieOrder::Fifo);
    adm.name = "admission-128-reclamation".to_owned();
    adm.budgets.max_events = 65_536;
    adm.budgets.max_trace_entries = 65_536;
    let mut next_id = adm.steps.len() as u64 + 1;
    for i in 0..128u32 {
        adm.steps.push(ScenarioStep {
            action_id: next_id,
            action: SimAction::SimultaneousRace {
                op_label: 2000 + i,
                timeout_ms: 400,
            },
        });
        next_id += 1;
    }
    adm.steps.push(ScenarioStep {
        action_id: next_id,
        action: SimAction::AdvanceUs { delta_us: 50_000 },
    });
    let rep_adm = IntegratedWorld::new(adm)
        .unwrap()
        .run_to_completion()
        .expect("128 simultaneous call races must reclaim all admission & central_calls entries");
    assert!(rep_adm.verified_call_terminals >= 128);

    // 2. Peer restart while TCP RR is in flight: ECU-B must drain `tcp_outbound` and `sdk_wait` to 0!
    let restart_rr = "SOMEIPX_SIM_SCENARIO_V1
name tcp-rr-peer-restart-reclamation
seed 0x1302
tie_order fifo
fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_short_write:7
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 call op=1 consumer=c1 transport=tcp ff=false len=180 timeout_ms=800 direct=false rc=0 fine_shift=0
step id=4 restart node=ecu-a
step id=5 start_providers with_p2=true
step id=6 advance_us 250000
step id=7 call op=2 consumer=c1 transport=tcp ff=false len=80 timeout_ms=500 direct=false rc=0 fine_shift=0
step id=8 advance_us 100000
";
    let rep_rr = IntegratedWorld::new(SimScenario::from_replay_text(restart_rr).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("peer restart during TCP RR must drain pending association and recover");
    assert_eq!(rep_rr.provider_restarts, 1);
    assert_eq!(
        rep_rr.call_outcomes.get(&2),
        Some(&OracleCallOutcome::ResponseOk)
    );
}

#[test]
fn p1_4_direct_grant_sole_provider_method_mode_and_cooperative_revocation() {
    // 1. Cooperative MAIN_SERVICE_ID (p1 + p2): direct MUST be denied, call falls back / completes.
    let coop = "SOMEIPX_SIM_SCENARIO_V1
name direct-cooperative-denied
seed 0x1401
tie_order fifo
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 call op=1 consumer=local-a transport=udp ff=false len=64 timeout_ms=500 direct=true rc=0 fine_shift=0
step id=4 advance_us 50000
";
    let rep_coop = IntegratedWorld::new(SimScenario::from_replay_text(coop).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("cooperative service direct attempt must be denied and handled cleanly");
    assert!(rep_coop.cooperative_direct_denied >= 1);
    assert_eq!(rep_coop.direct_calls_completed, 0);

    // 2. Sole provider with RrOnly: direct RR succeeds, direct FF MUST be denied!
    let rr_only = "SOMEIPX_SIM_SCENARIO_V1
name direct-sole-rr-only
seed 0x1402
tie_order fifo
step id=1 start_direct_provider mode=rr_only
step id=2 call_direct op=1 ff=false len=64 timeout_ms=500 rc=0
step id=3 call_direct op=2 ff=true len=64 timeout_ms=500 rc=0
step id=4 advance_us 50000
";
    let rep_rro = IntegratedWorld::new(SimScenario::from_replay_text(rr_only).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("RrOnly direct grant must authorize RR and deny FF");
    assert_eq!(rep_rro.direct_calls_completed, 1);
    assert_eq!(rep_rro.direct_method_not_granted, 1);
    assert_eq!(
        rep_rro.call_outcomes.get(&1),
        Some(&OracleCallOutcome::ResponseOk)
    );
    assert_eq!(
        rep_rro.call_outcomes.get(&2),
        Some(&OracleCallOutcome::Rejected)
    );

    // 3. Sole provider with FfOnly: direct FF succeeds, direct RR MUST be denied!
    let ff_only = "SOMEIPX_SIM_SCENARIO_V1
name direct-sole-ff-only
seed 0x1403
tie_order fifo
step id=1 start_direct_provider mode=ff_only
step id=2 call_direct op=1 ff=true len=64 timeout_ms=500 rc=0
step id=3 call_direct op=2 ff=false len=64 timeout_ms=500 rc=0
step id=4 advance_us 50000
";
    let rep_ffo = IntegratedWorld::new(SimScenario::from_replay_text(ff_only).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("FfOnly direct grant must authorize FF and deny RR");
    assert_eq!(rep_ffo.direct_calls_completed, 1);
    assert_eq!(rep_ffo.direct_method_not_granted, 1);
    assert_eq!(
        rep_ffo.call_outcomes.get(&1),
        Some(&OracleCallOutcome::FfSent)
    );
    assert_eq!(
        rep_ffo.call_outcomes.get(&2),
        Some(&OracleCallOutcome::Rejected)
    );

    // 4. Sole provider with Mixed -> RR + FF both succeed -> AddDirectCoProvider hard-revokes grant!
    let mixed_takeover = "SOMEIPX_SIM_SCENARIO_V1
name direct-sole-mixed-then-coprovider-revoke
seed 0x1404
tie_order fifo
step id=1 start_direct_provider mode=mixed
step id=2 call_direct op=1 ff=false len=64 timeout_ms=500 rc=0
step id=3 call_direct op=2 ff=true len=64 timeout_ms=500 rc=0
step id=4 advance_us 2000
step id=5 add_direct_coprovider
step id=6 call_direct op=3 ff=false len=64 timeout_ms=500 rc=0
step id=7 advance_us 50000
";
    let rep_mix = IntegratedWorld::new(SimScenario::from_replay_text(mixed_takeover).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("Mixed direct grant must authorize RR+FF then revoke on cooperative takeover");
    assert_eq!(rep_mix.direct_calls_completed, 2);
    assert!(rep_mix.cooperative_direct_denied >= 1);
    assert_eq!(
        rep_mix.call_outcomes.get(&1),
        Some(&OracleCallOutcome::ResponseOk)
    );
    assert_eq!(
        rep_mix.call_outcomes.get(&2),
        Some(&OracleCallOutcome::FfSent)
    );
    assert_eq!(
        rep_mix.call_outcomes.get(&3),
        Some(&OracleCallOutcome::Rejected)
    );
}

#[test]
fn p1_5_observable_receiver_port_notification_isolation_and_payload_trace_distinction() {
    // 1. Before reboot detection: delayed pre-restart notification arrives while ECU-B still holds
    // the pre-restart receiver port open -> delivered normally (no omniscient origin_boot peeking).
    let before_det = "SOMEIPX_SIM_SCENARIO_V1
name notif-before-reboot-detection
seed 0x1501
tie_order fifo
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 subscribe label=1 consumer=c1 events=evA
step id=4 advance_us 50000
step id=5 publish event=evA len=40 tag=11 delay_us=15000
step id=6 advance_us 2000
step id=7 restart node=ecu-a
step id=8 advance_us 40000
";
    let rep_before = IntegratedWorld::new(SimScenario::from_replay_text(before_det).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("pre-detection delayed notification must deliver via open receiver port");
    assert_eq!(rep_before.stale_notifications_blocked, 0);
    assert!(rep_before.verified_remote_notifications >= 1);

    // 2. After reboot detection: delayed pre-restart notification arrives AFTER ECU-B observes
    // reboot and rotates its UDP receiver port -> dropped at closed old port!
    let after_rec = "SOMEIPX_SIM_SCENARIO_V1
name notif-after-reboot-recovery
seed 0x1502
tie_order fifo
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 subscribe label=1 consumer=c1 events=evA
step id=4 advance_us 50000
step id=5 publish event=evA len=40 tag=22 delay_us=120000
step id=6 advance_us 5000
step id=7 restart node=ecu-a
step id=8 advance_us 10000
step id=9 start_providers with_p2=true
step id=10 advance_us 200000
step id=11 publish event=evA len=40 tag=33 delay_us=0
step id=12 advance_us 50000
";
    let rep_after = IntegratedWorld::new(SimScenario::from_replay_text(after_rec).unwrap())
        .unwrap()
        .run_to_completion()
        .expect("post-recovery stale notification must drop at closed receiver port");
    assert!(rep_after.stale_notifications_blocked >= 1);
    assert!(rep_after.verified_remote_notifications >= 1);

    // 3. P1-6 trace payload distinction: identical length with different tag bytes MUST produce
    // distinct canonical traces (via payload_digest)!
    let make_tag = |tag: u8| {
        format!(
            "SOMEIPX_SIM_SCENARIO_V1
name trace-payload-distinction
seed 0x1503
tie_order fifo
step id=1 start_providers with_p2=true
step id=2 advance_us 20000
step id=3 subscribe label=1 consumer=c1 events=evA
step id=4 advance_us 50000
step id=5 publish event=evA len=48 tag={tag} delay_us=0
step id=6 advance_us 50000
"
        )
    };
    let rep_t1 = IntegratedWorld::new(SimScenario::from_replay_text(&make_tag(1)).unwrap())
        .unwrap()
        .run_to_completion()
        .unwrap();
    let rep_t2 = IntegratedWorld::new(SimScenario::from_replay_text(&make_tag(2)).unwrap())
        .unwrap()
        .run_to_completion()
        .unwrap();
    assert_ne!(
        rep_t1.trace.render_lines(),
        rep_t2.trace.render_lines(),
        "identical-length publishes with different payload tags must produce distinct canonical traces"
    );
}

#[test]
fn retired_endpoint_cannot_complete_old_or_reused_calls() {
    let tp = run_timeline(
        "step id=1 start_providers with_p2=true
step id=2 advance_us 30000
step id=3 call op=1 consumer=c1 transport=udp ff=false len=3200 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=4 advance_us 2000
step id=5 restart node=ecu-a
step id=6 start_providers with_p2=true
step id=7 advance_us 50000",
    );
    assert_eq!(tp.call_outcomes[&1], OracleCallOutcome::Disconnected);
    assert_eq!(
        tp.verified_tp_deliveries, 1,
        "only the original request reassembles"
    );
    assert_eq!(
        tp.trace
            .entries()
            .iter()
            .filter(|e| e.action == "closed_receiver_port_drop")
            .count(),
        2
    );
    for transport in ["tcp", "udp"] {
        for offset in [98500, 99000, 99500, 99800, 99900] {
            let rep = run_timeline(&format!(
                "step id=1 start_providers with_p2=true
step id=2 advance_us {offset}
step id=3 call op=1 consumer=c1 transport={transport} ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=4 restart node=ecu-b
step id=5 advance_us 1700
step id=6 call op=2 consumer=c1 transport={transport} ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=7 advance_us 120000"
            ));
            assert_eq!(rep.call_outcomes[&1], OracleCallOutcome::Disconnected);
            if offset == 98500 {
                // At 101,200 us the new node has not yet observed the Offer at 101,500 us.
                assert!(rep.trace.entries().iter().any(|e| e.identity == "call:op=2"
                    && e.action == "call_skipped"
                    && e.outcome == "remote_service_unavailable"));
                assert!(!rep.call_outcomes.contains_key(&2));
            } else {
                assert_eq!(rep.call_outcomes[&2], OracleCallOutcome::ResponseOk);
            }
        }
    }
}

#[test]
fn blocked_tcp_writer_checks_first_byte_and_delivers_once_after_recovery() {
    for (deadline, cancel, expected) in [
        (1, "", OracleCallOutcome::Timeout),
        (
            100,
            "step id=4 cancel_call op=1",
            OracleCallOutcome::Cancelled,
        ),
    ] {
        let rep = run_timeline(&format!(
            "fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_would_block
step id=1 start_providers with_p2=true
step id=2 advance_us 30000
step id=3 call op=1 consumer=c1 transport=tcp ff=true len=64 timeout_ms={deadline} direct=false rc=0 fine_shift=0
{cancel}
step id=5 advance_us 20000
step id=6 call op=2 consumer=c1 transport=tcp ff=true len=68 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=7 advance_us 20000"
        ));
        assert_eq!(rep.call_outcomes[&1], expected);
        assert_eq!(rep.call_outcomes[&2], OracleCallOutcome::FfSent);
        let received: Vec<_> = rep
            .trace
            .entries()
            .iter()
            .filter(|e| e.action == "ff_received")
            .collect();
        assert_eq!(received.len(), 1);
        assert!(received[0].outcome.starts_with("len=68 "));
    }
    let rep = run_timeline(
        "fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_half_eof
step id=1 start_providers with_p2=true
step id=2 advance_us 30000
step id=3 call op=1 consumer=c1 transport=tcp ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=4 advance_us 5000
step id=5 call op=2 consumer=c1 transport=tcp ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=6 advance_us 110000",
    );
    assert_eq!(rep.call_outcomes[&1], OracleCallOutcome::Disconnected);
    assert_eq!(rep.call_outcomes[&2], OracleCallOutcome::ResponseOk);
}

#[test]
fn tcp_delay_cannot_reorder_frames_in_one_direction() {
    let rep = run_timeline(
        "step id=1 start_providers with_p2=true
step id=2 advance_us 30000
step id=3 subscribe label=1 consumer=c1 events=evA+evB+fieldN
step id=4 subscribe label=2 consumer=c2 events=evB+evC
step id=5 subscribe label=3 consumer=local-a events=evA+fieldN
step id=6 advance_us 150000
step id=7 publish event=evB len=48 tag=17 delay_us=15000
step id=8 publish event=evB len=48 tag=18 delay_us=0
step id=9 advance_us 50000",
    );
    let hashes = |action: &str| {
        rep.trace
            .entries()
            .iter()
            .filter(|e| e.action == action && e.identity.contains("evB len=48"))
            .map(|e| e.identity.split_once("hash=").unwrap().1.to_owned())
            .collect::<Vec<_>>()
    };
    let sent = hashes("publish");
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0], sent[1]);
    assert_eq!(hashes("network_notification"), sent);
}

#[test]
fn mixed_direct_grant_shares_token_socketpair_and_revokes_cleanly() {
    let rep = run_timeline(
        "step id=1 start_direct_provider mode=mixed
step id=2 call_direct op=1 ff=true len=64 timeout_ms=500 rc=0
step id=3 call_direct op=2 ff=false len=64 timeout_ms=500 rc=0
step id=4 advance_us 2000
step id=5 direct_control hard=true
step id=6 call_direct op=3 ff=true len=64 timeout_ms=500 rc=0
step id=7 call_direct op=4 ff=false len=64 timeout_ms=500 rc=0
step id=8 advance_us 20000",
    );
    let generation = |action: &str| {
        rep.trace
            .entries()
            .iter()
            .find(|e| e.action == action)
            .unwrap()
            .outcome
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    };
    assert_eq!(generation("direct_ff_sent"), generation("direct_rr_submit"));
    assert_eq!(rep.call_outcomes[&1], OracleCallOutcome::FfSent);
    assert_eq!(rep.call_outcomes[&2], OracleCallOutcome::ResponseOk);
    assert_eq!(rep.call_outcomes[&3], OracleCallOutcome::Rejected);
    assert_eq!(rep.call_outcomes[&4], OracleCallOutcome::Rejected);
}

#[test]
fn one_retirement_per_peer_restart_then_backpressure() {
    let mut steps =
        String::from("step id=1 start_providers with_p2=true\nstep id=2 advance_us 30000\n");
    for i in 0..33 {
        let id = 3 + i * 3;
        writeln!(
            steps,
            "step id={id} restart node=ecu-a\nstep id={} start_providers with_p2=true\nstep id={} advance_us 10000",
            id + 1,
            id + 2
        )
        .unwrap();
    }
    steps.push_str(
        "step id=102 call op=1 consumer=c1 transport=udp ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0\nstep id=103 advance_us 110000",
    );
    let rep = run_timeline(&steps);
    assert_eq!(
        rep.trace
            .entries()
            .iter()
            .filter(|e| e.action == "rotation_blocked")
            .count(),
        1
    );
    assert_eq!(rep.call_outcomes[&1], OracleCallOutcome::Rejected);
}

#[test]
fn simultaneous_deadlines_release_wait_budget_for_next_call() {
    let mut steps = String::from(
        "fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_would_block\nstep id=1 start_providers with_p2=true\nstep id=2 advance_us 30000\n",
    );
    for op in 1..=17 {
        writeln!(
            steps,
            "step id={} call op={op} consumer=c1 transport=tcp ff=false len=64 timeout_ms=1 direct=false rc=0 fine_shift=0",
            op + 2
        )
        .unwrap();
    }
    steps.push_str(
        "step id=20 advance_us 20000
step id=21 call op=18 consumer=c1 transport=tcp ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=22 advance_us 5000",
    );
    let rep = run_timeline(&steps);
    for op in 1..=16 {
        assert_eq!(rep.call_outcomes[&op], OracleCallOutcome::Timeout);
    }
    assert_eq!(rep.call_outcomes[&17], OracleCallOutcome::Rejected);
    assert_eq!(rep.call_outcomes[&18], OracleCallOutcome::ResponseOk);
}
