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

use someipx_protocol::id::{
    DomainServiceKey, HandleId, ProviderTransport, RemoteInterestPeriod, SdSubscriptionAttempt,
    SdSubscriptionGeneration, ServiceKey, SessionId, SubscriptionPeriod,
};
use someipx_protocol::outbound::{
    OutboundAssociationCore, OutboundResponseDecision, OutboundWireHeader,
};
use someipx_protocol::sd::{
    DelaySampler, OfferConfig, OfferTiming, SdDatagram, SdError, SdEvent, SdMachine,
    SubscriptionState as SdSubState, TransmitOutcome,
};
use someipx_protocol::service::{
    DeclaredServiceContract, FieldSetterCommit, FieldSpec, RegistrationKind, ServiceRegistry,
    SessionRole, SubscriptionStatus,
};
use someipx_protocol::subscription::{ConsumerGroupLedger, EventMemberSpec};
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_sim::oracle::{IndependentOracle, OracleCallOutcome, OracleTpKey};
use someipx_sim::scenario::{
    ConsumerSlot, EventKind, NodeId, ScenarioStep, SimAction, SimScenario, SimTransport,
};
use someipx_sim::shrink::{ShrinkStatus, shrink_scenario};
use someipx_sim::world::{IntegratedWorld, SyntheticSimBug, WorldFailure};
use someipx_sim::{ReplayRecorder, SimConfig, TieOrder};
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::sd::OptionValue;
use someipx_wire::{ByteBudget, Bytes, Message, Reassembler, TcpDecoder, TpConfig, segment_parts};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;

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
fn overlapping_eventgroups_counter_wraparound_effective_config_and_field_setter_boundaries() {
    // Part A: Overlapping groups A (G1), B (G1+G2), FieldN (G1), C (G2) + effective config
    // late arrival / replace / budget-rejection (`unadmitted_events`) / recovery.
    let dom = DomainServiceKey::new("ecu", 0x1234, 1, 1);
    let mut reg = ServiceRegistry::new(64);
    let empty = BTreeSet::new();
    let mut actions = Vec::new();
    for s in [SessionId(1), SessionId(2), SessionId(3)] {
        reg.ensure_session(s, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
    }
    let map_base = BTreeMap::from([
        (0x8001u16, BTreeSet::from([1u16])),
        (0x8002u16, BTreeSet::from([1u16, 2u16])),
        (0x8003u16, BTreeSet::from([1u16])),
        (0x8004u16, BTreeSet::from([2u16])),
    ]);
    reg.set_effective_event_groups(
        BTreeMap::from([(dom.clone(), map_base.clone())]),
        &mut actions,
    );

    // Consumer 1 subscribes ONLY to A (0x8001) -> demand must be strictly {1}, NEVER expanded to {1,2} via B!
    let g1 = reg.resolve_subscription_groups(SessionId(1), &dom, &BTreeSet::from([0x8001]));
    assert_eq!(g1, BTreeSet::from([1]));
    reg.register_subscription(
        HandleId(10),
        SessionId(1),
        dom.clone(),
        BTreeSet::from([0x8001]),
        g1,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let dp1 = reg.service_group_demand_periods(&dom);
    assert_eq!(
        dp1.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([1])
    );
    let p_g1_initial = dp1[&1];

    // Consumer 2 joins G1+G2 (B + C + FieldN); G1 demand period MUST stay continuous!
    let g2 = reg.resolve_subscription_groups(
        SessionId(2),
        &dom,
        &BTreeSet::from([0x8002, 0x8003, 0x8004]),
    );
    assert_eq!(g2, BTreeSet::from([1, 2]));
    reg.register_subscription(
        HandleId(11),
        SessionId(2),
        dom.clone(),
        BTreeSet::from([0x8002, 0x8003, 0x8004]),
        g2,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert_eq!(reg.eventgroup_demand_period(&dom, 1), Some(p_g1_initial));
    let p_g2_initial = reg.eventgroup_demand_period(&dom, 2).unwrap();

    // Consumer 1 leaves G1 while Consumer 2 stays -> G1 demand period stays unbroken!
    reg.release(SessionId(1), HandleId(10), &empty, &empty, &mut actions)
        .unwrap();
    assert_eq!(reg.eventgroup_demand_period(&dom, 1), Some(p_g1_initial));

    // Consumer 2 leaves while keeping a `Use` registration -> both G1 and G2 hit 0 demand,
    // and immediate resubscription MUST advance EventgroupDemandPeriod strictly!
    reg.register(
        HandleId(99),
        SessionId(2),
        RegistrationKind::Use(dom.clone()),
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.release(SessionId(2), HandleId(11), &empty, &empty, &mut actions)
        .unwrap();
    assert!(reg.service_group_demand_periods(&dom).is_empty());

    reg.register_subscription(
        HandleId(12),
        SessionId(2),
        dom.clone(),
        BTreeSet::from([0x8001, 0x8002]),
        BTreeSet::from([1, 2]),
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.register_subscription(
        HandleId(13),
        SessionId(3),
        dom.clone(),
        BTreeSet::from([0x8001]),
        BTreeSet::from([1]),
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert!(reg.eventgroup_demand_period(&dom, 1).unwrap() > p_g1_initial);
    assert!(reg.eventgroup_demand_period(&dom, 2).unwrap() > p_g2_initial);

    // Partial budget expansion rejection: effective config adds group 3 to 0x8001;
    // HandleId(12) is admitted while HandleId(13) is rejected -> HandleId(13) MUST be
    // excluded from network_notification_recipients and MUST NOT piggyback on HandleId(12)!
    let mut map_expanded = map_base.clone();
    map_expanded.insert(0x8001, BTreeSet::from([1, 3]));
    let updates =
        reg.set_effective_event_groups(BTreeMap::from([(dom.clone(), map_expanded)]), &mut actions);
    for upd in updates {
        if upd.handle == HandleId(12) {
            reg.apply_subscription_group_additions(upd.handle, upd.added_groups, &mut actions);
        } else {
            reg.reject_subscription_group_expansion(upd.handle, &mut actions);
        }
    }
    assert_eq!(
        reg.subscription_status(HandleId(13)),
        Some(SubscriptionStatus::Rejected)
    );
    reg.network_subscription_status(
        &dom,
        &[0x8001, 0x8002],
        SubscriptionStatus::Active,
        None,
        &mut actions,
    );
    let recips = reg.network_notification_recipients(&dom, 0x8001, None);
    assert_eq!(
        recips.iter().map(|r| r.handle).collect::<Vec<_>>(),
        vec![HandleId(12)],
        "rejected HandleId(13) must never receive shared notification via admitted HandleId(12)"
    );
    // Capacity recovers when effective config reverts & HandleId(13) is re-admitted.
    let updates_back =
        reg.set_effective_event_groups(BTreeMap::from([(dom.clone(), map_base)]), &mut actions);
    for upd in updates_back {
        reg.apply_subscription_group_additions(upd.handle, upd.added_groups, &mut actions);
    }
    reg.network_subscription_status(
        &dom,
        &[0x8001],
        SubscriptionStatus::Active,
        None,
        &mut actions,
    );
    assert_eq!(
        reg.network_notification_recipients(&dom, 0x8001, None)
            .iter()
            .map(|r| r.handle)
            .collect::<Vec<_>>(),
        vec![HandleId(12), HandleId(13)]
    );

    // Part B: 4-bit SD subscribe Counter wraparound across 2 full cycles (34 subscriptions,
    // explicitly hitting 15 -> 0 twice!) with stale ACK/Closed isolation via local generation.
    struct FixedSampler;
    impl DelaySampler for FixedSampler {
        fn sample_delay_ms(&mut self, min_ms: u64, _max_ms: u64) -> Result<u64, SdError> {
            Ok(min_ms)
        }
    }
    let prov_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 70, 0, 1)), 30490);
    let cons_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 70, 0, 2)), 30490);
    let mcast = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 70, 1)), 30490);
    let mut sd_p = SdMachine::new(prov_addr, mcast, 0, 128).unwrap();
    let mut sd_c = SdMachine::new(cons_addr, mcast, 0, 128).unwrap();
    let mut samp = FixedSampler;
    let mut now = MonoTime::from_micros(1_000);
    let skey = ServiceKey {
        service: 0x2222,
        instance: 1,
        major: 1,
    };
    sd_p.provide(
        now,
        skey,
        0,
        0xFFFFFF,
        vec![OptionValue::ipv4([10, 70, 0, 1], 31000, false, false)],
        vec![1],
        OfferConfig {
            schedule: OfferTiming {
                initial_ms: 0,
                repetition_base_ms: 100,
                repetitions: 0,
                cyclic_ms: 0,
            },
            response_min_ms: 0,
            response_max_ms: 0,
        },
    )
    .unwrap();
    sd_c.find(now, 0x2222, 1, 1, 0, &mut samp).unwrap();
    let pump = |src: &mut SdMachine,
                dst: &mut SdMachine,
                src_addr: SocketAddr,
                t: MonoTime,
                samp: &mut FixedSampler| {
        while let Some(att) = src.prepare_transmit(t).unwrap() {
            src.complete_transmit(att.id, TransmitOutcome::Sent, t)
                .unwrap();
            let dg = SdDatagram {
                bytes: att.bytes,
                source: src_addr,
                destination: att.target.ip(),
                interface: 0,
            };
            for item in dst.parse_datagram(&dg).into_iter().flatten() {
                let _ = dst.apply_message(t, item, samp);
            }
        }
    };
    sd_p.tick(now, &mut samp).unwrap();
    pump(&mut sd_p, &mut sd_c, prov_addr, now, &mut samp);
    assert!(sd_c.remote_service(now, skey).is_some());

    let mut wraps_15_to_0 = 0usize;
    let mut prev_counter = None;
    let mut prev_gen = SdSubscriptionGeneration(0);
    let mut stale_wire_acks_replayed = 0usize;
    let mut ledger = ConsumerGroupLedger::new(
        RemoteInterestPeriod(1),
        SubscriptionPeriod(1),
        false,
        32 * 1024,
    );
    let members = vec![EventMemberSpec {
        id: 0x8001,
        transport: ProviderTransport::Udp,
        groups: BTreeSet::from([1]),
        is_field_notifier: false,
    }];
    let mut demand_seq = 0u64;
    for cycle in 0u32..34 {
        let counter = (cycle & 0x0f) as u8;
        if prev_counter == Some(15) && counter == 0 {
            wraps_15_to_0 += 1;
        }
        prev_counter = Some(counter);

        // On BOTH wrapped counter==0 cycles (cycle 16 and cycle 32), capture an authentic real
        // wire SubscribeEventgroupAck from an immediately superseded generation (same counter=0!),
        // hold it in transit while sd_c unsubscribes and starts a fresh replacement generation
        // (also counter=0), then deliver that real delayed wire ACK BEFORE the replacement
        // Subscribe completes wire send — proving no premature activation occurs across wraps!
        let mut delayed_real_wire_acks: Vec<Vec<u8>> = Vec::new();
        if cycle > 0 && counter == 0 {
            let old_gen = sd_c
                .subscribe(
                    now,
                    skey,
                    1,
                    counter,
                    10,
                    vec![OptionValue::ipv4([10, 70, 0, 2], 32000, false, false)],
                    false,
                    &mut samp,
                )
                .unwrap();
            assert!(old_gen > prev_gen);
            prev_gen = old_gen;
            sd_c.tick(now, &mut samp).unwrap();
            pump(&mut sd_c, &mut sd_p, cons_addr, now, &mut samp);
            sd_p.tick(now, &mut samp).unwrap();
            while let Some(att) = sd_p.prepare_transmit(now).unwrap() {
                sd_p.complete_transmit(att.id, TransmitOutcome::Sent, now)
                    .unwrap();
                delayed_real_wire_acks.push(att.bytes);
            }
            assert!(
                !delayed_real_wire_acks.is_empty(),
                "provider must emit real wire SubscribeEventgroupAck on wrapped cycle={cycle}"
            );
            sd_c.unsubscribe(now, skey, 1).unwrap();
            pump(&mut sd_c, &mut sd_p, cons_addr, now, &mut samp);
            while sd_c.next_event().is_some() {}
        }

        let sd_gen = sd_c
            .subscribe(
                now,
                skey,
                1,
                counter,
                10,
                vec![OptionValue::ipv4([10, 70, 0, 2], 32000, false, false)],
                false,
                &mut samp,
            )
            .unwrap();
        assert!(
            sd_gen > prev_gen,
            "local SdSubscriptionGeneration must stay strictly monotonic across 4-bit counter wrap"
        );
        let stale_gen = prev_gen;
        prev_gen = sd_gen;

        demand_seq += 1;
        let mut ca = Vec::new();
        ledger.bind_dynamic_group(
            1,
            someipx_protocol::id::EventgroupDemandPeriod(demand_seq),
            sd_gen,
            sd_c.subscription_attempt_state(skey, 1, sd_gen),
            &mut ca,
        );
        // Stale Closed/Active from retired local generation MUST be ignored by ConsumerGroupLedger!
        if stale_gen.raw() > 0 {
            assert!(!ledger.on_sd_subscription_state(
                &members,
                1,
                stale_gen,
                SdSubscriptionAttempt(1),
                SdSubState::Closed,
                &BTreeSet::from([HandleId(1)]),
                &mut ca,
            ));
        }

        // Deliver the authentic delayed wire SubscribeEventgroupAck from the superseded generation
        // (same wrapped counter=0, monotonic real provider session ID!) BEFORE sd_gen transmits!
        for old_ack in delayed_real_wire_acks {
            let dg = SdDatagram {
                bytes: old_ack,
                source: prov_addr,
                destination: cons_addr.ip(),
                interface: 0,
            };
            for item in sd_c.parse_datagram(&dg).into_iter().flatten() {
                let _ = sd_c.apply_message(now, item, &mut samp);
            }
            stale_wire_acks_replayed += 1;
        }
        while let Some(ev) = sd_c.next_event() {
            assert!(
                !matches!(
                    ev,
                    SdEvent::Subscription {
                        group: 1,
                        generation,
                        state: SdSubState::Active,
                        ..
                    } if generation == sd_gen
                ),
                "delayed real wire ACK from superseded generation must NOT confirm wrapped cycle={cycle} gen={sd_gen:?}"
            );
        }

        sd_c.tick(now, &mut samp).unwrap();
        pump(&mut sd_c, &mut sd_p, cons_addr, now, &mut samp);
        sd_p.tick(now, &mut samp).unwrap();
        pump(&mut sd_p, &mut sd_c, prov_addr, now, &mut samp);
        let mut saw_active = false;
        while let Some(ev) = sd_c.next_event() {
            if let SdEvent::Subscription {
                group: 1,
                generation,
                state: SdSubState::Active,
                ..
            } = ev
                && generation == sd_gen
            {
                saw_active = true;
            }
        }
        assert!(
            saw_active,
            "cycle={cycle} counter={counter} must reach Active"
        );
        sd_c.unsubscribe(now, skey, 1).unwrap();
        pump(&mut sd_c, &mut sd_p, cons_addr, now, &mut samp);
        now = now.saturating_add(MonoDuration::from_micros(10_000));
    }
    assert_eq!(
        wraps_15_to_0, 2,
        "must exercise at least two 15 -> 0 4-bit counter wraparounds"
    );
    assert!(
        stale_wire_acks_replayed >= 2,
        "must deliver real wire delayed SubscribeEventgroupAck across both 15->0 wraps"
    );

    // Part C: Field Setter CommitAndNotify vs CommitSilent (cooperative Offer gap) vs DoNotCommit.
    let mut freg = ServiceRegistry::new(16);
    let contract = DeclaredServiceContract {
        minor: 0,
        required_methods: BTreeSet::from([1]),
        required_fields: BTreeSet::from([FieldSpec {
            getter: Some(0x10),
            setter: Some(0x11),
            notifier: Some(0x8003),
        }]),
        has_ordinary_events: false,
        has_any_events: true,
    };
    freg.ensure_session(
        SessionId(1),
        SessionRole::Local,
        BTreeMap::from([(dom.clone(), contract.clone())]),
        BTreeMap::new(),
    );
    freg.ensure_session(
        SessionId(2),
        SessionRole::Local,
        BTreeMap::from([(dom.clone(), contract)]),
        BTreeMap::new(),
    );
    let mut rem = Vec::new();
    freg.register_provide(
        HandleId(1),
        SessionId(1),
        dom.clone(),
        &empty,
        &empty,
        &mut rem,
        &mut actions,
    )
    .unwrap();
    freg.register(
        HandleId(2),
        SessionId(1),
        RegistrationKind::Method {
            service: dom.clone(),
            method: 1,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    freg.register_provide(
        HandleId(3),
        SessionId(2),
        dom.clone(),
        &empty,
        &empty,
        &mut rem,
        &mut actions,
    )
    .unwrap();
    freg.register(
        HandleId(4),
        SessionId(2),
        RegistrationKind::Field {
            service: dom.clone(),
            field_id: 1,
            spec: FieldSpec {
                getter: Some(0x10),
                setter: Some(0x11),
                notifier: Some(0x8003),
            },
            initialized: true,
            has_e2e: false,
            active_setter: None,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert!(freg.local_available(&dom));

    // 1. Complete offer -> CommitAndNotify.
    let _ = freg
        .resolve_method_target(&dom, 0x11, false, false, 101)
        .unwrap();
    assert!(matches!(
        freg.complete_field_setter(HandleId(4), 101, SessionId(2), return_code::OK, false),
        FieldSetterCommit::CommitAndNotify { .. }
    ));

    // 2. Cooperative partner P1 withdraws method 1 -> Offer temporarily lost while Field reg alive -> CommitSilent!
    let _ = freg
        .resolve_method_target(&dom, 0x11, false, false, 102)
        .unwrap();
    freg.release(SessionId(1), HandleId(2), &empty, &empty, &mut actions)
        .unwrap();
    assert!(!freg.local_available(&dom));
    assert_eq!(
        freg.complete_field_setter(HandleId(4), 102, SessionId(2), return_code::OK, false),
        FieldSetterCommit::CommitSilent
    );

    // 3. Restore P1, start setter 103, then unregister & re-register Field -> stale setter MUST DoNotCommit!
    freg.register(
        HandleId(5),
        SessionId(1),
        RegistrationKind::Method {
            service: dom.clone(),
            method: 1,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let _ = freg
        .resolve_method_target(&dom, 0x11, false, false, 103)
        .unwrap();
    freg.release(SessionId(2), HandleId(4), &empty, &empty, &mut actions)
        .unwrap();
    assert_eq!(
        freg.complete_field_setter(HandleId(4), 103, SessionId(2), return_code::OK, false),
        FieldSetterCommit::DoNotCommit
    );
}

#[test]
fn tp_boundaries_dtls_budget_timeouts_supersede_slice_lifetime_and_tcp_framing() {
    let mut oracle = IndependentOracle::new();

    // 1. Plain UDP boundaries: 1399, 1400 (single datagram), 1401 (2 TP segments: 1392 + 9),
    //    and 4200B (4 segments: 1392 + 1392 + 1392 + 24), plus DTLS tightened budget (1360).
    let plain_cfg = TpConfig {
        datagram_budget: 1416,
    };
    let dtls_cfg = TpConfig {
        datagram_budget: 1360,
    };
    for (len, expect_tp, expect_nonfinal) in [
        (1399usize, false, 0usize),
        (1400, false, 0),
        (1401, true, 1392),
        (4200, true, 1392),
    ] {
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let msg = Message {
            service_id: 0x1234,
            method_id: 1,
            client_id: 0x42,
            session_id: 7,
            interface_version: 1,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: Bytes::from(payload.clone()),
        };
        let parts: Vec<_> = segment_parts(&msg, &plain_cfg).unwrap().collect();
        if !expect_tp {
            assert_eq!(parts.len(), 1);
            assert_eq!(parts[0].header().len(), 16);
        } else {
            assert!(parts.len() >= 2);
            for nonfinal in &parts[..parts.len() - 1] {
                assert_eq!(nonfinal.payload.len(), expect_nonfinal);
                assert_eq!(nonfinal.header().len(), 20);
            }
        }
    }
    // DTLS tightened plaintext budget: 1360 - 16 = 1344 direct cap, non-final = (1360 - 20)/16*16 = 1328!
    let dtls_msg = Message {
        service_id: 0x1234,
        method_id: 1,
        client_id: 0x42,
        session_id: 8,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: return_code::OK,
        payload: Bytes::from(vec![0x5a; 3000]),
    };
    let dtls_parts: Vec<_> = segment_parts(&dtls_msg, &dtls_cfg).unwrap().collect();
    assert_eq!(dtls_parts.len(), 3);
    assert_eq!(dtls_parts[0].payload.len(), 1328);
    assert_eq!(dtls_parts[1].payload.len(), 1328);
    assert_eq!(dtls_parts[2].payload.len(), 344);

    // 2. Ascending, descending, out-of-order, duplicate, overlap (last-arrival-wins),
    //    session supersede, cross-peer isolation, two non-zero timeouts (-1/==/+1),
    //    and ByteBudget slice lifetime tracking!
    let budget = ByteBudget::new(16 * 1024);
    let mut reasm_short = Reassembler::<u64>::with_budget(budget.clone(), 4, 50);
    let mut reasm_long = Reassembler::<u64>::new(16 * 1024, 4, 200);

    // Timeout boundaries for 50ms & 200ms: t-1 keeps entry, t==timeout expires it!
    let big_payload: Vec<u8> = (0..3000).map(|i| (i % 239) as u8).collect();
    let big_msg = Message {
        service_id: 0x1234,
        method_id: 1,
        client_id: 0x42,
        session_id: 9,
        interface_version: 1,
        message_type: message_type::RESPONSE,
        return_code: return_code::OK,
        payload: Bytes::from(big_payload.clone()),
    };
    let segs: Vec<Vec<u8>> = segment_parts(&big_msg, &plain_cfg)
        .unwrap()
        .map(|s| s.encode())
        .collect();
    assert_eq!(segs.len(), 3);

    // Feed only seg 0 at t=100ms into both reassemblers.
    let m0 = someipx_wire::decode_datagram(&segs[0], 4096, Default::default())
        .pop()
        .unwrap()
        .unwrap();
    assert!(reasm_short.push(1, m0.clone(), 100).unwrap().is_none());
    assert!(reasm_long.push(1, m0, 100).unwrap().is_none());
    reasm_short.expire(149);
    assert_eq!(
        reasm_short.usage().0,
        1,
        "50ms timeout at +49ms must retain assembly"
    );
    reasm_short.expire(150);
    assert_eq!(
        reasm_short.usage().0,
        0,
        "50ms timeout at +50ms (==) must expire"
    );
    assert_eq!(budget.used(), 0);
    reasm_long.expire(299);
    assert_eq!(
        reasm_long.usage().0,
        1,
        "200ms timeout at +199ms must retain assembly"
    );
    reasm_long.expire(300);
    assert_eq!(
        reasm_long.usage().0,
        0,
        "200ms timeout at +200ms (==) must expire"
    );

    // Descending arrival via `push_borrowed`, verified by IndependentOracle + slice lifetime +
    // actual routing into `OutboundAssociationCore`!
    let tp_key = OracleTpKey {
        dest: NodeId::EcuB,
        dest_port: 33001,
        source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)), 31501),
        service_id: 0x1234,
        method_id: 1,
        client_id: 0x42,
        interface_version: 1,
        base_type: message_type::RESPONSE,
    };
    oracle.register_tp_original(tp_key, 9, big_payload.clone());
    let mut assembled = None;
    for raw in segs.iter().rev() {
        let (hdr, body) = Message::decode_borrowed(raw, 4096, Default::default()).unwrap();
        let h = u32::from_be_bytes(body[..4].try_into().unwrap());
        let off = (h & !15) as usize;
        let more = (h & 1) != 0;
        let out = reasm_short.push_borrowed(1, hdr, body, 500).unwrap();
        oracle
            .observe_tp_segment(
                1,
                MonoTime::from_millis(500).unwrap(),
                tp_key,
                9,
                off,
                &body[4..],
                more,
                50,
                out.as_ref().map(|m| m.payload.as_ref()),
            )
            .unwrap();
        if out.is_some() {
            assembled = out;
        }
    }
    let delivered = assembled.expect("descending 3-segment TP must complete");
    assert_eq!(delivered.payload.as_ref(), big_payload.as_slice());
    // ByteBudget MUST remain charged while a 1-byte slice is held, then hit 0 when last slice drops!
    let tiny_slice = delivered.payload.slice(..1);
    assert_eq!(reasm_short.usage().0, 0);
    assert_eq!(budget.used(), big_payload.len());

    // Route reassembled TP response into real `OutboundAssociationCore` call correlation!
    let mut assoc = OutboundAssociationCore::new(9, 16, 4);
    let (pkey, job_id) = assoc.allocate_request_ids(0x1234, 1, 0x42, None).unwrap();
    assert_eq!(pkey.session_id, 9);
    assoc.insert_pending(
        pkey,
        job_id,
        1,
        false,
        FineMonoTime::from_nanos(900_000_000),
        None,
    );
    assert!(assoc.mark_send_completed(pkey, job_id, FineMonoTime::from_nanos(400_000_000)));
    let dec = assoc.on_response(
        &OutboundWireHeader {
            service_id: delivered.service_id,
            method_id: delivered.method_id,
            client_id: delivered.client_id,
            session_id: delivered.session_id,
            interface_version: delivered.interface_version,
            message_type: delivered.message_type,
            return_code: delivered.return_code,
        },
        FineMonoTime::from_nanos(500_000_000),
        FineMonoTime::from_nanos(500_000_000),
    );
    assert!(matches!(dec, OutboundResponseDecision::Complete { .. }));
    drop(delivered);
    assert_eq!(
        budget.used(),
        big_payload.len(),
        "slice still pins ByteBudget"
    );
    drop(tiny_slice);
    assert_eq!(
        budget.used(),
        0,
        "dropping final slice releases ByteBudget to 0"
    );

    // Same-key Session supersede + cross-peer isolation: peer 1 session 10 superseded by session 11
    // while peer 2 session 10 completes undisturbed!
    let mut m_p1_s10 = big_msg.clone();
    m_p1_s10.session_id = 10;
    let mut m_p1_s11 = big_msg.clone();
    m_p1_s11.session_id = 11;
    let s10_parts: Vec<_> = segment_parts(&m_p1_s10, &plain_cfg)
        .unwrap()
        .map(|s| Message::decode_owned(s.encode().into(), 4096, Default::default()).unwrap())
        .collect();
    let s11_parts: Vec<_> = segment_parts(&m_p1_s11, &plain_cfg)
        .unwrap()
        .map(|s| Message::decode_owned(s.encode().into(), 4096, Default::default()).unwrap())
        .collect();
    assert!(
        reasm_short
            .push(1, s10_parts[0].clone(), 600)
            .unwrap()
            .is_none()
    );
    assert!(
        reasm_short
            .push(2, s10_parts[0].clone(), 600)
            .unwrap()
            .is_none()
    );
    // Peer 1 receives session 11 -> supersedes peer 1's incomplete session 10!
    assert!(
        reasm_short
            .push(1, s11_parts[0].clone(), 601)
            .unwrap()
            .is_none()
    );
    assert!(
        reasm_short
            .push(1, s11_parts[1].clone(), 601)
            .unwrap()
            .is_none()
    );
    let done_p1 = reasm_short
        .push(1, s11_parts[2].clone(), 601)
        .unwrap()
        .unwrap();
    assert_eq!(done_p1.session_id, 11);
    drop(done_p1);
    // Peer 2's session 10 was isolated and completes cleanly!
    assert!(
        reasm_short
            .push(2, s10_parts[1].clone(), 602)
            .unwrap()
            .is_none()
    );
    let done_p2 = reasm_short
        .push(2, s10_parts[2].clone(), 602)
        .unwrap()
        .unwrap();
    assert_eq!(done_p2.session_id, 10);
    drop(done_p2);
    assert_eq!(reasm_short.usage(), (0, 0));

    // 3. TcpDecoder framing: split headers (1B, 7B, 15B), split body, multi-frame push, half-frame EOF!
    let f1 = Message {
        service_id: 0x1234,
        method_id: 2,
        client_id: 1,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::REQUEST,
        return_code: return_code::OK,
        payload: Bytes::from(vec![0x11; 40]),
    };
    let f2 = Message {
        session_id: 2,
        payload: Bytes::from(vec![0x22; 60]),
        ..f1.clone()
    };
    let mut combined = f1.encode().unwrap();
    combined.extend_from_slice(&f2.encode().unwrap());
    for split in [1usize, 7, 15, 16, 25, combined.len()] {
        let mut dec = TcpDecoder::new(4096, Default::default());
        let mut got = Vec::new();
        for chunk in combined.chunks(split) {
            got.extend(dec.push(chunk).unwrap());
        }
        assert_eq!(got, vec![f1.clone(), f2.clone()]);
        dec.finish().unwrap();
    }
    // Half-frame EOF fails `finish()` and never leaks into a fresh connection decoder.
    let mut half_dec = TcpDecoder::new(4096, Default::default());
    assert!(half_dec.push(&combined[..20]).unwrap().is_empty());
    assert!(half_dec.finish().is_err());
    let mut fresh_dec = TcpDecoder::new(4096, Default::default());
    assert_eq!(fresh_dec.push(&f2.encode().unwrap()).unwrap(), vec![f2]);
}

#[test]
fn independent_oracle_negative_self_tests_detect_all_defect_classes() {
    let mut o = IndependentOracle::new();
    let t = MonoTime::from_micros(5_000);

    // 1. Unauthorized notification recipient & missing exact recipient detected.
    o.record_subscribe(1, ConsumerSlot::RemoteC1, &[EventKind::EvA]);
    let err = o
        .check_notification_delivery(
            1,
            t,
            NodeId::EcuB,
            EventKind::EvA,
            1,
            false,
            &BTreeSet::from([99]),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "notification_recipient_authorization");
    let err = o
        .check_notification_delivery(
            1,
            t,
            NodeId::EcuB,
            EventKind::EvA,
            1,
            true,
            &BTreeSet::new(),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "notification_exact_recipients");

    // 2. Stale pre-restart notification detected AFTER ECU-B observes reboot.
    o.on_ecu_b_observed_reboot(2);
    let err = o
        .check_notification_delivery(
            2,
            t,
            NodeId::EcuB,
            EventKind::EvA,
            1,
            false,
            &BTreeSet::from([1]),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "stale_pre_restart_notification_blocked");

    // 3. Cross-domain leakage & Field cached-value corruption detected.
    let err = o
        .check_notification_delivery(
            3,
            t,
            NodeId::EcuC,
            EventKind::EvA,
            2,
            true,
            &BTreeSet::from([1]),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "cross_domain_isolation");
    o.record_field_initial(0x55);
    assert_eq!(
        o.check_field_value(3, t, "getter", Some(!0x55u8))
            .unwrap_err()
            .property,
        "field_cached_value_exact_match"
    );

    // 4. Duplicate & missing call termination, late success at deadline, early reply,
    // return_code mismatch, FF premature completion, and FF reply.
    let dl = MonoTime::from_micros(10_000);
    o.record_call_admitted(4, t, 10, false, dl, Some(0), Some(vec![1, 2]))
        .unwrap();
    o.record_call_written(10, FineMonoTime::from_nanos(5_000_500));
    let err = o
        .check_call_terminal(
            5,
            t,
            10,
            OracleCallOutcome::ResponseOk,
            Some(FineMonoTime::from_nanos(5_000_499)),
            Some(&[1, 2]),
        )
        .unwrap_err();
    assert_eq!(err.property, "call_send_before_receive");

    let err = o
        .check_call_terminal(
            5,
            t,
            10,
            OracleCallOutcome::ResponseError(1),
            Some(FineMonoTime::from_nanos(5_000_500)),
            None,
        )
        .unwrap_err();
    assert_eq!(err.property, "call_return_code_exact_match");

    let err = o
        .check_call_terminal(
            6,
            dl,
            10,
            OracleCallOutcome::ResponseOk,
            None,
            Some(&[1, 2]),
        )
        .unwrap_err();
    assert_eq!(err.property, "call_deadline_boundary");

    o.check_call_terminal(
        7,
        t,
        10,
        OracleCallOutcome::ResponseOk,
        Some(FineMonoTime::from_nanos(5_000_500)),
        Some(&[1, 2]),
    )
    .unwrap();
    let err = o
        .check_call_terminal(8, t, 10, OracleCallOutcome::Timeout, None, None)
        .unwrap_err();
    assert_eq!(err.property, "call_single_terminal");

    o.record_call_admitted(9, t, 11, true, dl, None, None)
        .unwrap();
    let err = o
        .check_call_terminal(10, t, 11, OracleCallOutcome::FfSent, None, None)
        .unwrap_err();
    assert_eq!(err.property, "ff_send_before_completion");
    let err = o
        .check_call_terminal(10, t, 11, OracleCallOutcome::ResponseOk, None, None)
        .unwrap_err();
    assert_eq!(err.property, "ff_no_business_response");
    assert_eq!(
        o.check_all_calls_terminated(11, t).unwrap_err().property,
        "call_no_missing_termination"
    );

    // 5. Corrupted / premature TP reassembly detected.
    let tp_key = OracleTpKey {
        dest: NodeId::EcuB,
        dest_port: 33001,
        source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)), 31501),
        service_id: 0x1234,
        method_id: 1,
        client_id: 1,
        interface_version: 1,
        base_type: message_type::RESPONSE,
    };
    let err = o
        .observe_tp_segment(12, t, tp_key, 1, 0, &[0u8; 16], true, 100, Some(&[0u8; 16]))
        .unwrap_err();
    assert_eq!(err.property, "tp_no_premature_delivery");

    // 6. Resource leak & double release detected.
    o.acquire_resource("call_b", "op=99", 1);
    o.record_call_written(11, FineMonoTime::from_nanos(5_000_600));
    o.check_call_terminal(13, t, 11, OracleCallOutcome::FfSent, None, None)
        .unwrap();
    assert_eq!(
        o.check_quiescent_baseline(14, t, &[]).unwrap_err().property,
        "resource_zero_baseline"
    );
    o.release_resource(15, t, "call_b", "op=99", 1).unwrap();
    assert_eq!(
        o.release_resource(16, t, "call_b", "op=99", 1)
            .unwrap_err()
            .property,
        "resource_no_double_release"
    );
    assert_eq!(
        o.check_quiescent_baseline(17, t, &[("tp_bytes", 16)])
            .unwrap_err()
            .property,
        "resource_container_baseline"
    );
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

fn run_timeline(steps: &str) -> someipx_sim::world::WorldReport {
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
fn retired_endpoint_cannot_complete_old_or_reused_calls() {
    let tp = run_timeline("step id=1 start_providers with_p2=true
step id=2 advance_us 30000
step id=3 call op=1 consumer=c1 transport=udp ff=false len=3200 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=4 advance_us 2000
step id=5 restart node=ecu-a
step id=6 start_providers with_p2=true
step id=7 advance_us 50000");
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
            let rep=run_timeline(&format!("step id=1 start_providers with_p2=true
step id=2 advance_us {offset}
step id=3 call op=1 consumer=c1 transport={transport} ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=4 restart node=ecu-b
step id=5 advance_us 1700
step id=6 call op=2 consumer=c1 transport={transport} ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=7 advance_us 120000"));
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
        let rep=run_timeline(&format!("fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_would_block
step id=1 start_providers with_p2=true
step id=2 advance_us 30000
step id=3 call op=1 consumer=c1 transport=tcp ff=true len=64 timeout_ms={deadline} direct=false rc=0 fine_shift=0
{cancel}
step id=5 advance_us 20000
step id=6 call op=2 consumer=c1 transport=tcp ff=true len=68 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=7 advance_us 20000"));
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
    let rep=run_timeline("fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_half_eof
step id=1 start_providers with_p2=true
step id=2 advance_us 30000
step id=3 call op=1 consumer=c1 transport=tcp ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=4 advance_us 5000
step id=5 call op=2 consumer=c1 transport=tcp ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=6 advance_us 110000");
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
fn mixed_direct_grants_route_separately_and_close_to_new_work() {
    let rep = run_timeline(
        "step id=1 start_direct_provider mode=mixed
step id=2 call_direct op=1 ff=true len=64 timeout_ms=500 rc=0
step id=3 call_direct op=2 ff=false len=64 timeout_ms=500 rc=0
step id=4 direct_control hard=false
step id=5 call_direct op=3 ff=true len=64 timeout_ms=500 rc=0
step id=6 call_direct op=4 ff=false len=64 timeout_ms=500 rc=0
step id=7 advance_us 20000",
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
    assert_ne!(generation("direct_ff_sent"), generation("direct_rr_submit"));
    assert_eq!(rep.call_outcomes[&1], OracleCallOutcome::FfSent);
    assert_eq!(rep.call_outcomes[&2], OracleCallOutcome::ResponseOk);
    assert_eq!(rep.call_outcomes[&3], OracleCallOutcome::Rejected);
    assert_eq!(rep.call_outcomes[&4], OracleCallOutcome::Rejected);
}

#[test]
fn one_retirement_per_peer_restart_then_backpressure() {
    use std::fmt::Write;
    let mut steps =
        String::from("step id=1 start_providers with_p2=true\nstep id=2 advance_us 30000\n");
    for i in 0..33 {
        let id = 3 + i * 3;
        writeln!(steps,"step id={id} restart node=ecu-a\nstep id={} start_providers with_p2=true\nstep id={} advance_us 10000",id+1,id+2).unwrap();
    }
    steps.push_str("step id=102 call op=1 consumer=c1 transport=udp ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0\nstep id=103 advance_us 110000");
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
fn field_sample_keeps_publication_value_across_later_commit() {
    // The initial value is in flight when the next Setter commits.
    let scenario = SimScenario::generate(0xf0a28850093a6766, 512, TieOrder::Seeded(91));
    let rep = IntegratedWorld::new(scenario)
        .unwrap()
        .run_to_completion()
        .unwrap();
    assert!(
        rep.trace
            .entries()
            .iter()
            .any(|e| e.action == "network_notification"
                && e.identity.contains("fieldN")
                && e.time == MonoTime::from_micros(622500))
    );
}

#[test]
fn simultaneous_deadlines_release_wait_budget_for_next_call() {
    use std::fmt::Write;
    let mut steps = String::from(
        "fault id=1 target=tcp_frame occ=1 max_hits=1 kind=tcp_would_block\nstep id=1 start_providers with_p2=true\nstep id=2 advance_us 30000\n",
    );
    for op in 1..=17 {
        writeln!(steps,"step id={} call op={op} consumer=c1 transport=tcp ff=false len=64 timeout_ms=1 direct=false rc=0 fine_shift=0",op+2).unwrap();
    }
    steps.push_str("step id=20 advance_us 20000
step id=21 call op=18 consumer=c1 transport=tcp ff=false len=64 timeout_ms=100 direct=false rc=0 fine_shift=0
step id=22 advance_us 5000");
    let rep = run_timeline(&steps);
    for op in 1..=16 {
        assert_eq!(rep.call_outcomes[&op], OracleCallOutcome::Timeout);
    }
    assert_eq!(rep.call_outcomes[&17], OracleCallOutcome::Rejected);
    assert_eq!(rep.call_outcomes[&18], OracleCallOutcome::ResponseOk);
}
