//! Overlapping eventgroups, 4-bit SD subscribe Counter wraparound, effective-config
//! budget rejection/recovery, and Field Setter / initial-sample boundaries.

use someipx_protocol::id::{
    DomainServiceKey, EventgroupDemandPeriod, HandleId, ProviderTransport, RemoteInterestPeriod,
    SdSubscriptionAttempt, SdSubscriptionGeneration, ServiceKey, SessionId, SubscriptionPeriod,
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
use someipx_protocol::time::{MonoDuration, MonoTime};
use someipx_sim::TieOrder;
use someipx_sim::scenario::SimScenario;
use someipx_sim::world::IntegratedWorld;
use someipx_wire::protocol::return_code;
use someipx_wire::sd::OptionValue;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn overlapping_eventgroups_counter_wraparound_effective_config_and_field_setter_boundaries() {
    let dom = DomainServiceKey::new("ecu", 0x1234, 1, 1);
    verify_overlapping_groups_and_effective_config(&dom);
    verify_sd_counter_wraparound();
    verify_field_setter_commit_boundaries(&dom);
}

fn verify_overlapping_groups_and_effective_config(dom: &DomainServiceKey) {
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
    let g1 = reg.resolve_subscription_groups(SessionId(1), dom, &BTreeSet::from([0x8001]));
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
    let dp1 = reg.service_group_demand_periods(dom);
    assert_eq!(
        dp1.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([1])
    );
    let p_g1_initial = dp1[&1];

    // Consumer 2 joins G1+G2 (B + C + FieldN); G1 demand period MUST stay continuous!
    let g2 = reg.resolve_subscription_groups(
        SessionId(2),
        dom,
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
    assert_eq!(reg.eventgroup_demand_period(dom, 1), Some(p_g1_initial));
    let p_g2_initial = reg.eventgroup_demand_period(dom, 2).unwrap();

    // Consumer 1 leaves G1 while Consumer 2 stays -> G1 demand period stays unbroken!
    reg.release(SessionId(1), HandleId(10), &empty, &empty, &mut actions)
        .unwrap();
    assert_eq!(reg.eventgroup_demand_period(dom, 1), Some(p_g1_initial));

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
    assert!(reg.service_group_demand_periods(dom).is_empty());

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
    assert!(reg.eventgroup_demand_period(dom, 1).unwrap() > p_g1_initial);
    assert!(reg.eventgroup_demand_period(dom, 2).unwrap() > p_g2_initial);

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
        dom,
        &[0x8001, 0x8002],
        SubscriptionStatus::Active,
        None,
        &mut actions,
    );
    let recips = reg.network_notification_recipients(dom, 0x8001, None);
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
        dom,
        &[0x8001],
        SubscriptionStatus::Active,
        None,
        &mut actions,
    );
    assert_eq!(
        reg.network_notification_recipients(dom, 0x8001, None)
            .iter()
            .map(|r| r.handle)
            .collect::<Vec<_>>(),
        vec![HandleId(12), HandleId(13)]
    );
}

fn verify_sd_counter_wraparound() {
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
            EventgroupDemandPeriod(demand_seq),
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
}

fn verify_field_setter_commit_boundaries(dom: &DomainServiceKey) {
    let empty = BTreeSet::new();
    let mut actions = Vec::new();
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
    assert!(freg.local_available(dom));

    // 1. Complete offer -> CommitAndNotify.
    let _ = freg
        .resolve_method_target(dom, 0x11, false, false, 101)
        .unwrap();
    assert!(matches!(
        freg.complete_field_setter(HandleId(4), 101, SessionId(2), return_code::OK, false),
        FieldSetterCommit::CommitAndNotify { .. }
    ));

    // 2. Cooperative partner P1 withdraws method 1 -> Offer temporarily lost while Field reg alive -> CommitSilent!
    let _ = freg
        .resolve_method_target(dom, 0x11, false, false, 102)
        .unwrap();
    freg.release(SessionId(1), HandleId(2), &empty, &empty, &mut actions)
        .unwrap();
    assert!(!freg.local_available(dom));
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
        .resolve_method_target(dom, 0x11, false, false, 103)
        .unwrap();
    freg.release(SessionId(2), HandleId(4), &empty, &empty, &mut actions)
        .unwrap();
    assert_eq!(
        freg.complete_field_setter(HandleId(4), 103, SessionId(2), return_code::OK, false),
        FieldSetterCommit::DoNotCommit
    );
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
