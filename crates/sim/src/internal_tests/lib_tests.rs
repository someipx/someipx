use super::*;
use std::process::Command;

fn run_deterministic_micro_scenario(seed: u64, tie_order: TieOrder) -> TraceLog {
    let mut clock = VirtualClock::new();
    let mut queue = EventQueue::new(tie_order);
    let mut rng = Prng::new(seed);
    let mut tracker: CompletionTracker<&'static str> = CompletionTracker::new();
    let mut trace = TraceLog::new();
    let mut step = 0usize;

    // Schedule events with microsecond spacing and simultaneous timestamps.
    let t_base = MonoTime::from_micros(1_000);
    clock.advance_to(t_base);
    let d_1us = MonoDuration::from_micros(1);
    let d_50us = MonoDuration::from_micros(50);

    let id_before = queue.schedule(t_base.checked_add(d_1us).unwrap(), ("op", 1u64, "before"));
    let id_sim_a = queue.schedule(t_base.checked_add(d_50us).unwrap(), ("op", 2u64, "sim-a"));
    let id_sim_b = queue.schedule(t_base.checked_add(d_50us).unwrap(), ("op", 3u64, "sim-b"));
    let id_sim_c = queue.schedule(t_base.checked_add(d_50us).unwrap(), ("op", 4u64, "sim-c"));
    let id_cancel = queue.schedule(
        t_base.checked_add(MonoDuration::from_micros(75)).unwrap(),
        ("op", 5u64, "cancelled"),
    );

    for op in 1..=5 {
        assert!(tracker.register(op));
    }
    assert!(queue.cancel(id_cancel));
    assert!(tracker.cancel(5));
    assert!(!queue.cancel(id_cancel));

    // Verify overflow protection on schedule_after.
    assert_eq!(
        queue.schedule_after(MonoTime::MAX, d_1us, ("op", 99, "overflow")),
        None
    );

    // Just before deadline: nothing due at t_base.
    assert!(queue.pop_due(clock.now()).is_none());

    // Exact deadline (1us later): id_before fires.
    clock.advance(d_1us);
    let ev = queue.pop_due(clock.now()).expect("exact deadline due");
    assert_eq!(ev.id, id_before);
    assert_eq!(
        tracker.complete(ev.payload.1, "ok"),
        CompletionStatus::Committed
    );
    // Duplicate completion ignored.
    assert_eq!(
        tracker.complete(ev.payload.1, "dup"),
        CompletionStatus::IgnoredDuplicate
    );
    step += 1;
    trace.record(TraceEntry {
        step,
        node: "n0".into(),
        time: clock.now(),
        identity: format!("op={}", ev.payload.1),
        action: ev.payload.2.into(),
        outcome: "committed".into(),
        resources: BTreeMap::from([
            ("queued".into(), queue.len() as u64),
            ("in_flight".into(), tracker.in_flight_count() as u64),
            ("sample".into(), rng.range_inclusive_u64(10, 50)),
        ]),
    });

    // 1us before simultaneous deadline: still nothing due.
    clock.advance_to(MonoTime::from_micros(1_049));
    assert!(queue.pop_due(clock.now()).is_none());

    // Exact simultaneous deadline (1050us): drain all 3 in configured TieOrder.
    clock.advance(d_1us);
    assert_eq!(clock.now(), MonoTime::from_micros(1_050));
    let mut fired_ids = Vec::new();
    while let Some(ev) = queue.pop_due(clock.now()) {
        fired_ids.push(ev.id);
        let st = tracker.complete(ev.payload.1, "ok");
        assert_eq!(st, CompletionStatus::Committed);
        step += 1;
        trace.record(TraceEntry {
            step,
            node: "n0".into(),
            time: clock.now(),
            identity: format!("op={}", ev.payload.1),
            action: ev.payload.2.into(),
            outcome: format!("{st:?}"),
            resources: BTreeMap::from([
                ("queued".into(), queue.len() as u64),
                ("in_flight".into(), tracker.in_flight_count() as u64),
                ("sample".into(), rng.range_inclusive_u64(10, 50)),
            ]),
        });
    }
    assert_eq!(fired_ids.len(), 3);
    match tie_order {
        TieOrder::Fifo => assert_eq!(fired_ids, vec![id_sim_a, id_sim_b, id_sim_c]),
        TieOrder::Lifo => assert_eq!(fired_ids, vec![id_sim_c, id_sim_b, id_sim_a]),
        TieOrder::Seeded(_) => {
            let set: BTreeSet<_> = fired_ids.into_iter().collect();
            assert_eq!(set, BTreeSet::from([id_sim_a, id_sim_b, id_sim_c]));
        }
    }

    // Late completion after cancellation arrives after deadline (1076us): ignored cleanly.
    clock.advance_to(MonoTime::from_micros(1_076));
    assert!(queue.pop_due(clock.now()).is_none());
    let late = tracker.complete(5, "late");
    assert_eq!(late, CompletionStatus::IgnoredCancelled);
    assert_eq!(tracker.outcome(5), None);
    assert_eq!(tracker.in_flight_count(), 0);
    step += 1;
    trace.record(TraceEntry {
        step,
        node: "n0".into(),
        time: clock.now(),
        identity: "op=5".into(),
        action: "late_completion".into(),
        outcome: format!("{late:?}"),
        resources: BTreeMap::from([
            ("queued".into(), queue.len() as u64),
            ("in_flight".into(), tracker.in_flight_count() as u64),
        ]),
    });

    trace
}

#[test]
fn simultaneous_event_tie_orders_and_explicit_permutation() {
    let fifo = run_deterministic_micro_scenario(0x1234, TieOrder::Fifo);
    let lifo = run_deterministic_micro_scenario(0x1234, TieOrder::Lifo);
    let seeded = run_deterministic_micro_scenario(0x1234, TieOrder::Seeded(0xabcd));

    // Same seed + same tie order reproduces identical trace.
    fifo.assert_identical(
        &run_deterministic_micro_scenario(0x1234, TieOrder::Fifo),
        "fifo-repeat",
    );
    seeded.assert_identical(
        &run_deterministic_micro_scenario(0x1234, TieOrder::Seeded(0xabcd)),
        "seeded-repeat",
    );

    // Varying tie order explores different legal simultaneous event orders.
    assert_ne!(fifo.render_lines(), lifo.render_lines());

    // Explicit permutation at one timestamp reorders simultaneous events deterministically.
    let mut queue = EventQueue::new(TieOrder::Fifo);
    let at = MonoTime::from_micros(500);
    for v in 0..8u32 {
        queue.schedule(at, v);
    }
    let mut rng = Prng::new(0x55aa);
    queue.permute_simultaneous(at, &mut rng);
    let mut order = Vec::new();
    while let Some(ev) = queue.pop_due(at) {
        order.push(ev.payload);
    }
    assert_eq!(order.len(), 8);
    assert_ne!(order, vec![0, 1, 2, 3, 4, 5, 6, 7]);
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(sorted, vec![0, 1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn failure_replay_report_includes_seed_and_sequence() {
    let mut rec = ReplayRecorder::new(0xdead_beef, TieOrder::Lifo);
    rec.push(0, MonoTime::from_micros(10), "provide(svc=0x1234)");
    rec.push(1, MonoTime::from_micros(25), "advance(15us)");
    let msg = rec.format_failure("expected 1 packet");
    assert!(msg.contains("SOMEIPX_SIM_REPLAY_SEED=0x00000000deadbeef"));
    assert!(msg.contains("SOMEIPX_SIM_TIE_ORDER=lifo"));
    assert!(msg.contains("[0] t=10us provide(svc=0x1234)"));
    assert!(msg.contains("[1] t=25us advance(15us)"));
}

#[test]
fn cross_process_identical_replay_matches_step_by_step() {
    if let Ok(mode) = std::env::var("SOMEIPX_SIM_CHILD_REPLAY") {
        let seed = parse_seed(&mode).unwrap();
        let trace = run_deterministic_micro_scenario(seed, TieOrder::Seeded(0x7777));
        for line in trace.render_lines() {
            println!("TRACE_LINE:{line}");
        }
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let run_child = || {
        let out = Command::new(&exe)
            .args([
                "--exact",
                "tests::cross_process_identical_replay_matches_step_by_step",
                "--nocapture",
            ])
            .env("SOMEIPX_SIM_CHILD_REPLAY", "0x51a7_cafe")
            .output()
            .expect("spawn replay child");
        assert!(out.status.success(), "child failed: {:?}", out);
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("TRACE_LINE:").map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let first = run_child();
    let second = run_child();
    assert!(!first.is_empty());
    assert_eq!(first, second, "cross-process replay diverged");
}
