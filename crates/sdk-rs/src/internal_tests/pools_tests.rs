use super::*;

#[test]
fn default_pools_stay_compact_and_shutdown_joins_cleanly() {
    let pools = SdkPools::new(WorkerCounts::default(), None).unwrap();
    assert!((5..=7).contains(&pools.total_threads()));
    assert_eq!(pools.subscription_threads.worker_count(), 0);
    let (tx, rx) = std::sync::mpsc::channel();
    pools.io.handle().unwrap().spawn(async move {
        let _ = tx.send(());
    });
    rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    pools.shutdown();
    assert!(pools.io.handle().is_err());

    // Repeated start/stop works without leaking threads or global state.
    let custom = SdkPools::new(WorkerCounts::validate(1, 2, 2, 1).unwrap(), None).unwrap();
    assert_eq!(custom.total_threads(), 5);
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                barrier.wait();
                custom.start_subscriptions().unwrap();
            });
        }
    });
    assert_eq!(custom.subscription_threads.worker_count(), 1);
    assert_eq!(custom.total_threads(), 6);
    custom.shutdown();
    assert!(custom.start_subscriptions().is_err());
    assert_eq!(custom.subscription_threads.worker_count(), 0);
}

#[test]
fn thread_start_hook_fires_once_for_each_role_and_index() {
    let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
    let seen_hook = seen.clone();
    let hook: ThreadStartHook = std::sync::Arc::new(move |info| {
        seen_hook.lock().push((info.role, info.index));
    });
    let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), Some(hook)).unwrap();
    pools.start_subscriptions().unwrap();
    pools.shutdown();
    let mut got = seen.lock().clone();
    got.sort_by_key(|(role, idx)| (*role as u32, *idx));
    assert_eq!(
        got,
        vec![
            (SdkThreadRole::Io, 0),
            (SdkThreadRole::Control, 0),
            (SdkThreadRole::Business, 0),
            (SdkThreadRole::Subscription, 0),
        ]
    );
}

#[test]
fn shutdown_cannot_miss_a_concurrent_first_subscription() {
    let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 2).unwrap(), None).unwrap();
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            start.wait();
            pools.start_subscriptions()
        });
        start.wait();
        pools.shutdown_io_and_signal_callbacks();
        match first.join().unwrap() {
            Ok(()) => assert_eq!(
                pools.subscription_threads.worker_count(),
                DEFAULT_SUBSCRIPTION_WORKERS
            ),
            Err(e) => {
                assert_eq!(e.code, ErrorCode::Disconnected);
                assert_eq!(pools.subscription_threads.worker_count(), 0);
            }
        }
        assert!(pools.subscription_threads.state.lock().closed);
    });
    assert!(pools.start_subscriptions().is_err());
    pools.shutdown();
    assert_eq!(pools.subscription_threads.worker_count(), 0);
}

#[test]
fn shutdown_drains_admitted_serial_bursts_and_rejects_late_jobs() {
    let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), None).unwrap();
    let lane = &pools.results;
    let (release, gate) = std::sync::mpsc::channel();
    let (tx, rx) = std::sync::mpsc::channel();
    lane.enqueue(1, lane.reserve(1).unwrap(), move || gate.recv().unwrap());
    for n in 0..40 {
        let tx = tx.clone();
        lane.enqueue(1, lane.reserve(1).unwrap(), move || tx.send(n).unwrap());
    }
    pools.shutdown_io_and_signal_callbacks();
    for key in [1, 2] {
        let tx = tx.clone();
        lane.enqueue(key, lane.reserve(1).unwrap(), move || tx.send(99).unwrap());
    }
    release.send(()).unwrap();
    pools.shutdown();
    assert!(lane.serial.lock().is_empty());
    assert_eq!(
        rx.try_iter().collect::<Vec<_>>(),
        (0..40).collect::<Vec<_>>()
    );
}

#[test]
fn shutdown_io_and_signal_callbacks_does_not_block_on_active_callback() {
    let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), None).unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    pools
        .business
        .enqueue(1, pools.business.reserve(1).unwrap(), move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
        });
    started_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let begin = std::time::Instant::now();
    pools.shutdown_io_and_signal_callbacks();
    assert!(begin.elapsed() < std::time::Duration::from_millis(500));
    assert!(pools.io.handle().is_err());
    let _ = release_tx.send(());
    pools.shutdown();
}

#[test]
fn enqueue_with_after_runs_after_releasing_permits_and_idle_serial_key() {
    let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), None).unwrap();
    let lane = pools.business.clone();
    let initial_slots = lane.incoming_slots.available_permits();
    let (tx, rx) = std::sync::mpsc::channel();
    let lane_in_after = lane.clone();
    assert!(lane.enqueue_with_after(
        7,
        lane.reserve_incoming(64).unwrap(),
        || {},
        move || {
            tx.send((
                lane_in_after.serial_busy(7),
                lane_in_after.incoming_slots.available_permits(),
            ))
            .unwrap();
        },
    ));
    let (busy, slots_after) = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert!(!busy);
    assert_eq!(slots_after, initial_slots);
    pools.shutdown();
}
