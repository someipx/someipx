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
fn publication_queue_releases_permits_and_busy_before_waking_publish() {
    let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), None).unwrap();
    let queue = Arc::new(super::super::PublicationQueue::new());
    let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(false);
    let initial_slots = queue.slots.available_permits();
    let (tx, rx) = std::sync::mpsc::channel();
    let queue_in_cb = queue.clone();
    let publish = queue
        .enqueue_reserved(
            &pools,
            &shutdown_tx,
            queue.reserve(64).unwrap(),
            super::super::Publish::new(pools.results.reserve(1).unwrap(), pools.results.clone()),
            async { Ok(()) },
        )
        .unwrap();
    publish.on_complete(move |res| {
        tx.send((
            res.is_ok(),
            queue_in_cb.is_busy(),
            queue_in_cb.slots.available_permits(),
        ))
        .unwrap();
    });
    let (ok, busy, slots_after) = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert!(ok);
    assert!(!busy);
    assert_eq!(slots_after, initial_slots);

    // Publish::wait_blocking wakes via Condvar and reports Timeout when held.
    let hold = queue.hold_for_test(&pools, &shutdown_tx);
    let timed_out = queue
        .enqueue_reserved(
            &pools,
            &shutdown_tx,
            queue.reserve(64).unwrap(),
            super::super::Publish::new(pools.results.reserve(1).unwrap(), pools.results.clone()),
            async { Ok(()) },
        )
        .unwrap();
    let delayed_ok = queue
        .enqueue_reserved(
            &pools,
            &shutdown_tx,
            queue.reserve(64).unwrap(),
            super::super::Publish::new(pools.results.reserve(1).unwrap(), pools.results.clone()),
            async { Ok(()) },
        )
        .unwrap();
    assert_eq!(
        timed_out
            .wait_blocking(std::time::Duration::from_millis(25))
            .unwrap_err()
            .code,
        super::super::ErrorCode::Timeout
    );
    drop(hold);
    delayed_ok
        .wait_blocking(std::time::Duration::from_secs(2))
        .unwrap();
    assert!(!queue.is_busy());
    assert_eq!(queue.slots.available_permits(), initial_slots);
    pools.shutdown();
}

#[test]
fn method_completion_oneshot_runs_once_and_awaited_skips_callback_guard() {
    let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), None).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let tracker = Arc::new(CallbackTracker::default());
    let oneshot = MethodCompletion::OneShot(Box::new(move |r| {
        tx.send(r.request_id).unwrap();
    }));
    assert!(oneshot.needs_callback_guard());
    oneshot.deliver(
        MethodResult {
            request_id: 77,
            context: 0,
            e2e: None,
            outcome: super::super::RequestOutcome::Sent,
        },
        &pools.results,
        pools.results.reserve(1).unwrap(),
        None,
        tracker.acquire(),
    );
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap(),
        77
    );
    tracker
        .wait(std::time::Instant::now() + std::time::Duration::from_secs(2))
        .unwrap();

    let (aw_tx, mut aw_rx) = tokio::sync::oneshot::channel();
    let awaited = MethodCompletion::Awaited(aw_tx);
    assert!(!awaited.needs_callback_guard());
    let guard = CallbackGuard::noop();
    assert_eq!(tracker.count.load(std::sync::atomic::Ordering::Acquire), 0);
    awaited.deliver(
        MethodResult {
            request_id: 88,
            context: 0,
            e2e: None,
            outcome: super::super::RequestOutcome::Sent,
        },
        &pools.results,
        pools.results.reserve(1).unwrap(),
        None,
        guard,
    );
    assert_eq!(aw_rx.try_recv().unwrap().result.request_id, 88);
    pools.shutdown();
}
