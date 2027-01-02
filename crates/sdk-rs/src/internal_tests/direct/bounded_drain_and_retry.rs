#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn direct_detach_control_retry_preserves_admitted_obligations_across_batch_and_disconnect() {
    use crate::engine::application::direct::{
        DIRECT_MAX_PENDING_DETACH_RETRIES, DetachBatchFinish, DetachEnqueueOutcome,
        DetachRetryState,
    };
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use std::sync::mpsc;

    // -------------------------------------------------------------------------
    // Part 1: Deterministic controllable-submit verification of DetachRetryState
    // covering ResourceExhausted, duplicate same key (pending & in-flight),
    // new enqueue while batch is drained, full-queue (1024) re-enqueue without
    // silent loss, control disconnect + rebind + stale batch completion, and
    // recovery when writable.
    // -------------------------------------------------------------------------
    let path1 = std::env::temp_dir().join(format!(
        "sx-detach-retry-ctrl-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path1);
    let listener1 = std::os::unix::net::UnixListener::bind(&path1).unwrap();
    let pause_reads = Arc::new(AtomicBool::new(false));
    let pause_reads_srv = Arc::clone(&pause_reads);
    let (detached_tx, detached_rx) = mpsc::channel::<(GrantKey, u64)>();
    let srv1 = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener1,
            Session {
                boot: 1,
                id: 501,
                generation: 1,
            },
        );
        loop {
            if pause_reads_srv.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            let req = match peer.read() {
                Ok(req) => req,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => break,
            };
            if let Command::DirectDetach {
                key, generation, ..
            } = req.command
            {
                let _ = detached_tx.send((key, generation));
            }
            if peer
                .try_write(&ServerMessage::Result {
                    id: req.id,
                    result: Ok(Reply::Accepted),
                })
                .is_err()
            {
                break;
            }
        }
    });
    let cfg = Config::from_toml(
        r#"schema_version=1
[[domains]]
name='local'
interface='lo0'
address='127.0.0.1'
[[services]]
domain='local'
service_id=0x1234
instance_id=1
major=1
minor=0
tcp_port=31786
groups=[1]
[[services.methods]]
id=1
transport='tcp'
"#,
    )
    .unwrap()
    .with_control_timeout(Duration::from_millis(500))
    .unwrap();
    let app = Application::connect_blocking(&path1, "detach-retry-test", cfg).unwrap();
    let client = app.inner.client();

    let mut state = DetachRetryState::default();
    // Fill to exact 1024-item session retry ceiling.
    for i in 1..=(DIRECT_MAX_PENDING_DETACH_RETRIES as u64) {
        let out = state.enqueue_retry(
            test_grant_key(i),
            i,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "r"),
        );
        if i == 1 {
            assert_eq!(out, DetachEnqueueOutcome::Enqueued { spawn_task: true });
        } else {
            assert_eq!(out, DetachEnqueueOutcome::Enqueued { spawn_task: false });
        }
    }
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // Duplicate key while full deduplicates cleanly without consuming capacity.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(42),
            42,
            Arc::clone(&client),
            err(ErrorCode::Cancelled, "updated"),
        ),
        DetachEnqueueOutcome::Deduplicated
    );
    // 1025th distinct key is explicitly rejected before admission.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(9999),
            9999,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "overflow"),
        ),
        DetachEnqueueOutcome::QueueFull
    );

    // Drain batch: pending becomes 0, in_flight holds all 1024 reserved slots!
    let (batch_gen, batch) = state.take_batch().expect("batch present");
    assert_eq!(batch.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(state.pending.len(), 0);
    assert_eq!(state.in_flight.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // While all 1024 are in-flight:
    // - A new distinct key MUST be rejected (cannot exceed 1024 total obligations).
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(8888),
            8888,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "new-while-full"),
        ),
        DetachEnqueueOutcome::QueueFull
    );
    // - A duplicate of an in-flight key is accepted without growing distinct_obligations.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(1),
            1,
            Arc::clone(&client),
            err(ErrorCode::Cancelled, "dup-inflight"),
        ),
        DetachEnqueueOutcome::Deduplicated
    );
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // Simulate half of the batch succeeding and half returning ResourceExhausted:
    // EVERY failed admitted item MUST re-enqueue without silent loss!
    let attempted_keys: Vec<_> = batch.iter().map(|&(kg, _)| kg).collect();
    let requeue: Vec<_> = batch
        .into_iter()
        .filter(|&((_, g), _)| g % 2 == 0)
        .collect();
    let expected_requeued = requeue.len();
    assert_eq!(
        state.finish_batch(batch_gen, &attempted_keys, requeue),
        DetachBatchFinish::Continue {
            reset_backoff: false
        }
    );
    assert_eq!(state.in_flight.len(), 0);
    // Odd key 1 was re-submitted while in-flight, plus all 512 even requeued keys = 513.
    assert_eq!(state.pending.len(), expected_requeued + 1);
    assert_eq!(state.distinct_obligations(), expected_requeued + 1);

    // Now simulate taking a batch, then control disconnect + rebind BEFORE batch finishes.
    let (old_gen, old_batch) = state.take_batch().unwrap();
    let old_keys: Vec<_> = old_batch.iter().map(|&(kg, _)| kg).collect();
    state.clear_for_session_change();
    assert_eq!(state.distinct_obligations(), 0);
    // New session enqueues a fresh key while old batch is still winding down.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(50_000),
            50_000,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "new-session"),
        ),
        DetachEnqueueOutcome::Enqueued { spawn_task: false }
    );
    // Old batch finishes with requeue items -> MUST be ignored for new session_gen
    // and trigger immediate backoff reset for new session's pending item!
    assert_eq!(
        state.finish_batch(old_gen, &old_keys, old_batch),
        DetachBatchFinish::Continue {
            reset_backoff: true
        }
    );
    assert_eq!(state.pending.len(), 1);
    assert!(
        state
            .pending
            .contains_key(&(test_grant_key(50_000), 50_000))
    );
    assert_eq!(state.in_flight.len(), 0);

    // Writable recovery: drain final item -> task goes idle, zero obligations left.
    let (final_gen, final_batch) = state.take_batch().unwrap();
    let final_keys: Vec<_> = final_batch.iter().map(|&(kg, _)| kg).collect();
    assert_eq!(
        state.finish_batch(final_gen, &final_keys, Vec::new()),
        DetachBatchFinish::Idle
    );
    assert_eq!(state.distinct_obligations(), 0);
    assert!(!state.task_running);

    // -------------------------------------------------------------------------
    // Part 2: Real-driver backpressure test driving `notify_daemon_detach_reliable`
    // through the real `Client::submit` when the control lane is saturated,
    // verifying deduplicated queuing, single background task, and real delivery
    // once the server resumes reading.
    // -------------------------------------------------------------------------
    // Pause server reads so the real control lane saturates and triggers
    // `ResourceExhausted` from `Client::submit`. Wait until both the kernel
    // socket buffer and the SDK mpsc send queue remain full after yielding so
    // the I/O writer cannot free a slot before `notify_daemon_detach_reliable`.
    pause_reads.store(true, Ordering::Release);
    let mut seq = 0u64;
    let mut saturated = false;
    for _pass in 0..200 {
        let mut admitted_in_pass = 0usize;
        let mut hit_exhausted = false;
        while seq < 20_000 {
            seq += 1;
            let probe_key = test_grant_key(70_000 + seq);
            match client.submit(Command::DirectDetach {
                key: probe_key,
                generation: 70_000 + seq,
                reason: err(ErrorCode::StaleHandle, "fill-ctrl").to_ipc(),
            }) {
                Ok(_) => admitted_in_pass += 1,
                Err(e) if e.code == ErrorCode::ResourceExhausted => {
                    hit_exhausted = true;
                    break;
                }
                Err(other) => {
                    panic!("unexpected submit error while saturating control lane: {other:?}")
                }
            }
        }
        if hit_exhausted && admitted_in_pass == 0 {
            saturated = true;
            break;
        }
        assert!(
            hit_exhausted,
            "real control lane must hit ResourceExhausted while server pauses reads"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saturated,
        "real control lane must stay saturated once kernel socket buffer and mpsc queue fill"
    );

    // Submit duplicate target key via real `notify_daemon_detach_reliable` while saturated.
    let target_key = test_grant_key(90_001);
    app.inner.direct.notify_daemon_detach_reliable(
        Arc::clone(&client),
        target_key,
        90_001,
        err(ErrorCode::StaleHandle, "first"),
    );
    app.inner.direct.notify_daemon_detach_reliable(
        Arc::clone(&client),
        target_key,
        90_001,
        err(ErrorCode::StaleHandle, "dup"),
    );
    {
        let guard = app.inner.direct.detach_retries.lock();
        assert_eq!(
            guard.distinct_obligations(),
            1,
            "duplicate saturated DirectDetach must deduplicate to 1 obligation"
        );
        assert!(
            guard.task_running,
            "single background retry task must be active"
        );
    }

    // Resume server reading and verify the real retry task delivers target_key and goes idle.
    pause_reads.store(false, Ordering::Release);
    let mut saw_target = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok((k, g)) = detached_rx.recv_timeout(Duration::from_millis(20))
            && k == target_key
            && g == 90_001
        {
            saw_target = true;
            break;
        }
    }
    assert!(
        saw_target,
        "real retry task must deliver queued DirectDetach once control lane drains"
    );
    let idle_deadline = Instant::now() + Duration::from_secs(2);
    while {
        let g = app.inner.direct.detach_retries.lock();
        g.distinct_obligations() > 0 || g.task_running
    } {
        assert!(Instant::now() < idle_deadline);
        std::thread::sleep(Duration::from_millis(5));
    }

    drop(app);
    let _ = srv1.join();
    let _ = std::fs::remove_file(&path1);
}
