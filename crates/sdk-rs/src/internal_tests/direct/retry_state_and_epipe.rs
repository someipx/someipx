#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn b3_detach_retry_state_accounting_1024_bound_re_enqueue_refcount_shrink_and_isolation() {
    use crate::engine::application::direct::{
        DIRECT_DETACH_RETRY_REASON_MAX_BYTES, DIRECT_MAX_PENDING_DETACH_RETRIES, DetachBatchFinish,
        DetachEnqueueOutcome, DetachRetryState,
    };
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};

    let path = std::env::temp_dir().join(format!(
        "sx-b3-detach-acct-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let srv = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 701,
                generation: 1,
            },
        );
        loop {
            let req = match peer.read() {
                Ok(req) => req,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => break,
            };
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
tcp_port=31799
groups=[1]
[[services.methods]]
id=1
transport='tcp'
"#,
    )
    .unwrap();
    let app = Application::connect_blocking(&path, "b3-detach-acct", cfg).unwrap();
    let client = app.inner.client();
    let base_refs = Arc::strong_count(&client);

    let mut state = DetachRetryState::default();
    for text in ["short".to_owned(), "测".repeat(100)] {
        let mut reason = err(ErrorCode::Cancelled, &text);
        reason.message.reserve(8192);
        assert_eq!(
            state.enqueue_retry(test_grant_key(1), 1, Arc::clone(&client), reason),
            DetachEnqueueOutcome::Enqueued { spawn_task: true }
        );
        let (generation, batch) = state.take_batch().unwrap();
        let (key, (_, reason)) = &batch[0];
        assert_eq!(reason.message, &text[..text.len().min(255)]);
        assert!(reason.message.capacity() <= DIRECT_DETACH_RETRY_REASON_MAX_BYTES);
        assert_eq!(
            state.finish_batch(generation, &[*key], Vec::new()),
            DetachBatchFinish::Idle
        );
    }
    state.clear_for_session_change();
    eprintln!(
        "idle detach capacity pending={} in_flight={}",
        state.pending.capacity(),
        state.in_flight.capacity()
    );
    assert!(state.pending.capacity() <= 64 && state.in_flight.capacity() <= 64);
    assert_eq!(Arc::strong_count(&client), base_refs);
    let oversized_msg = "x".repeat(1024);

    // 1) Fill to exact 1,024 distinct obligations with oversized 1 KiB error strings:
    //    every stored Error.message is capped at <= 256 B, refcount increases by exactly 1,024.
    for i in 1..=(DIRECT_MAX_PENDING_DETACH_RETRIES as u64) {
        let out = state.enqueue_retry(
            test_grant_key(i),
            i,
            Arc::clone(&client),
            err(ErrorCode::Cancelled, &oversized_msg),
        );
        assert_eq!(out, DetachEnqueueOutcome::Enqueued { spawn_task: i == 1 });
    }
    assert_eq!(state.pending.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(state.in_flight.len(), 0);
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert!(
        state
            .pending
            .values()
            .all(|(_, e)| e.message.len() <= DIRECT_DETACH_RETRY_REASON_MAX_BYTES)
    );

    // 1,025th distinct key rejected without changing refcount or containers.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(99_999),
            1,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "full"),
        ),
        DetachEnqueueOutcome::QueueFull
    );
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // 2) Extract batch: entries move from pending -> batch (zero extra Arc clones),
    //    in_flight tracks all 1,024 keys, distinct_obligations stays 1,024.
    let (batch_gen, batch) = state.take_batch().unwrap();
    assert_eq!(batch.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(state.pending.len(), 0);
    assert_eq!(state.in_flight.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // Re-enqueue key #7 while in-flight: allowed (Deduplicated), distinct stays 1,024,
    // one extra Arc clone sits in pending alongside the in-flight batch entry.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(7),
            7,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "newer-reason"),
        ),
        DetachEnqueueOutcome::Deduplicated
    );
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert_eq!(state.pending.len(), 1);
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES + 1
    );

    // Case A: entire batch fails -> finish_batch merges requeue cleanly without
    // losing any of the 1,024 obligations and keeps key #7's newer reason.
    let attempted: Vec<_> = batch.iter().map(|(k, _)| *k).collect();
    let reason_bytes: usize = batch
        .iter()
        .map(|(_, (_, error))| error.message.capacity())
        .sum();
    assert_eq!(reason_bytes, 1024 * 256);
    eprintln!(
        "detach pending={} in_flight={} batch={} entry={} attempted={} key={} reasons={reason_bytes}",
        state.pending.capacity(),
        state.in_flight.capacity(),
        batch.capacity(),
        std::mem::size_of_val(&batch[0]),
        attempted.capacity(),
        std::mem::size_of_val(&attempted[0])
    );
    assert_eq!(
        state.finish_batch(batch_gen, &attempted, batch),
        DetachBatchFinish::Continue {
            reset_backoff: false
        }
    );
    assert_eq!(state.pending.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(state.in_flight.len(), 0);
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert_eq!(
        state.pending[&(test_grant_key(7), 7)].1.message,
        "newer-reason"
    );

    // Case B: batch succeeds while key #7 re-enqueues mid-batch -> exact idempotent
    // batch membership: two appearances of key #7, one for the other 1,023 keys,
    // then Idle shrinks pending and in_flight capacities back to 0 and returns refcount.
    let mut batch_counts: HashMap<(GrantKey, u64), usize> = HashMap::new();
    let (bg1, b1) = state.take_batch().unwrap();
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(7),
            7,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "overlap"),
        ),
        DetachEnqueueOutcome::Deduplicated
    );
    let attempted1: Vec<_> = b1.iter().map(|(k, _)| *k).collect();
    for (kg, _) in b1 {
        *batch_counts.entry(kg).or_insert(0) += 1;
    }
    assert_eq!(
        state.finish_batch(bg1, &attempted1, Vec::new()),
        DetachBatchFinish::Continue {
            reset_backoff: false
        }
    );
    let (bg2, b2) = state.take_batch().unwrap();
    assert_eq!(b2.len(), 1);
    let attempted2: Vec<_> = b2.iter().map(|(k, _)| *k).collect();
    for (kg, _) in b2 {
        *batch_counts.entry(kg).or_insert(0) += 1;
    }
    assert_eq!(
        state.finish_batch(bg2, &attempted2, Vec::new()),
        DetachBatchFinish::Idle
    );
    assert_eq!(batch_counts[&(test_grant_key(7), 7)], 2);
    assert!(
        batch_counts
            .iter()
            .filter(|(k, _)| **k != (test_grant_key(7), 7))
            .all(|(_, &c)| c == 1)
    );
    assert_eq!(state.distinct_obligations(), 0);
    assert_eq!(state.pending.capacity(), 0);
    assert_eq!(state.in_flight.capacity(), 0);
    assert_eq!(Arc::strong_count(&client), base_refs);

    // Case C: Disconnect / rebind while a full 1,024-item batch is in-flight isolates
    // the stale batch, shrinks capacity immediately, and preserves new-session work.
    for i in 1..=(DIRECT_MAX_PENDING_DETACH_RETRIES as u64) {
        let _ = state.enqueue_retry(
            test_grant_key(i),
            i,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "pre-disconnect"),
        );
    }
    let (stale_gen, stale_batch) = state.take_batch().unwrap();
    let stale_keys: Vec<_> = stale_batch.iter().map(|(k, _)| *k).collect();
    state.clear_for_session_change();
    assert_eq!(state.pending.capacity(), 0);
    assert_eq!(state.in_flight.capacity(), 0);
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(50_000),
            1,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "new-session"),
        ),
        DetachEnqueueOutcome::Enqueued { spawn_task: false }
    );
    assert_eq!(
        state.finish_batch(stale_gen, &stale_keys, stale_batch),
        DetachBatchFinish::Continue {
            reset_backoff: true
        }
    );
    assert_eq!(state.pending.len(), 1);
    assert!(state.pending.contains_key(&(test_grant_key(50_000), 1)));
    assert_eq!(Arc::strong_count(&client), base_refs + 1);
    state.clear_for_session_change();
    assert_eq!(Arc::strong_count(&client), base_refs);

    drop(client);
    app.shutdown_blocking().unwrap();
    let _ = srv.join();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn provider_write_epipe_preserves_retained_ff_authority_gate_until_hard_revoke() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, ServiceKey};

    let path = std::env::temp_dir().join(format!(
        "sx-ff-epipe-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let srv = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 801,
                generation: 1,
            },
        );
        loop {
            let req = match peer.read() {
                Ok(req) => req,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => break,
            };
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
    let cfg = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml")).unwrap();
    let prov = Application::connect_blocking(&path, "prov-epipe", cfg).unwrap();
    let _ = std::fs::remove_file(&path);

    let prov_sess = prov.inner.client().session();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };
    let (_caller_fd, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
    prov.inner.direct.attach(
        &prov.inner,
        DirectGrant {
            key: test_grant_key(1),
            generation: 1,
            role: DirectRole::Provider,
            service: svc_key,
            minor: 0,
            methods: vec![4],
            fire_and_forget: vec![4],
            subscription: None,
            provider_resource: ControlResourceRef {
                session: prov_sess,
                handle: 10,
            },
            token_resource: ControlResourceRef {
                session: Session {
                    boot: 1,
                    id: 802,
                    generation: 1,
                },
                handle: 42,
            },
            peer: DirectPeerRef {
                application: "caller-epipe".into(),
                session: Session {
                    boot: 1,
                    id: 802,
                    generation: 1,
                },
            },
        },
        Some(Arc::new(prov_fd.into())),
    );
    let conn = prov
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();

    // Simulate one admitted FF callback queued on the provider business pool.
    let (auth_gate, active_ff) = {
        let provider = conn.provider.lock();
        let (_, slot) = provider
            .slot_resources
            .as_ref()
            .filter(|(g, _)| *g == 1)
            .unwrap();
        slot.active_ff.fetch_add(1, Ordering::AcqRel);
        (slot.authority_gate.clone(), slot.active_ff.clone())
    };

    // First peer EOF retains the FF authority gate, and a concurrent EPIPE from
    // `publish_event` (`one_way_write`) or writer/reply errors must NOT revoke it.
    conn.fail_all("read_error", err(ErrorCode::Disconnected, "peer eof"));
    assert!(
        auth_gate.load(Ordering::Acquire),
        "read_error must preserve active FF authority gate"
    );
    for peer_write_stage in [
        "one_way_write",
        "writer_error",
        "reply_write_error",
        "provider_error_reply",
    ] {
        conn.fail_all(peer_write_stage, err(ErrorCode::Transport, "Broken pipe"));
        assert!(
            auth_gate.load(Ordering::Acquire),
            "{peer_write_stage} must not revoke retained FF authority gate"
        );
    }

    // Explicit hard authority revocation MUST still flip the retained FF gate false.
    conn.fail_all("daemon_detach", err(ErrorCode::Cancelled, "policy denied"));
    assert!(
        !auth_gate.load(Ordering::Acquire),
        "hard daemon_detach must revoke retained FF authority gate"
    );

    active_ff.fetch_sub(1, Ordering::AcqRel);
    drop(prov);
    let _ = srv.join();
}
