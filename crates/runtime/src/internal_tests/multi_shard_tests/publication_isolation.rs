use super::*;

#[test]
fn publication_protected_share_reclaims_only_borrowed_work() {
    const M: usize = 1024 * 1024;
    for late in [false, true] {
        for (a_len, b_len, reclaim) in [
            (6 * M - 1, 2 * M, false),
            (6 * M, 2 * M, false),
            (6 * M + 1, 2 * M, true),
            (7 * M, M + 1, true),
            (8 * M, 64, true),
        ] {
            let r = Runtime::new(123);
            let (a, arx, ea) = publisher(&r, "a", 0x9001);
            let other = (!late).then(|| publisher(&r, "b", 0x9002));
            publish_bytes(&r, &a, 3, ea, a_len);
            assert_eq!(r.test_sole_shard().network_publications.bytes, a_len);
            assert_eq!(a.0.session_quota.memory_used(), a_len);
            let (b, brx, eb) = other.unwrap_or_else(|| publisher(&r, "b", 0x9002));
            publish_bytes(&r, &b, 3, eb, b_len);
            assert_eq!(gaps(&arx), u64::from(reclaim));
            assert_eq!(gaps(&brx), 0);
            let kept = if reclaim { 0 } else { a_len };
            assert_eq!(r.test_sole_shard().network_publications.bytes, kept + b_len);
            assert_eq!(a.0.session_quota.memory_used(), kept);
            let (batch, more) = r.take_network_publications("b", 1, 63);
            assert!(!more);
            assert_eq!(batch.len(), 1);
            assert_eq!(batch[0].payload.len(), b_len);
            assert_eq!(b.0.session_quota.memory_used(), b_len);
            drop(batch);
            assert_eq!(b.0.session_quota.memory_used(), 0);
            let (batch, more) = r.take_network_publications("a", 1, 1);
            assert!(!more);
            assert_eq!(batch.len(), usize::from(!reclaim));
            assert_eq!(r.global.calls_quota.leased(), 0);
            drop(batch);
            assert_eq!(a.0.session_quota.memory_used(), 0);
        }
    }
}

#[test]
fn publication_weight_and_invalidation_preserve_outstanding_batch() {
    let r = Runtime::new(123);
    let (a, rx, ea) = publisher(&r, "a", 0x9001);
    for (i, len) in [0, 1, 63, 64, 65].into_iter().enumerate() {
        publish_bytes(&r, &a, 3 + i as u64, ea, len);
    }
    assert_eq!(gaps(&rx), 0);
    assert_eq!(r.test_sole_shard().network_publications.bytes, 321);
    assert_eq!(a.0.session_quota.memory_used(), 321);
    let (batch, more) = r.take_network_publications("a", 10, 127);
    assert!(more);
    assert_eq!(batch.len(), 1);
    assert!(batch[0].payload.is_empty());
    assert!(batch[0].validity.is_valid());
    assert_eq!(
        r.test_sole_shard().network_publications.domains["a"].bytes,
        257
    );
    r.disconnect(&a);
    assert!(!batch[0].validity.is_valid());
    assert_eq!(r.test_sole_shard().network_publications.bytes, 0);
    assert_eq!(r.global.calls_quota.leased(), 0);
    assert_eq!(a.0.session_quota.memory_used(), 64);
    drop(batch);
    assert_eq!(a.0.session_quota.memory_used(), 0);
}

#[test]
fn publication_global_rejection_recovers_on_drain_without_rr() {
    let r = Runtime::with_config(
        123,
        crate::global::RuntimeConfig {
            calls_quota_bytes: 65536,
            max_session_memory_bytes: 65536,
            ..Default::default()
        },
    );
    let (a, _arx, ea) = publisher(&r, "a", 0x9001);
    let (b, brx, eb) = publisher(&r, "b", 0x9002);
    publish_bytes(&r, &a, 3, ea, 65536);
    publish_bytes(&r, &b, 3, eb, 500);
    let pool = &r.global.calls_quota;
    assert!(pool.rejections.has_active());
    assert_eq!(b.0.session_quota.memory_used(), 0);
    assert!(r.take_network_publications("b", 1, 500).0.is_empty());
    drop(r.take_network_publications("a", 1, 65536));
    assert_eq!(pool.leased(), 0);
    assert!(!pool.rejections.has_active());
    publish_bytes(&r, &b, 4, eb, 500);
    let (batch, more) = r.take_network_publications("b", 1, 500);
    assert!(!more);
    assert_eq!(batch.len(), 1);
    assert!(
        matches!(brx.try_recv().unwrap(),ServerMessage::Result{id:3,result:Err(e)} if e.code==ErrorCode::ResourceExhausted)
    );
    assert!(matches!(
        brx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 4,
            result: Ok(Reply::Accepted)
        }
    ));
    drop(batch);
    assert_eq!(pool.leased(), 0);
    assert!(!pool.rejections.has_active());
}

#[test]
fn publication_reclaim_coalesces_gaps_and_preserves_fifo() {
    const M: usize = 1024 * 1024;
    let r = Runtime::new(123);
    let (a, arx, ea) = publisher(&r, "a", 0x9001);
    publish_bytes(&r, &a, 3, ea, 2 * M);
    publish_bytes(&r, &a, 4, ea, 4 * M);
    for i in 0..130 {
        publish_bytes(&r, &a, 5 + i, ea, 1);
    }
    assert_eq!(gaps(&arx), 0);
    let (b, brx, eb) = publisher(&r, "b", 0x9002);
    publish_bytes(&r, &b, 3, eb, 2 * M);
    // A single reclaim must not fill a previously empty 128-slot event lane.
    let dropped: Vec<_> = std::iter::from_fn(|| arx.try_recv().ok())
        .filter_map(|msg| match msg {
            ServerMessage::Event(Event::Gap { dropped }) => Some(dropped),
            _ => None,
        })
        .collect();
    assert_eq!(dropped, vec![130]);
    assert_eq!(gaps(&brx), 0);
    assert_eq!(a.0.session_quota.memory_used(), 6 * M);
    assert_eq!(r.test_sole_shard().network_publications.bytes, 8 * M);
    let (batch, more) = r.take_network_publications("a", 2, 8 * M);
    assert!(!more);
    assert_eq!(
        batch.iter().map(|p| p.payload.len()).collect::<Vec<_>>(),
        [2 * M, 4 * M]
    );
    drop(batch);
    assert_eq!(a.0.session_quota.memory_used(), 0);
    assert_eq!(r.take_network_publications("b", 1, 2 * M).0.len(), 1);
    assert_eq!(b.0.session_quota.memory_used(), 0);
    assert_eq!(r.global.calls_quota.leased(), 0);
}

#[test]
fn full_owner_queue_preserves_close_ack_and_rejects_stale_work() {
    use std::task::{Context, Waker};
    for fail_owner in [false, true] {
        let r = Arc::new(Runtime::with_shards(7, 2));
        let domains = distinct_shard_domains(2);
        let (tx, rx) = channel(16);
        let session = r.attach("owner-client".into(), tx).unwrap();
        for (index, domain) in domains.iter().enumerate() {
            cmd_ok(
                &r,
                &session,
                &rx,
                1 + index as u64,
                Command::RegisterMethod {
                    service: svc(domain, 0x4311),
                    method: 1,
                },
            );
        }
        let (tx, other) = channel(16);
        let sibling = r.attach("sibling".into(), tx).unwrap();
        cmd_ok(
            &r,
            &sibling,
            &other,
            1,
            Command::RegisterMethod {
                service: svc(&domains[1], 0x4312),
                method: 1,
            },
        );
        let (ready, started) = std::sync::mpsc::channel();
        let (release, go) = std::sync::mpsc::channel();
        let rt = r.clone();
        let worker = std::thread::spawn(move || {
            let mut driver = rt.bind_shard(1);
            ready.send(()).unwrap();
            go.recv().unwrap();
            if !fail_owner {
                let reactor = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                // Exactly one close, plus one full data queue, in either order.
                for _ in 0..=WORKER_INBOX_ITEMS {
                    reactor.block_on(driver.step());
                }
            }
        });
        started.recv().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let weight = someipx_ipc::IPC_QUEUE_BYTES / WORKER_INBOX_ITEMS;
        let mut submitted = Vec::new();
        for n in 0..=WORKER_INBOX_ITEMS {
            let req = Request {
                id: 3 + n as u64,
                session: Some(*session),
                command: Command::RegisterMethod {
                    service: svc(&domains[1], 0x4311),
                    method: 2 + n as u16,
                },
            };
            let mut future = Box::pin(r.dispatch_ipc(&session, req, None, weight));
            assert!(future.as_mut().poll(&mut cx).is_pending());
            submitted.push(future);
        }
        let metrics = || r.runtime_lock_metrics()["shards"][1]["execution"].clone();
        assert_eq!(metrics()["queued"], WORKER_INBOX_ITEMS);
        assert_eq!(metrics()["bytes"], someipx_ipc::IPC_QUEUE_BYTES);
        drop(submitted.pop()); // cancelled while waiting for byte capacity
        r.disconnect(&session);
        r.disconnect(&session);
        assert_eq!(session.0.cleaning.load(Ordering::Acquire), 2);
        assert_eq!(metrics()["closing"], 1);
        assert_eq!(
            r.attach("owner-client".into(), channel(4).0)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        let mut done = std::pin::pin!(session.disconnected());
        assert!(done.as_mut().poll(&mut cx).is_pending());
        release.send(()).unwrap();
        worker.join().unwrap();
        assert!(done.as_mut().poll(&mut cx).is_ready());
        assert!(std::pin::pin!(r.worker_failure()).poll(&mut cx).is_ready());
        for mut future in submitted {
            let std::task::Poll::Ready(result) = future.as_mut().poll(&mut cx) else {
                panic!("stranded sender")
            };
            if fail_owner {
                assert_eq!(result.unwrap_err().code, ErrorCode::Disconnected)
            } else {
                result.unwrap();
            }
        }
        assert_eq!(metrics()["queued"], 0);
        assert_eq!(metrics()["bytes"], 0);
        assert_eq!(metrics()["closing"], 0);
        assert_eq!(metrics()["cleanups"], 1);
        assert_eq!(r.inspect().shards[1].resource_count, 1);
        let fresh = r.attach("owner-client".into(), channel(4).0).unwrap();
        assert_ne!(session.id, fresh.id);
        r.disconnect(&fresh);
        r.shutdown();
        let view = r.inspect();
        assert_eq!(view.active_sessions, 0);
        assert_eq!(view.registry_quota.total_shard_used_bytes, 0);
        assert_eq!(view.calls_quota.total_shard_used_bytes, 0);
    }
}
