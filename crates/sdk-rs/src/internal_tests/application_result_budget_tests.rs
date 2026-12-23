use super::*;
fn test_pool(slots: usize, bytes: &Arc<tokio::sync::Semaphore>) -> Arc<Callbacks> {
    let ready = ThreadCallbacks::new("test", SdkThreadRole::Business, 1, None).unwrap();
    let pool = Callbacks::new_with_limits(ready, slots, 1);
    let mut owned = Arc::try_unwrap(pool).ok().unwrap();
    owned.incoming_bytes = bytes.clone();
    owned.bytes = bytes.clone();
    Arc::new(owned)
}

#[test]
fn awaited_result_keeps_capacity_but_not_service_guard_until_received_or_dropped() {
    let bytes = Arc::new(tokio::sync::Semaphore::new(512));
    let pool = test_pool(1, &bytes);
    let tracker = Arc::new(CallbackTracker::default());
    let deliver = |tx| {
        MethodCompletion::Awaited(tx).deliver(
            MethodResult {
                request_id: 1,
                context: 0,
                e2e: None,
                outcome: RequestOutcome::Sent,
            },
            &pool,
            pool.reserve(256).unwrap(),
            Some(bytes.clone().try_acquire_many_owned(100).unwrap()),
            tracker.acquire(),
        );
    };
    for read in [true, false] {
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        deliver(tx);
        assert_eq!(bytes.available_permits(), 156);
        assert!(matches!(
            pool.reserve(1),
            Err(Error {
                code: ErrorCode::ResourceExhausted,
                ..
            })
        ));
        tracker.wait(Instant::now()).unwrap();
        if read {
            assert!(matches!(
                rx.try_recv().unwrap().result.outcome,
                RequestOutcome::Sent
            ));
        }
        drop(rx);
        assert_eq!(pool.slots.available_permits(), 1);
        assert_eq!(bytes.available_permits(), 512);
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    drop(rx);
    deliver(tx);
    assert_eq!(pool.slots.available_permits(), 1);
    assert_eq!(bytes.available_permits(), 512);
    tracker.wait(Instant::now()).unwrap();
}

#[test]
fn actual_response_budget_exhaustion_keeps_the_reserved_terminal_callback() {
    let bytes = Arc::new(tokio::sync::Semaphore::new(8 * 1024 * 1024));
    let pool = test_pool(2, &bytes);
    let terminal = pool.reserve(256).unwrap();
    let held = bytes
        .clone()
        .try_acquire_many_owned(bytes.available_permits() as u32)
        .unwrap();
    let response = || {
        Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![7; 5 * 1024 * 1024].into(),
            wire_prefix: None,
        })
    };
    let (result, reservation, limit) = pool.charge_result_bytes(response());
    assert!(reservation.is_none());
    assert_eq!(
        limit.unwrap().kind,
        someipx_observability::resource::ResourceKind::CallbackResultBytes
    );
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    pool.enqueue(1, terminal, move || done_tx.send(result).unwrap());
    assert!(matches!(
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        Err(Error {
            code: ErrorCode::ResourceExhausted,
            ..
        })
    ));
    // Wait for the worker thread to drop the job's slot and byte permits.
    pool.ready.shutdown();
    assert!(done_rx.try_recv().is_err());
    assert_eq!(pool.slots.available_permits(), 2);
    drop(held);
    let (result, reservation, limit) = pool.charge_result_bytes(response());
    assert!(result.is_ok());
    assert!(limit.is_none());
    assert_eq!(
        bytes.available_permits(),
        8 * 1024 * 1024 - 5 * 1024 * 1024 - CALLBACK_PAYLOAD_OVERHEAD
    );
    drop(result);
    drop(reservation);
    assert_eq!(bytes.available_permits(), 8 * 1024 * 1024);
}
