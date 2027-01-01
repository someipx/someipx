use super::*;
fn test_pool(slots: usize, bytes: &Arc<tokio::sync::Semaphore>) -> Arc<Callbacks> {
    let ready = ThreadCallbacks::new("test", SdkThreadRole::Business, 1, None).unwrap();
    let pool = Callbacks::new_with_limits(ready, slots, bytes.available_permits());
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

#[test]
fn stage6a_sdk_shared_result_pool_small_limit_direct_background_and_centralized_overflow() {
    use someipx_ipc::{Lane, ReceiveBuffers, read_message_budgeted, write_message_async};

    // Codex Section 2 SDK-side shared result pool: 2 slots, 2,048 B.
    let bytes = Arc::new(tokio::sync::Semaphore::new(2_048));
    let pool = test_pool(2, &bytes);
    let tracker = Arc::new(CallbackTracker::default());
    let recv_buffers = ReceiveBuffers::new(8 * 1024);

    // Background: non-E2E direct response carrying 512 B payload backed by real ReceiveBuffers decoding.
    // Occupies 1 slot + 256 B base + (512 + 512) B response = 1,280 B (leaving 1 slot, 768 B).
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let direct_payload = rt.block_on(async {
        let mut wire = Vec::new();
        let msg = someipx_ipc::ServerMessage::Result {
            id: 1,
            result: Ok(Reply::Response {
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: vec![0xdd; 512].into(),
                wire_prefix: None,
            }),
        };
        write_message_async(&mut wire, &msg, Lane::Data, usize::MAX)
            .await
            .unwrap();
        let mut cursor = wire.as_slice();
        let decoded = read_message_budgeted::<someipx_ipc::ServerMessage>(
            &mut cursor,
            &recv_buffers,
            Lane::Data,
        )
        .await
        .unwrap();
        assert!(!decoded.rejected);
        match decoded.frame.value {
            someipx_ipc::ServerMessage::Result {
                result: Ok(Reply::Response { payload, .. }),
                ..
            } => payload,
            other => panic!("unexpected decoded message: {other:?}"),
        }
    });
    assert_eq!(direct_payload.len(), 512);
    let direct_base = pool.reserve(256).unwrap();
    let direct_resp_weight = direct_payload.len() + CALLBACK_PAYLOAD_OVERHEAD;
    assert_eq!(direct_resp_weight, 1_024);
    let direct_resp_permit = pool.reserve_result_bytes(direct_resp_weight).unwrap();
    assert_eq!(pool.slots.available_permits(), 1);
    assert_eq!(bytes.available_permits(), 2_048 - 1_280); // 768 B free

    let (direct_tx, mut direct_rx) = tokio::sync::oneshot::channel();
    MethodCompletion::Awaited(direct_tx).deliver(
        MethodResult {
            request_id: 1,
            context: 0,
            e2e: None,
            outcome: RequestOutcome::Response(MethodResponse::response(
                ReturnCode::Ok,
                direct_payload,
            )),
        },
        &pool,
        direct_base,
        Some(direct_resp_permit),
        tracker.acquire(),
    );
    // Unpolled direct AwaitedMethodResult retains slot + 1,280 B, but does NOT block CallbackTracker.
    tracker.wait(Instant::now()).unwrap();
    assert_eq!(pool.slots.available_permits(), 1);
    assert_eq!(bytes.available_permits(), 768);

    // Centralized RR1 pre-reserves 1 slot + 256 B -> 0 slots, 512 B left.
    let rr1_base = pool.reserve(256).unwrap();
    assert_eq!(pool.slots.available_permits(), 0);
    assert_eq!(bytes.available_permits(), 512);

    // New call MUST be rejected immediately at SDK (slot exhausted), never reaching Runtime.
    let slot_err = pool.reserve(256).unwrap_err();
    assert_eq!(slot_err.code, ErrorCode::ResourceExhausted);
    assert_eq!(slot_err.resource_cause, Some(ResourceCause::ItemsExhausted));

    // RR1 receives a 100 B Reply::Response needing 100 + 512 = 612 B > 512 B remaining.
    // charge_result_bytes rejects with exact small-pool diagnostics and delivers ResourceExhausted
    // exactly once using RR1's pre-reserved (1 slot, 256 B).
    let (rr1_charged, rr1_extra, rr1_limit) = pool.charge_result_bytes(Ok(Reply::Response {
        message_type: message_type::RESPONSE,
        return_code: return_code::OK,
        payload: vec![0xaa; 100].into(),
        wire_prefix: None,
    }));
    assert!(rr1_extra.is_none());
    let limit = rr1_limit.expect("expected result byte exhaustion");
    assert_eq!(limit.kind, ResourceKind::CallbackResultBytes);
    assert_eq!(limit.cause, ResourceCause::BytesExhausted);
    assert_eq!(limit.used, 1_536);
    assert_eq!(limit.limit, 2_048);
    assert_eq!(limit.requested, 612);
    let rr1_err = rr1_charged.unwrap_err();
    assert_eq!(rr1_err.code, ErrorCode::ResourceExhausted);

    // Deliver RR1 terminal error via Callback completion; verify permit stays held while callback runs
    // and is released only after callback returns.
    let (cb_started_tx, cb_started_rx) = std::sync::mpsc::channel();
    let cb_release = Arc::new(std::sync::Barrier::new(2));
    let cb_release_worker = Arc::clone(&cb_release);
    let (cb_result_tx, cb_result_rx) = std::sync::mpsc::channel();
    let cb_guard = tracker.acquire();
    MethodCompletion::Callback(Arc::new(move |res: MethodResult| {
        let _ = cb_started_tx.send(());
        cb_release_worker.wait();
        cb_result_tx.send(res).unwrap();
    }))
    .deliver(
        MethodResult {
            request_id: 2,
            context: 0,
            e2e: None,
            outcome: RequestOutcome::Failed(rr1_err),
        },
        &pool,
        rr1_base,
        rr1_extra,
        cb_guard,
    );
    cb_started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    // While callback is executing, RR1's slot + 256 B are still held!
    assert_eq!(pool.slots.available_permits(), 0);
    assert_eq!(bytes.available_permits(), 512);
    cb_release.wait();
    let delivered = cb_result_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        delivered.outcome,
        RequestOutcome::Failed(Error {
            code: ErrorCode::ResourceExhausted,
            ..
        })
    ));
    assert!(cb_result_rx.try_recv().is_err());
    tracker
        .wait(Instant::now() + Duration::from_secs(2))
        .unwrap();
    // Wait for worker loop to drop Job (_slot, _bytes) right after action finishes.
    let wait_until = Instant::now() + Duration::from_secs(2);
    while pool.slots.available_permits() != 1 || bytes.available_permits() != 768 {
        assert!(
            Instant::now() < wait_until,
            "callback permits did not return"
        );
        std::thread::yield_now();
    }

    // Re-admission while direct background is STILL unpolled: another centralized call fits in (1 slot, 768 B).
    let (drop_first_tx, drop_first_rx) = tokio::sync::oneshot::channel();
    drop(drop_first_rx); // Receiver dropped before delivery -> releases immediately!
    let re_base = pool.reserve(256).unwrap();
    let (re_ok, re_extra, re_lim) = pool.charge_result_bytes(Ok(Reply::Accepted));
    assert!(re_ok.is_ok() && re_lim.is_none());
    MethodCompletion::Awaited(drop_first_tx).deliver(
        MethodResult {
            request_id: 3,
            context: 0,
            e2e: None,
            outcome: RequestOutcome::Sent,
        },
        &pool,
        re_base,
        re_extra,
        tracker.acquire(),
    );
    assert_eq!(pool.slots.available_permits(), 1);
    assert_eq!(bytes.available_permits(), 768);

    // Take direct AwaitedMethodResult: result slot + 1,280 B return to 0 immediately,
    // while the returned Payload slice STILL keeps ReceiveBuffers charged until final slice drops!
    let direct_result = direct_rx.try_recv().unwrap().result;
    assert_eq!(pool.slots.available_permits(), 2);
    assert_eq!(bytes.available_permits(), 2_048);
    // While the slice of the decoded frame is still held, ReceiveBuffers rejects an 8 KiB frame
    // that needs full capacity (proving backing Body reservation is still alive).
    let retained_slice = match direct_result.outcome {
        RequestOutcome::Response(resp) => resp.payload.slice(0..16),
        other => panic!("expected direct Response: {other:?}"),
    };
    let still_charged = rt.block_on(async {
        let mut wire = Vec::new();
        let big = someipx_ipc::ServerMessage::Result {
            id: 9,
            result: Ok(Reply::Response {
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: vec![0x11; 8 * 1024 - 64].into(),
                wire_prefix: None,
            }),
        };
        write_message_async(&mut wire, &big, Lane::Data, usize::MAX)
            .await
            .unwrap();
        let mut cursor = wire.as_slice();
        read_message_budgeted::<someipx_ipc::ServerMessage>(&mut cursor, &recv_buffers, Lane::Data)
            .await
            .unwrap()
            .rejected
    });
    assert!(
        still_charged,
        "retained payload slice must keep ReceiveBuffers charged after AwaitedMethodResult is taken"
    );
    drop(retained_slice);
    let recovered = rt.block_on(async {
        let mut wire = Vec::new();
        let big = someipx_ipc::ServerMessage::Result {
            id: 10,
            result: Ok(Reply::Response {
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: vec![0x22; 8 * 1024 - 64].into(),
                wire_prefix: None,
            }),
        };
        write_message_async(&mut wire, &big, Lane::Data, usize::MAX)
            .await
            .unwrap();
        let mut cursor = wire.as_slice();
        read_message_budgeted::<someipx_ipc::ServerMessage>(&mut cursor, &recv_buffers, Lane::Data)
            .await
            .unwrap()
            .rejected
    });
    assert!(
        !recovered,
        "dropping the final retained slice must release ReceiveBuffers capacity"
    );

    pool.ready.shutdown();
}
