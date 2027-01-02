use super::*;

// ============================================================================
// 1. Send/Receive Causality (Sub-Microsecond FineMonoTime, Early Reply, Body Reject)
// ============================================================================

#[test]
fn send_receive_causality_fine_time_early_reply_and_body_rejection_recovery() {
    let mut assoc_a = OutboundAssociationCore::new(1, 64, 16);
    let mut assoc_b = OutboundAssociationCore::new(1, 64, 16);

    // 1. Sub-microsecond causality: written at 1_000_500ns; reply received at 1_000_499ns
    //    (same microsecond!) processed late at 5_000_000ns -> MUST be rejected without consuming.
    let (key_a, job_a) = assoc_a
        .allocate_request_ids(0x1234, 1, 0x0042, None)
        .unwrap();
    assoc_a.insert_pending(
        key_a,
        job_a,
        1,
        false,
        FineMonoTime::from_nanos(5_000_000),
        None,
    );
    let t_before_ns = FineMonoTime::from_nanos(1_000_499);
    let t_write_ns = FineMonoTime::from_nanos(1_000_500);
    let t_exact_ns = FineMonoTime::from_nanos(1_000_500);
    let hdr_a = wire_hdr(key_a, message_type::RESPONSE, return_code::OK);

    assert!(assoc_a.mark_send_completed(key_a, job_a, t_write_ns));
    assert_eq!(
        assoc_a.on_response(&hdr_a, t_before_ns, FineMonoTime::from_nanos(4_000_000)),
        OutboundResponseDecision::Ignored(ResponseMismatch::BeforeSendCompleted)
    );
    assert_eq!(assoc_a.pending_len(), 1);

    // Early body rejection before written_at leaves waiter intact; subsequent valid reply succeeds!
    assert_eq!(
        assoc_a.on_rejected(&hdr_a, t_before_ns, FineMonoTime::from_nanos(4_000_000)),
        OutboundRejectedDecision::Orphan
    );
    assert_eq!(assoc_a.pending_len(), 1);
    assert_eq!(
        assoc_a.on_response(&hdr_a, t_exact_ns, FineMonoTime::from_nanos(4_000_000)),
        OutboundResponseDecision::Complete {
            key: key_a,
            job_id: job_a,
            terminal: TerminalKind::Response(ReplyKind::Response),
        }
    );
    assert_eq!(assoc_a.pending_len(), 0);

    // 2. Early body rejection followed by NO valid reply -> expires cleanly at deadline.
    let (key_2, job_2) = assoc_a
        .allocate_request_ids(0x1234, 1, 0x0042, None)
        .unwrap();
    assoc_a.insert_pending(
        key_2,
        job_2,
        1,
        false,
        FineMonoTime::from_nanos(2_000_000),
        None,
    );
    assert!(assoc_a.mark_send_completed(key_2, job_2, t_write_ns));
    let hdr_2 = wire_hdr(key_2, message_type::RESPONSE, return_code::OK);
    assert_eq!(
        assoc_a.on_rejected(&hdr_2, t_before_ns, FineMonoTime::from_nanos(1_500_000)),
        OutboundRejectedDecision::Orphan
    );
    assert!(
        assoc_a
            .expire_pending(FineMonoTime::from_nanos(1_999_999), &[])
            .is_empty()
    );
    let expired = assoc_a.expire_pending(FineMonoTime::from_nanos(2_000_000), &[]);
    assert_eq!(expired, vec![(key_2, job_2)]);

    // 3. Post-send body rejection (e.g. TP payload budget failure) consumes waiter cleanly.
    let (key_3, job_3) = assoc_a
        .allocate_request_ids(0x1234, 1, 0x0042, None)
        .unwrap();
    assoc_a.insert_pending(
        key_3,
        job_3,
        1,
        false,
        FineMonoTime::from_nanos(5_000_000),
        Some(t_write_ns),
    );
    let hdr_3 = wire_hdr(key_3, message_type::RESPONSE, return_code::OK);
    assert_eq!(
        assoc_a.on_rejected(&hdr_3, t_exact_ns, FineMonoTime::from_nanos(2_500_000)),
        OutboundRejectedDecision::FailMatched {
            key: key_3,
            job_id: job_3,
            timed_out: false,
        }
    );
    assert_eq!(assoc_a.pending_len(), 0);

    // 4. Different peers (separate OutboundAssociationCore instances) with identical
    //    (service_id, method_id, client_id, session_id) are strictly isolated!
    let (ka, ja) = assoc_a
        .allocate_request_ids(0x1234, 1, 0x0055, None)
        .unwrap();
    let (kb, jb) = assoc_b
        .allocate_request_ids(0x1234, 1, 0x0055, None)
        .unwrap();
    assert_eq!(
        (ka.service_id, ka.method_id, ka.client_id),
        (kb.service_id, kb.method_id, kb.client_id)
    );
    assoc_a.insert_pending(
        ka,
        ja,
        1,
        false,
        FineMonoTime::from_nanos(9_000_000),
        Some(t_write_ns),
    );
    assoc_b.insert_pending(
        kb,
        jb,
        1,
        false,
        FineMonoTime::from_nanos(9_000_000),
        Some(t_write_ns),
    );
    // Completing peer A does not affect peer B.
    assert!(matches!(
        assoc_a.on_response(&wire_hdr(ka, message_type::RESPONSE, return_code::OK), t_exact_ns, FineMonoTime::from_nanos(2_000_000)),
        OutboundResponseDecision::Complete { job_id, .. } if job_id == ja
    ));
    assert_eq!(assoc_a.pending_len(), 0);
    assert_eq!(assoc_b.pending_len(), 1);
    assert!(matches!(
        assoc_b.on_response(&wire_hdr(kb, message_type::RESPONSE, return_code::OK), t_exact_ns, FineMonoTime::from_nanos(2_000_000)),
        OutboundResponseDecision::Complete { job_id, .. } if job_id == jb
    ));
    assert_eq!(assoc_b.pending_len(), 0);
}

// ============================================================================
// 2. Timing, Deadline (-1 / == / +1), & Simultaneous Tie-Order Races
// ============================================================================

#[test]
fn deadline_boundaries_and_simultaneous_cancel_reply_disconnect_tie_orders() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum RaceEv {
        Reply,
        Cancel,
        Disconnect,
    }

    let mut winners = BTreeSet::new();
    for tie in [TieOrder::Fifo, TieOrder::Lifo, TieOrder::Seeded(37)] {
        let mut clock = VirtualClock::new();
        let mut q = EventQueue::new(tie);
        let mut table = CentralizedCallTable::new();
        let deadline = MonoTime::from_micros(10_000);
        table.insert(make_central_record(
            1,
            SessionId(10),
            55,
            SessionId(20),
            deadline,
            CallMode::RequestResponse,
        ));

        // Deadline - 1us: early timer check MUST NOT expire!
        clock.advance_to(MonoTime::from_micros(9_999));
        assert!(table.expire_at(clock.now()).is_empty());
        assert_eq!(table.len(), 1);

        // Schedule Reply, Cancel, Disconnect simultaneously at 9_999us.
        q.schedule(clock.now(), RaceEv::Reply);
        q.schedule(clock.now(), RaceEv::Cancel);
        q.schedule(clock.now(), RaceEv::Disconnect);

        let mut terminal_count = 0usize;
        let mut winner = None;
        while let Some(ev) = q.pop_due(clock.now()) {
            match ev.payload {
                RaceEv::Reply => {
                    if let Some(term) =
                        table.complete_reply(1, SessionId(20), ReplyKind::Response, clock.now())
                    {
                        assert_eq!(term.terminal, TerminalKind::Response(ReplyKind::Response));
                        terminal_count += 1;
                        winner = Some("reply");
                    }
                }
                RaceEv::Cancel => {
                    if table
                        .cancel_by_caller_op(SessionId(10), 55, false, clock.now())
                        .is_some()
                    {
                        terminal_count += 1;
                        winner = Some("cancel");
                    }
                }
                RaceEv::Disconnect => {
                    let drained = table.drain_scope(
                        CentralizedCleanupScope::SessionDisconnect(SessionId(10)),
                        TerminalKind::Disconnected,
                        clock.now(),
                    );
                    if !drained.is_empty() {
                        terminal_count += 1;
                        winner = Some("disconnect");
                    }
                }
            }
        }
        assert_eq!(
            terminal_count, 1,
            "exactly one legal winner under tie={tie:?}"
        );
        winners.insert(winner.unwrap());

        // Deadline + 1us after terminal: no duplicate expiration.
        clock.advance_to(MonoTime::from_micros(10_001));
        assert!(table.expire_at(clock.now()).is_empty());
        table.check_invariants().unwrap();
    }
    assert!(
        winners.len() >= 2,
        "different tie orders must explore multiple legal winners, got {winners:?}"
    );

    // Exact deadline == boundary: reply arriving AT deadline turns into Timeout!
    let mut table = CentralizedCallTable::new();
    let dl = MonoTime::from_micros(5_000);
    table.insert(make_central_record(
        9,
        SessionId(1),
        1,
        SessionId(2),
        dl,
        CallMode::RequestResponse,
    ));
    let term = table
        .complete_reply(9, SessionId(2), ReplyKind::Response, dl)
        .unwrap();
    assert_eq!(term.terminal, TerminalKind::Timeout);
    assert!(table.is_empty());

    // SDK WaitTable deadline -1 / == / +1 + E2E timeout stepping once!
    let mut wait = SdkWaitTable::new(4096);
    assert!(wait.insert_method(7, 128, dl, true));
    assert_eq!(
        wait.poll_deadline(MonoTime::from_micros(4_999)),
        SdkDeadlinePoll::Wait(Some(dl))
    );
    assert_eq!(
        wait.poll_deadline(dl),
        SdkDeadlinePoll::CentralizedExpired {
            op_id: 7,
            e2e_effect: E2eTimeoutEffect::StepNoNewDataOnce,
        }
    );
    // Late reply at dl + 1us is ignored cleanly, never double-stepping E2E.
    assert_eq!(
        wait.complete(
            7,
            SdkReplyInput::Success(ReplyKind::Response),
            MonoTime::from_micros(5_001),
        ),
        None
    );
    assert!(wait.is_empty());
    assert_eq!(wait.pending_bytes(), 0);
}

// ============================================================================
// 3. Identity, Early Cancel Window (4096), Reconnect ID Reuse & TCP Epoch Rotation
// ============================================================================

#[test]
fn early_cancel_window_reconnect_id_reuse_and_tcp_epoch_isolation() {
    let mut s1 = SessionCallAdmission::new();
    let mut s2 = SessionCallAdmission::new();

    // Early cancel arrives before Call -> subsequent Call with same op_id is rejected as Cancelled.
    assert_eq!(
        s1.record_cancel(100, false),
        CancelRecordDecision::RecordedEarly
    );
    assert_eq!(
        s1.admit_operation(100, true, true, true, Some(0)),
        AdmitOpDecision::CancelledBeforeDispatch {
            deadline_elapsed: false
        }
    );
    assert_eq!(s1.in_flight_count(), 0);

    // Fill early-cancel window to exact cap (OPERATION_REORDER_WINDOW = 4096) relative to highest_seen (100):
    // entries 101..=4196 fit within the reorder window; 4197 is rejected cleanly as OutsideWindow.
    for op in 101..=(100 + OPERATION_REORDER_WINDOW) {
        assert_eq!(
            s1.record_cancel(op, false),
            CancelRecordDecision::RecordedEarly
        );
    }
    assert_eq!(s1.pending_cancel_count(), OPERATION_REORDER_WINDOW as usize);
    assert_eq!(
        s1.record_cancel(100 + OPERATION_REORDER_WINDOW + 1, false),
        CancelRecordDecision::OutsideWindow
    );

    // Reconnected session s2 reuses numeric op_id 100 cleanly with complete isolation!
    assert_eq!(
        s2.admit_operation(100, true, true, true, Some(0)),
        AdmitOpDecision::Admitted
    );
    assert_eq!(s2.in_flight_count(), 1);
    assert_eq!(
        s2.admit_operation(100, true, true, true, Some(0)),
        AdmitOpDecision::StaleOrDuplicate
    );
    s2.remove_in_flight(100);
    assert_eq!(s2.in_flight_count(), 0);

    // Same peer, different TCP connection (transport epoch rotation):
    // old connection fails/rotates epoch -> new connection starts fresh with epoch + 1.
    let mut tcp = OutboundAssociationCore::new(65535, 64, 16);
    let (k1, j1) = tcp.allocate_request_ids(0x2000, 1, 0x0010, None).unwrap();
    assert_eq!(k1.session_id, 65535);
    tcp.insert_pending(
        k1,
        j1,
        1,
        false,
        FineMonoTime::from_nanos(10_000_000),
        Some(FineMonoTime::from_nanos(1_000)),
    );
    // Wrap forces epoch rotation after pending drains (or on transport failure).
    assert!(tcp.needs_epoch_rotation(None));
    let failed = tcp.on_transport_failed(FineMonoTime::from_nanos(2_000));
    assert_eq!(failed, vec![(k1, j1)]);
    let _ = tcp
        .rotate_epoch(false, MonoTime::from_micros(2_000))
        .unwrap();

    let (k2, j2) = tcp.allocate_request_ids(0x2000, 1, 0x0010, None).unwrap();
    assert_eq!(k2.session_id, 1);
    tcp.insert_pending(
        k2,
        j2,
        1,
        false,
        FineMonoTime::from_nanos(10_000_000),
        Some(FineMonoTime::from_nanos(3_000)),
    );
    // Late reply from old connection (session_id 65535) cannot complete new request (session_id 1).
    assert_eq!(
        tcp.on_response(
            &wire_hdr(k1, message_type::RESPONSE, return_code::OK),
            FineMonoTime::from_nanos(4_000),
            FineMonoTime::from_nanos(4_000),
        ),
        OutboundResponseDecision::Ignored(ResponseMismatch::NoPendingSession)
    );
    assert!(matches!(
        tcp.on_response(
            &wire_hdr(k2, message_type::RESPONSE, return_code::OK),
            FineMonoTime::from_nanos(4_000),
            FineMonoTime::from_nanos(4_000),
        ),
        OutboundResponseDecision::Complete { job_id, .. } if job_id == j2
    ));
}

// ============================================================================
// 4. Session ID Wrap, Exhaustion, Client ID Quarantine, Ordinary E2E High-Water
// ============================================================================

#[test]
fn session_id_wrap_exhaustion_client_id_quarantine_and_e2e_timeout_once() {
    let mut ledger = ClientIdLedger::new();
    let t0 = MonoTime::from_micros(100);
    let cid = ledger.allocate_at(0x0100, 0x0100, t0).unwrap();
    assert_eq!(cid, 0x0100);

    // Release with datagram quarantine of 5_000us: unavailable at 5_099us, reusable at 5_100us.
    let until =
        ClientIdLedger::compute_quarantine_until(t0, MonoDuration::from_micros(5_000), None);
    assert_eq!(until, MonoTime::from_micros(5_100));
    ledger.release_at(cid, Some(until), t0);
    assert_eq!(
        ledger.allocate_at(0x0100, 0x0100, MonoTime::from_micros(5_099)),
        Err(ClientIdError::Exhausted)
    );
    assert_eq!(
        ledger.allocate_at(0x0100, 0x0100, MonoTime::from_micros(5_100)),
        Ok(cid)
    );
    ledger.release_at(cid, None, MonoTime::from_micros(5_100));
    // Re-allocating and releasing proves the single-ID pool returned to completely free.
    assert_eq!(
        ledger.allocate_at(0x0100, 0x0100, MonoTime::from_micros(5_100)),
        Ok(cid)
    );
    ledger.release_at(cid, None, MonoTime::from_micros(5_100));

    // Pending capacity exhaustion, Session ID wrap 65535 -> rotate_epoch -> 1, and Ordinary E2E high-water.
    let mut assoc = OutboundAssociationCore::new(65534, 2, 2);
    let (k1, j1) = assoc.allocate_request_ids(0x3000, 1, 0x0100, None).unwrap();
    assert_eq!(k1.session_id, 65534);
    assoc.insert_pending(
        k1,
        j1,
        1,
        false,
        FineMonoTime::from_nanos(50_000),
        Some(FineMonoTime::from_nanos(10)),
    );
    let (k2, j2) = assoc.allocate_request_ids(0x3000, 1, 0x0100, None).unwrap();
    assert_eq!(k2.session_id, 65535);
    assoc.insert_pending(
        k2,
        j2,
        1,
        false,
        FineMonoTime::from_nanos(50_000),
        Some(FineMonoTime::from_nanos(10)),
    );
    // Capacity full (max_pending = 2):
    assert_eq!(
        assoc.allocate_request_ids(0x3000, 1, 0x0100, None),
        Err(OutboundSubmitError::PendingCapacityFull)
    );
    // Drain both, then verify wrap requires epoch rotation and retires UDP socket with quarantine!
    let _ = assoc.expire_pending(FineMonoTime::from_nanos(50_000), &[]);
    assert!(assoc.needs_epoch_rotation(None));
    let retired1 = assoc
        .rotate_epoch(true, MonoTime::from_micros(10_000))
        .unwrap();
    assert_eq!(retired1, Some(1));
    assert_eq!(assoc.retired_count(), 1);
    assert!(!assoc.needs_epoch_rotation(None));

    // Ordinary Profile E2E high-water triggers DeferForRotation when pending non-empty!
    let sk = OrdinaryE2eStreamKey {
        service_id: 0x3000,
        method_id: 1,
        client_id: 0x0077,
    };
    let (ke, je) = assoc
        .allocate_request_ids(0x3000, 1, 0x0100, Some((sk, 10)))
        .unwrap();
    assoc.insert_pending(
        ke,
        je,
        1,
        false,
        FineMonoTime::from_nanos(90_000),
        Some(FineMonoTime::from_nanos(20)),
    );
    assert_eq!(
        assoc.classify_incoming(Some((sk, 10))),
        OutboundIncomingDecision::AlreadyPending
    );
    assert_eq!(
        assoc.classify_incoming(Some((sk, 9))),
        OutboundIncomingDecision::DeferForRotation
    );
    let _ = assoc.expire_pending(FineMonoTime::from_nanos(90_000), &[]);
    assert_eq!(
        assoc.classify_incoming(Some((sk, 9))),
        OutboundIncomingDecision::Proceed
    );
    assert!(assoc.needs_epoch_rotation(Some((sk, 9))));
    let _ = assoc
        .rotate_epoch(true, MonoTime::from_micros(20_000))
        .unwrap();
    // Third rotation hits max_retired == 2 quota!
    assert_eq!(
        assoc.rotate_epoch(true, MonoTime::from_micros(30_000)),
        Err(OutboundSubmitError::RetiredTransportQuota)
    );
    assert_eq!(
        assoc.reclaim_retired(MonoTime::from_micros(20_000)).len(),
        2
    );
    assert_eq!(assoc.retired_count(), 0);

    // Protected E2E slot: timeout steps NoNewData ONCE; repeated terminal never double-steps.
    let mut slot = CallSlotState::new(
        CallMode::RequestResponse,
        SendGate::RequireComplete,
        FineMonoTime::from_nanos(10_000),
        true,
    );
    assert_eq!(
        slot.decide_terminal(
            TerminalKind::Timeout,
            FineMonoTime::from_nanos(10_000),
            false
        ),
        Ok((TerminalKind::Timeout, E2eTimeoutEffect::StepNoNewDataOnce))
    );
    assert!(
        slot.decide_terminal(
            TerminalKind::Timeout,
            FineMonoTime::from_nanos(11_000),
            false
        )
        .is_err()
    );
}

// ============================================================================
// 5. Unified Reply Header Validation & FF Send-Wait Semantics
// ============================================================================

#[test]
fn unified_reply_header_validation_and_ff_send_wait_semantics() {
    assert_eq!(
        validate_reply_header(message_type::RESPONSE, return_code::OK),
        Ok(ReplyKind::Response)
    );
    assert_eq!(
        validate_reply_header(message_type::RESPONSE, return_code::NOT_OK),
        Ok(ReplyKind::Response)
    );
    assert_eq!(
        validate_reply_header(message_type::ERROR, return_code::NOT_OK),
        Ok(ReplyKind::Error)
    );
    assert_eq!(
        validate_reply_header(message_type::ERROR, return_code::OK),
        Err(ReplyHeaderError::ErrorWithOkCode)
    );
    for bad_rc in [return_code::TIMEOUT, return_code::NOT_REACHABLE] {
        assert_eq!(
            validate_reply_header(message_type::RESPONSE, bad_rc),
            Err(ReplyHeaderError::InternalOnlyReturnCode)
        );
        assert_eq!(
            validate_reply_header(message_type::ERROR, bad_rc),
            Err(ReplyHeaderError::InternalOnlyReturnCode)
        );
    }
    for bad_mt in [
        message_type::REQUEST,
        message_type::REQUEST_NO_RETURN,
        message_type::NOTIFICATION,
        0xff,
    ] {
        assert_eq!(
            validate_reply_header(bad_mt, return_code::OK),
            Err(ReplyHeaderError::InvalidMessageType)
        );
    }

    // FF remote SendWait: succeeds ONLY on send completion before deadline, fails on transport error.
    let mut ff_ok = CallSlotState::new(
        CallMode::FireAndForgetSendWait,
        SendGate::NotRequired,
        FineMonoTime::from_nanos(50_000),
        false,
    );
    assert_eq!(
        ff_ok.decide_send_complete(true, FineMonoTime::from_nanos(49_999)),
        Ok((TerminalKind::AcceptedSend, E2eTimeoutEffect::None))
    );
    assert!(
        ff_ok
            .decide_send_complete(true, FineMonoTime::from_nanos(49_999))
            .is_err()
    );

    let mut ff_err = CallSlotState::new(
        CallMode::FireAndForgetSendWait,
        SendGate::NotRequired,
        FineMonoTime::from_nanos(50_000),
        false,
    );
    assert_eq!(
        ff_err.decide_send_complete(false, FineMonoTime::from_nanos(49_999)),
        Ok((TerminalKind::TransportFailed, E2eTimeoutEffect::None))
    );

    // Outbound FF send completion verifies exact job_id and rejects unexpected reply.
    let mut assoc = OutboundAssociationCore::new(1, 16, 4);
    let (fk, fj) = assoc.allocate_request_ids(0x1000, 2, 0x0042, None).unwrap();
    assoc.insert_pending(fk, fj, 1, true, FineMonoTime::from_nanos(50_000), None);
    assert_eq!(
        assoc.on_ff_sent(fk, fj + 1, FineMonoTime::from_nanos(10_000)),
        OutboundFfSentDecision::Ignored
    );
    assert_eq!(
        assoc.on_response(
            &wire_hdr(fk, message_type::RESPONSE, return_code::OK),
            FineMonoTime::from_nanos(10_000),
            FineMonoTime::from_nanos(10_000),
        ),
        OutboundResponseDecision::Ignored(ResponseMismatch::NoResponseExpected)
    );
    assert_eq!(
        assoc.on_ff_sent(fk, fj, FineMonoTime::from_nanos(10_000)),
        OutboundFfSentDecision::Completed {
            key: fk,
            job_id: fj,
            terminal: TerminalKind::AcceptedSend,
        }
    );
}
