//! Pure offline deterministic simulation for Stage 4 protocol state machines:
//! - [`someipx_protocol::call`] (`CentralizedCallTable`, `SessionCallAdmission`, `SdkWaitTable`,
//!   `CallSlotState`, `validate_reply_header`, `SeenWindow`)
//! - [`someipx_protocol::outbound`] (`OutboundAssociationCore`, `ClientIdLedger`)
//! - [`someipx_protocol::direct`] (`DirectGrantCoordinator`, `DirectSubmitCore`, `DirectProviderCore`,
//!   `DetachedGrants`)
//! - Stage 3/4 Field Setter commit boundary ([`someipx_protocol::service::ServiceRegistry`])
//!
//! Zero OS sockets, zero Tokio, zero sleeps, zero wall-clock reads, and zero OS randomness.
//! Supports `SOMEIPX_SIM_SEEDS`, `SOMEIPX_SIM_STEPS`, `SOMEIPX_SIM_REPLAY_SEED`, and
//! `SOMEIPX_SIM_TIE_ORDER` (`fifo`, `lifo`, `seeded:<seed>`).

use someipx_protocol::call::{
    AdmitOpDecision, CallMode, CallSlotState, CancelRecordDecision, CentralizedCallRecord,
    CentralizedCallTable, CentralizedCleanupScope, E2eTimeoutEffect, OPERATION_REORDER_WINDOW,
    ReplyHeaderError, ReplyKind, SdkDeadlinePoll, SdkReplyInput, SdkWaitTable, SendGate,
    SessionCallAdmission, TerminalKind, validate_reply_header,
};
use someipx_protocol::direct::{
    DEFAULT_MAX_DIRECT_GRANTS, DETACHED_GRANTS_CAPACITY, DIRECT_ATTACH_FD_HOLD_MICROS,
    DetachedGrants, DirectAckRelease, DirectAckStatus, DirectCallerSlot, DirectCandidate,
    DirectClaimDecision, DirectClaimedReplyDecision, DirectCoordAction, DirectDetachCode,
    DirectExpiredFd, DirectFinishDecision, DirectGrantCoordinator, DirectGrantKey,
    DirectGrantMember, DirectPairOutcome, DirectPeerRole, DirectProposalInput, DirectProviderAdmit,
    DirectProviderCore, DirectProviderFinalAdmit, DirectRecheckFacts, DirectReplyAckDecision,
    DirectResourceRef, DirectRevokeScope, DirectRouteDecision, DirectSubmitCore,
};
use someipx_protocol::field::{ProviderFieldKey, ProviderFieldTracker};
use someipx_protocol::id::{DomainServiceKey, HandleId, ServiceKey, SessionId};
use someipx_protocol::outbound::{
    ClientIdError, ClientIdLedger, OrdinaryE2eStreamKey, OutboundAssociationCore,
    OutboundFfSentDecision, OutboundIncomingDecision, OutboundPendingKey, OutboundRejectedDecision,
    OutboundResponseDecision, OutboundSubmitError, OutboundWireHeader, ResponseMismatch,
};
use someipx_protocol::service::{
    DeclaredServiceContract, FieldSetterCommit, FieldSpec, RegistrationKind, ServiceRegistry,
    SessionRole,
};
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_sim::{
    EventQueue, Prng, ReplayRecorder, SimConfig, TieOrder, TraceEntry, TraceLog, VirtualClock,
};
use someipx_wire::protocol::{message_type, return_code};
use std::collections::{BTreeMap, BTreeSet};

fn svc(domain: &str, service_id: u16, instance_id: u16) -> DomainServiceKey {
    DomainServiceKey {
        domain: domain.to_owned(),
        service: ServiceKey {
            service: service_id,
            instance: instance_id,
            major: 1,
        },
    }
}

fn res_ref(session: u64, handle: u64) -> DirectResourceRef {
    DirectResourceRef {
        session_boot: 1,
        session_id: SessionId(session),
        session_generation: 1,
        handle: HandleId(handle),
    }
}

fn make_central_record(
    token: u64,
    caller: SessionId,
    operation: u64,
    handler: SessionId,
    deadline: MonoTime,
    mode: CallMode,
) -> CentralizedCallRecord {
    CentralizedCallRecord {
        token,
        caller,
        operation,
        handler,
        handler_handle: HandleId(2),
        handler_is_remote: false,
        service: svc("ecu", 0x1000, 1),
        method: 1,
        access_token: Some(HandleId(1)),
        field_handle: None,
        field_e2e: false,
        deadline,
        slot: CallSlotState::new(
            mode,
            SendGate::NotRequired,
            FineMonoTime::from_mono_time(deadline),
            false,
        ),
    }
}

fn wire_hdr(key: OutboundPendingKey, msg_type: u8, rc: u8) -> OutboundWireHeader {
    OutboundWireHeader {
        service_id: key.service_id,
        method_id: key.method_id,
        client_id: key.client_id,
        session_id: key.session_id,
        interface_version: 1,
        message_type: msg_type,
        return_code: rc,
    }
}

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

// ============================================================================
// 6. Direct Coordinator, Budget Boundaries, Soft-Drain, Hard Revoke & Field Setter
// ============================================================================

#[test]
fn direct_coordinator_lifecycle_budget_boundaries_soft_drain_and_field_setter_boundary() {
    let mut coord = DirectGrantCoordinator::new(0, 4, DEFAULT_MAX_DIRECT_GRANTS);
    let s = svc("ecu", 0x4000, 1);
    let make_input = |m_id: u16, ff: bool| DirectProposalInput {
        issuer_boot: 1,
        auth_gen: 1,
        platform_supports_direct: true,
        stopping: false,
        domain_offline: false,
        local_available: true,
        method_paused: false,
        caller: SessionId(2),
        provider: SessionId(1),
        caller_is_local_alive: true,
        provider_is_sole_local_alive: true,
        both_have_peer_identity: true,
        service: s.clone(),
        minor: 0,
        token_resource: res_ref(2, 10),
        provider_resource: res_ref(1, 20),
        candidates: vec![DirectCandidate {
            member: DirectGrantMember::Method {
                id: m_id,
                fire_and_forget: ff,
            },
            policy_allowed: true,
        }],
    };
    let ok_recheck = DirectRecheckFacts {
        stopping: false,
        current_auth_gen: 1,
        method_paused: false,
        domain_offline: false,
        caller_alive: true,
        provider_alive: true,
        local_available: true,
        sole_provider_valid: true,
        token_valid: true,
        member_valid: true,
    };
    let t0 = MonoTime::from_micros(1_000);
    let hold = MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);

    // 1. Propose then revoke while Planned -> zero NotifyDetach emitted!
    let p_rev = coord.propose_for_token(make_input(1, false));
    assert_eq!(p_rev.len(), 1);
    let (cnt, acts) = coord.revoke_scope(
        DirectRevokeScope::Grant {
            key: p_rev[0].key,
            generation: p_rev[0].generation,
        },
        DirectDetachCode::Cancelled,
        false,
    );
    assert_eq!(cnt, 1);
    assert!(
        !acts
            .iter()
            .any(|a| matches!(a, DirectCoordAction::NotifyDetach { .. }))
    );
    assert_eq!(
        coord.finish_attachment(
            p_rev[0].key,
            p_rev[0].generation,
            1,
            ok_recheck,
            DirectPairOutcome::Created,
            t0,
            hold,
        ),
        DirectFinishDecision::Aborted
    );

    // 2. Socketpair creation failure -> Aborted without NotifyDetach.
    let p_fail = coord.propose_for_token(make_input(1, false));
    assert_eq!(
        coord.finish_attachment(
            p_fail[0].key,
            p_fail[0].generation,
            1,
            ok_recheck,
            DirectPairOutcome::Failed,
            t0,
            hold,
        ),
        DirectFinishDecision::Aborted
    );
    assert_eq!(coord.grant_count(), 0);

    // 3. Active grant + duplicate/wrong-direction ACK + 5s FD hold expiry keeps grant active!
    let p_ok = coord.propose_for_token(make_input(1, false));
    let dec = coord.finish_attachment(
        p_ok[0].key,
        p_ok[0].generation,
        1,
        ok_recheck,
        DirectPairOutcome::Created,
        t0,
        hold,
    );
    assert!(matches!(
        dec,
        DirectFinishDecision::Deliver {
            send_fds: true,
            first_role: DirectPeerRole::Provider,
            second_role: DirectPeerRole::Caller,
            ..
        }
    ));
    assert_eq!(
        coord.handle_attach_ack(SessionId(99), p_ok[0].key, p_ok[0].generation),
        DirectAckRelease {
            release_provider_fd: false,
            release_caller_fd: false,
        }
    );
    assert_eq!(
        coord.handle_attach_ack(SessionId(1), p_ok[0].key, p_ok[0].generation),
        DirectAckRelease {
            release_provider_fd: true,
            release_caller_fd: false,
        }
    );
    // Duplicate provider ACK is a no-op; caller FD still held until 5s expiry!
    assert_eq!(
        coord.handle_attach_ack(SessionId(1), p_ok[0].key, p_ok[0].generation),
        DirectAckRelease {
            release_provider_fd: false,
            release_caller_fd: false,
        }
    );
    assert_eq!(coord.unacked_fd_count(), 1);
    assert!(
        coord
            .expire_unacked_fds(MonoTime::from_micros(
                1_000 + DIRECT_ATTACH_FD_HOLD_MICROS - 1
            ))
            .is_empty()
    );
    let dropped =
        coord.expire_unacked_fds(MonoTime::from_micros(1_000 + DIRECT_ATTACH_FD_HOLD_MICROS));
    assert_eq!(
        dropped,
        vec![DirectExpiredFd {
            key: p_ok[0].key,
            generation: p_ok[0].generation,
            provider_unacked: false,
            caller_unacked: true,
        }]
    );
    assert_eq!(coord.unacked_fd_count(), 0);
    assert_eq!(
        coord.grant_count(),
        1,
        "FD hold expiry must NOT revoke active grant"
    );

    // 4. Trace soft-drain (`drain = true`) transitions Active -> Draining
    //    (preserving grant identity for subsequent hard revocation), emits
    //    ReleaseHeldFds + NotifyDetach { drain: true }, and can be overridden
    //    by a subsequent hard revocation (`drain = false`) emitting
    //    DropEndpoints + NotifyDetach { drain: false } to both peers!
    let (drained_cnt, drain_acts) = coord.revoke_scope(
        DirectRevokeScope::ServiceMethodsOnly { service_id: 0x4000 },
        DirectDetachCode::Cancelled,
        true,
    );
    assert_eq!(drained_cnt, 1);
    assert_eq!(coord.grant_count(), 0);
    assert_eq!(coord.iter().filter(|(_, g)| g.is_draining()).count(), 1);
    assert!(
        drain_acts
            .iter()
            .any(|a| matches!(a, DirectCoordAction::ReleaseHeldFds { .. }))
    );
    assert!(
        drain_acts
            .iter()
            .any(|a| matches!(a, DirectCoordAction::NotifyDetach { drain: true, .. }))
    );
    let (hard_cnt, hard_acts) = coord.revoke_scope(
        DirectRevokeScope::Grant {
            key: p_ok[0].key,
            generation: p_ok[0].generation,
        },
        DirectDetachCode::Cancelled,
        false,
    );
    assert_eq!(hard_cnt, 1);
    assert_eq!(coord.iter().filter(|(_, g)| g.is_draining()).count(), 0);
    assert!(
        hard_acts
            .iter()
            .any(|a| matches!(a, DirectCoordAction::DropEndpoints { .. }))
    );
    assert_eq!(
        hard_acts
            .iter()
            .filter(|a| matches!(a, DirectCoordAction::NotifyDetach { drain: false, .. }))
            .count(),
        2
    );
    coord.check_invariants().unwrap();

    // 5. Soft-drain clean caller completion (`StaleHandle`) retires silently
    //    without emitting a racing hard detach to the provider.
    let p_clean = coord.propose_for_token(make_input(1, false));
    assert!(matches!(
        coord.finish_attachment(
            p_clean[0].key,
            p_clean[0].generation,
            1,
            ok_recheck,
            DirectPairOutcome::Created,
            t0,
            hold,
        ),
        DirectFinishDecision::Deliver { .. }
    ));
    let _ = coord.revoke_scope(
        DirectRevokeScope::ServiceMethodsOnly { service_id: 0x4000 },
        DirectDetachCode::Cancelled,
        true,
    );
    assert_eq!(coord.iter().filter(|(_, g)| g.is_draining()).count(), 1);
    let retire_acts = coord
        .handle_peer_detach(
            SessionId(2),
            p_clean[0].key,
            p_clean[0].generation,
            DirectDetachCode::StaleHandle,
        )
        .unwrap();
    assert_eq!(
        retire_acts,
        vec![DirectCoordAction::DropEndpoints {
            key: p_clean[0].key
        }]
    );
    assert_eq!(coord.iter().filter(|(_, g)| g.is_draining()).count(), 0);
    coord.check_invariants().unwrap();

    // Part B: DirectSubmitCore exact budget (-1 / == / +1), soft-drain vs new calls,
    //         per-generation queued writes, claimed-call termination authority
    //         (timeout, hard revoke, EOF-after-deadline), reserve-before-ACK,
    //         premature/lost ReplyAck, DetachedGrants capacity, and
    //         DirectProviderCore hard revoke overriding soft peer-detach drain!
    let mut sub = DirectSubmitCore::new(200, 100, 50);
    let gkey = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 1,
    };
    let gkey2 = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 2,
    };
    assert!(sub.install_grant(
        1,
        Some(DirectCallerSlot {
            key: gkey,
            token_handle: HandleId(10),
            methods: BTreeSet::from([1, 2]),
            fire_and_forget: BTreeSet::from([2]),
            active: true,
            draining: false,
        }),
    ));
    assert!(sub.install_grant(
        2,
        Some(DirectCallerSlot {
            key: gkey2,
            token_handle: HandleId(10),
            methods: BTreeSet::from([3]),
            fire_and_forget: BTreeSet::new(),
            active: true,
            draining: false,
        }),
    ));
    // Exact budget contrast: 100 (<=200 OK), 200 (==200 OK), 300 (>200 Err)!
    assert!(
        sub.admit_call(1, gkey, 1, MonoTime::from_micros(5_000), false)
            .is_ok()
    );
    assert!(
        sub.admit_call(2, gkey, 1, MonoTime::from_micros(5_000), false)
            .is_ok()
    );
    assert_eq!(sub.pending_bytes(), 200);
    assert!(
        sub.admit_call(3, gkey, 1, MonoTime::from_micros(5_000), false)
            .is_err()
    );
    assert!(sub.mark_call_sent(1, 1));
    assert!(sub.mark_call_sent(2, 1));

    // Begin soft-drain: new uncommitted calls fall back to centralized; an in-progress
    // E2E call whose counter already advanced may still drain on the open socketpair,
    // while once the grant is detached/closed, E2E-prepared calls reject without replay.
    assert!(sub.begin_soft_drain(1));
    assert_eq!(
        sub.check_caller_route(1, gkey, 1, false),
        DirectRouteDecision::FallbackCentralized
    );
    assert_eq!(
        sub.check_caller_route(1, gkey, 1, true),
        DirectRouteDecision::Admit { is_ff: false }
    );
    assert_eq!(
        sub.check_caller_route(999, gkey, 1, true),
        DirectRouteDecision::RejectClosedAfterE2e
    );
    assert_eq!(sub.try_complete_soft_drain(1), None);

    // Sibling generation 2 queued write does NOT block generation 1 soft-drain once gen 1 finishes.
    sub.record_write_queued(2);

    assert_eq!(
        sub.claim_reply_waiter(1, 1),
        DirectClaimDecision::Claimed { key: gkey }
    );
    assert_eq!(
        sub.complete_claimed_reply(
            1,
            1,
            message_type::RESPONSE,
            return_code::OK,
            true,
            MonoTime::from_micros(1_000),
        ),
        DirectClaimedReplyDecision::BodyRejected {
            ack: DirectAckStatus::ResourceExhausted,
        }
    );
    assert_eq!(
        sub.abort_claimed_reply(1, 1, MonoTime::from_micros(1_000)),
        None
    );

    assert_eq!(
        sub.claim_reply_waiter(1, 2),
        DirectClaimDecision::Claimed { key: gkey }
    );
    assert_eq!(
        sub.complete_claimed_reply(
            1,
            2,
            message_type::ERROR,
            return_code::OK,
            false,
            MonoTime::from_micros(1_000),
        ),
        DirectClaimedReplyDecision::InvalidHeader {
            ack: DirectAckStatus::Rejected,
        }
    );
    assert_eq!(
        sub.try_complete_soft_drain(1),
        None,
        "in-flight reply guard still active"
    );
    assert_eq!(
        sub.abort_claimed_reply(1, 2, MonoTime::from_micros(1_000)),
        None
    );
    assert_eq!(sub.try_complete_soft_drain(1), Some((false, false)));
    sub.record_write_finished(2);
    assert_eq!(sub.pending_bytes(), 0);

    // Claimed-call termination authority:
    // (a) Timeout while claimed terminates immediately and subsequent body gets AlreadyTerminated.
    assert!(
        sub.admit_call(10, gkey2, 2, MonoTime::from_micros(5_000), true)
            .is_ok()
    );
    assert!(sub.mark_call_sent(10, 2));
    assert_eq!(
        sub.claim_reply_waiter(2, 10),
        DirectClaimDecision::Claimed { key: gkey2 }
    );
    assert_eq!(
        sub.expire_call(10, MonoTime::from_micros(5_000)),
        Some((2, E2eTimeoutEffect::StepNoNewDataOnce))
    );
    assert_eq!(
        sub.complete_claimed_reply(
            2,
            10,
            message_type::RESPONSE,
            return_code::OK,
            false,
            MonoTime::from_micros(5_500),
        ),
        DirectClaimedReplyDecision::AlreadyTerminated {
            ack: DirectAckStatus::StaleHandle,
        }
    );
    assert_eq!(
        sub.abort_claimed_reply(2, 10, MonoTime::from_micros(5_500)),
        None
    );

    // (b) Mid-body EOF after deadline normalizes to Timeout (stepping E2E once).
    assert!(
        sub.admit_call(11, gkey2, 2, MonoTime::from_micros(6_000), true)
            .is_ok()
    );
    assert!(sub.mark_call_sent(11, 2));
    assert_eq!(
        sub.claim_reply_waiter(2, 11),
        DirectClaimDecision::Claimed { key: gkey2 }
    );
    assert_eq!(
        sub.abort_claimed_reply(2, 11, MonoTime::from_micros(6_100)),
        Some((TerminalKind::Timeout, E2eTimeoutEffect::StepNoNewDataOnce))
    );

    // (c) Hard revocation while claimed terminates immediately and subsequent body gets StaleHandle.
    assert!(
        sub.admit_call(12, gkey2, 2, MonoTime::from_micros(9_000), false)
            .is_ok()
    );
    assert!(sub.mark_call_sent(12, 2));
    assert_eq!(
        sub.claim_reply_waiter(2, 12),
        DirectClaimDecision::Claimed { key: gkey2 }
    );
    let (empty_after_detach, detached_calls, _) = sub.detach_grant(2);
    assert!(empty_after_detach);
    assert_eq!(detached_calls, vec![12]);
    assert_eq!(
        sub.complete_claimed_reply(
            2,
            12,
            message_type::RESPONSE,
            return_code::OK,
            false,
            MonoTime::from_micros(6_200),
        ),
        DirectClaimedReplyDecision::AlreadyTerminated {
            ack: DirectAckStatus::StaleHandle,
        }
    );
    assert_eq!(
        sub.abort_claimed_reply(2, 12, MonoTime::from_micros(6_200)),
        None
    );
    assert_eq!(sub.pending_bytes(), 0);

    // Premature ReplyAck before mark_ack_sent -> PrematureAck, bytes released to 0.
    assert!(sub.admit_ack(50, 9).is_ok());
    assert_eq!(
        sub.on_reply_ack(9, 50, DirectAckStatus::Accepted),
        DirectReplyAckDecision::PrematureAck
    );
    assert_eq!(sub.pending_bytes(), 0);

    // Provider soft peer-detach vs hard authority revoke overriding soft drain.
    let mut prov = DirectProviderCore::new();
    prov.install_slot(1, gkey, BTreeSet::from([1, 2]));
    assert!(prov.close_peer_detached(1));
    assert_eq!(
        prov.admit_request(1, 10, 2, true, Some(false), false, true),
        DirectProviderAdmit::Admit { key: gkey }
    );
    assert_eq!(
        prov.final_admit(1, gkey, 10, 2, true, false, true, true),
        DirectProviderFinalAdmit::Execute
    );
    // Hard authority revoke immediately blocks even queued FF execution!
    prov.detach_slot(1, true);
    assert_eq!(
        prov.final_admit(1, gkey, 10, 2, true, false, false, true),
        DirectProviderFinalAdmit::DropSilent
    );

    // DetachedGrants bounded capacity (4096).
    let mut dg = DetachedGrants::default();
    for g in 1..=(DETACHED_GRANTS_CAPACITY as u64 + 10) {
        dg.record(g);
    }
    assert_eq!(dg.len(), DETACHED_GRANTS_CAPACITY);
    assert!(dg.maybe_evicted(1));
    assert!(!dg.maybe_evicted(DETACHED_GRANTS_CAPACITY as u64 + 10));

    // Part C: Stage 3 Field Setter commit boundary (delayed success, unregister, temp offer loss, old session).
    let mut reg = ServiceRegistry::new(16);
    let mut actions = Vec::new();
    let mut removed = Vec::new();
    let empty_calls = BTreeSet::new();
    let empty_contracts = BTreeSet::new();
    let fs = svc("ecu", 0x5000, 1);
    let p1 = SessionId(1);
    let p2 = SessionId(2);
    let contract = DeclaredServiceContract {
        minor: 1,
        required_methods: BTreeSet::from([1]),
        required_fields: BTreeSet::from([FieldSpec {
            getter: Some(0x10),
            setter: Some(0x11),
            notifier: Some(0x8001),
        }]),
        has_ordinary_events: false,
        has_any_events: true,
    };
    let mut contract_p2 = contract.clone();
    contract_p2.required_methods.insert(2);
    reg.ensure_session(
        p1,
        SessionRole::Local,
        BTreeMap::from([(fs.clone(), contract)]),
        BTreeMap::new(),
    );
    reg.ensure_session(
        p2,
        SessionRole::Local,
        BTreeMap::from([(fs.clone(), contract_p2)]),
        BTreeMap::new(),
    );
    reg.register_provide(
        HandleId(1),
        p1,
        fs.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(2),
        p1,
        RegistrationKind::Method {
            service: fs.clone(),
            method: 1,
        },
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(3),
        p1,
        RegistrationKind::Field {
            service: fs.clone(),
            field_id: 1,
            spec: FieldSpec {
                getter: Some(0x10),
                setter: Some(0x11),
                notifier: Some(0x8001),
            },
            initialized: true,
            has_e2e: false,
            active_setter: None,
        },
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    assert!(reg.local_available(&fs));

    // 1. Delayed Field Setter reply while offered -> CommitAndNotify.
    assert!(
        reg.resolve_method_target(&fs, 0x11, false, false, 101)
            .is_ok()
    );
    assert!(matches!(
        reg.complete_field_setter(HandleId(3), 101, p1, return_code::OK, false),
        FieldSetterCommit::CommitAndNotify {
            notifier: 0x8001,
            ..
        }
    ));

    // 2. Wrong responder session or timed-out setter reply -> DoNotCommit.
    assert!(
        reg.resolve_method_target(&fs, 0x11, false, false, 102)
            .is_ok()
    );
    assert_eq!(
        reg.complete_field_setter(HandleId(3), 102, p2, return_code::OK, false),
        FieldSetterCommit::DoNotCommit
    );
    assert!(
        reg.resolve_method_target(&fs, 0x11, false, false, 103)
            .is_ok()
    );
    assert_eq!(
        reg.complete_field_setter(HandleId(3), 103, p1, return_code::OK, true),
        FieldSetterCommit::DoNotCommit
    );

    // 3. Temporary collaborative Offer loss (p2 joins Provide without registering method) -> CommitSilent!
    assert!(
        reg.resolve_method_target(&fs, 0x11, false, false, 104)
            .is_ok()
    );
    reg.register_provide(
        HandleId(4),
        p2,
        fs.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    assert!(!reg.local_available(&fs));
    assert_eq!(
        reg.complete_field_setter(HandleId(3), 104, p1, return_code::OK, false),
        FieldSetterCommit::CommitSilent
    );

    // 4. Late reply after Field unregister -> DoNotCommit!
    let _ = reg.release(
        p1,
        HandleId(3),
        &empty_calls,
        &empty_contracts,
        &mut actions,
    );
    assert_eq!(
        reg.complete_field_setter(HandleId(3), 104, p1, return_code::OK, false),
        FieldSetterCommit::DoNotCommit
    );

    // 5. SDK-side SessionBindingId isolation across disconnect/reconnect with identical numeric HandleId.
    let mut tracker = ProviderFieldTracker::new();
    let fkey = ProviderFieldKey {
        service: fs.service,
        getter: Some(0x10),
        setter: Some(0x11),
        notifier: Some(0x8001),
    };
    let (reg_id, bind1) = tracker.register(fkey, HandleId(3), true);
    let old_tok = tracker
        .begin_commit(fkey, reg_id, bind1, HandleId(3))
        .unwrap();
    let _ = tracker.detach_handle(fkey, reg_id).unwrap();
    let bind2 = tracker.rebind_handle(fkey, reg_id, HandleId(3)).unwrap();
    assert_ne!(bind1, bind2);
    assert!(
        !tracker.should_emit_setter_update(old_tok),
        "old SDK session setter reply must never commit after reconnect"
    );
}

// ============================================================================
// 7. Seeded Multi-Step Simulation, Normalized Trace Replay & Zero-Baseline Check
// ============================================================================

#[derive(Clone, Debug)]
enum SimEv {
    CentralizedReply {
        token: u64,
        provider: SessionId,
        msg_type: u8,
        rc: u8,
    },
    CentralizedCancel {
        caller: SessionId,
        op: u64,
    },
    OutboundSent {
        key: OutboundPendingKey,
        job_id: u64,
    },
    OutboundReply {
        key: OutboundPendingKey,
        received_at: FineMonoTime,
        msg_type: u8,
        rc: u8,
    },
    DirectFinish {
        key: DirectGrantKey,
        generation: u64,
        auth_gen: u64,
        outcome: DirectPairOutcome,
    },
    DirectReply {
        generation: u64,
        op_id: u64,
        msg_type: u8,
        rc: u8,
        body_rejected: bool,
    },
    DirectCancel {
        op_id: u64,
    },
    DirectReplyAck {
        generation: u64,
        op_id: u64,
        status: DirectAckStatus,
    },
}

struct Stage4SimWorld {
    clock: VirtualClock,
    queue: EventQueue<SimEv>,
    central_calls: CentralizedCallTable,
    admissions: BTreeMap<SessionId, SessionCallAdmission>,
    sdk_wait: SdkWaitTable,
    outbound: OutboundAssociationCore,
    client_ids: ClientIdLedger,
    active_cid: Option<u16>,
    direct_coord: DirectGrantCoordinator,
    direct_submit: DirectSubmitCore,
    direct_provider: DirectProviderCore,
    next_token: u64,
    next_op: u64,
    auth_gen: u64,
    active_direct_grants: Vec<(DirectGrantKey, u64)>,
    submitted_central: BTreeMap<u64, u32>,
    submitted_direct: BTreeMap<u64, u32>,
    submitted_direct_acks: BTreeMap<u64, u32>,
    trace: TraceLog,
}

impl Stage4SimWorld {
    fn new(tie_order: TieOrder) -> Self {
        let mut admissions = BTreeMap::new();
        admissions.insert(SessionId(1), SessionCallAdmission::new());
        admissions.insert(SessionId(2), SessionCallAdmission::new());
        let mut client_ids = ClientIdLedger::new();
        let active_cid = client_ids.allocate_at(0x0100, 0x01ff, MonoTime::ZERO).ok();
        Self {
            clock: VirtualClock::new(),
            queue: EventQueue::new(tie_order),
            central_calls: CentralizedCallTable::new(),
            admissions,
            sdk_wait: SdkWaitTable::new(16 * 1024),
            outbound: OutboundAssociationCore::new(1, 256, 64),
            client_ids,
            active_cid,
            direct_coord: DirectGrantCoordinator::new(0, 4, DEFAULT_MAX_DIRECT_GRANTS),
            direct_submit: DirectSubmitCore::new(1024, 128, 64),
            direct_provider: DirectProviderCore::new(),
            next_token: 1,
            next_op: 1,
            auth_gen: 1,
            active_direct_grants: Vec::new(),
            submitted_central: BTreeMap::new(),
            submitted_direct: BTreeMap::new(),
            submitted_direct_acks: BTreeMap::new(),
            trace: TraceLog::new(),
        }
    }

    fn record_trace(
        &mut self,
        step: usize,
        node: &str,
        identity: String,
        action: &str,
        outcome: &str,
    ) {
        self.trace.record(TraceEntry {
            step,
            node: node.to_owned(),
            time: self.clock.now(),
            identity,
            action: action.to_owned(),
            outcome: outcome.to_owned(),
            resources: BTreeMap::from([
                ("central_calls".into(), self.central_calls.len() as u64),
                ("sdk_wait".into(), self.sdk_wait.len() as u64),
                (
                    "outbound_pending".into(),
                    self.outbound.pending_len() as u64,
                ),
                (
                    "retired_outbound".into(),
                    self.outbound.retired_count() as u64,
                ),
                (
                    "direct_grants".into(),
                    self.direct_coord.grant_count() as u64,
                ),
                (
                    "unacked_fds".into(),
                    self.direct_coord.unacked_fd_count() as u64,
                ),
                (
                    "direct_pending_bytes".into(),
                    self.direct_submit.pending_bytes() as u64,
                ),
            ]),
        });
    }

    fn assert_invariants(&self, replay: &ReplayRecorder) {
        replay.assert_or_report(
            self.central_calls.check_invariants().is_ok(),
            "CentralizedCallTable invariants failed",
        );
        replay.assert_or_report(
            self.direct_coord.check_invariants().is_ok(),
            "DirectGrantCoordinator invariants failed",
        );
        for (&tok, &completions) in &self.submitted_central {
            replay.assert_or_report(
                completions <= 1,
                format!("centralized call token={tok} completed {completions} times"),
            );
        }
        for (&op, &completions) in &self.submitted_direct {
            replay.assert_or_report(
                completions <= 1,
                format!("direct call op={op} completed {completions} times"),
            );
        }
        for (&op, &completions) in &self.submitted_direct_acks {
            replay.assert_or_report(
                completions <= 1,
                format!("direct ack op={op} completed {completions} times"),
            );
        }
        let expected_in_flight: usize = self
            .admissions
            .values()
            .map(SessionCallAdmission::in_flight_count)
            .sum();
        replay.assert_or_report(
            expected_in_flight == self.central_calls.len(),
            format!(
                "in_flight_ops ({expected_in_flight}) != central_calls ({})",
                self.central_calls.len()
            ),
        );
    }

    fn drain_due_events(&mut self, step: usize, replay: &ReplayRecorder) {
        while let Some(ev) = self.queue.pop_due(self.clock.now()) {
            match ev.payload {
                SimEv::CentralizedReply {
                    token,
                    provider,
                    msg_type,
                    rc,
                } => {
                    let outcome = match validate_reply_header(msg_type, rc) {
                        Err(_) => "invalid_reply_header",
                        Ok(reply_kind) => {
                            if let Some(term) = self.central_calls.complete_reply(
                                token,
                                provider,
                                reply_kind,
                                self.clock.now(),
                            ) {
                                if let Some(adm) = self.admissions.get_mut(&term.record.caller) {
                                    adm.remove_in_flight(term.record.operation);
                                }
                                let _ = self.sdk_wait.complete(
                                    term.record.operation,
                                    SdkReplyInput::Success(reply_kind),
                                    self.clock.now(),
                                );
                                *self.submitted_central.entry(token).or_insert(0) += 1;
                                if term.terminal == TerminalKind::Timeout {
                                    "expired_on_reply"
                                } else {
                                    "completed"
                                }
                            } else {
                                "stale"
                            }
                        }
                    };
                    self.record_trace(step, "central", format!("tok={token}"), "reply", outcome);
                }
                SimEv::CentralizedCancel { caller, op } => {
                    let outcome = if let Some(term) =
                        self.central_calls
                            .cancel_by_caller_op(caller, op, false, self.clock.now())
                    {
                        if let Some(adm) = self.admissions.get_mut(&caller) {
                            adm.remove_in_flight(op);
                        }
                        let _ = self.sdk_wait.complete(
                            op,
                            SdkReplyInput::Error(TerminalKind::Cancelled),
                            self.clock.now(),
                        );
                        *self.submitted_central.entry(term.record.token).or_insert(0) += 1;
                        "cancelled"
                    } else {
                        "cancel_miss"
                    };
                    self.record_trace(step, "central", format!("op={op}"), "cancel", outcome);
                }
                SimEv::OutboundSent { key, job_id } => {
                    let ok = self.outbound.mark_send_completed(
                        key,
                        job_id,
                        FineMonoTime::from_mono_time(self.clock.now()),
                    );
                    self.record_trace(
                        step,
                        "outbound",
                        format!("sid={}", key.session_id),
                        "sent",
                        if ok { "marked_sent" } else { "stale_sent" },
                    );
                }
                SimEv::OutboundReply {
                    key,
                    received_at,
                    msg_type,
                    rc,
                } => {
                    let dec = self.outbound.on_response(
                        &wire_hdr(key, msg_type, rc),
                        received_at,
                        FineMonoTime::from_mono_time(self.clock.now()),
                    );
                    let outcome = match dec {
                        OutboundResponseDecision::Complete { .. } => "complete",
                        OutboundResponseDecision::Ignored(
                            ResponseMismatch::BeforeSendCompleted,
                        ) => "ignored_before_write",
                        OutboundResponseDecision::Ignored(_) => "ignored",
                    };
                    self.record_trace(
                        step,
                        "outbound",
                        format!("sid={}", key.session_id),
                        "response",
                        outcome,
                    );
                }
                SimEv::DirectFinish {
                    key,
                    generation,
                    auth_gen,
                    outcome,
                } => {
                    let recheck = DirectRecheckFacts {
                        stopping: false,
                        current_auth_gen: self.auth_gen,
                        method_paused: false,
                        domain_offline: false,
                        caller_alive: true,
                        provider_alive: true,
                        local_available: true,
                        sole_provider_valid: true,
                        token_valid: true,
                        member_valid: true,
                    };
                    let dec = self.direct_coord.finish_attachment(
                        key,
                        generation,
                        auth_gen,
                        recheck,
                        outcome,
                        self.clock.now(),
                        MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS),
                    );
                    let label = match dec {
                        DirectFinishDecision::Deliver { .. } => {
                            if !self.direct_submit.is_closed() {
                                self.direct_submit.install_grant(
                                    generation,
                                    Some(DirectCallerSlot {
                                        key,
                                        token_handle: HandleId(10),
                                        methods: BTreeSet::from([1, 2]),
                                        fire_and_forget: BTreeSet::from([2]),
                                        active: true,
                                        draining: false,
                                    }),
                                );
                                self.direct_provider.install_slot(
                                    generation,
                                    key,
                                    BTreeSet::from([1, 2]),
                                );
                                self.active_direct_grants.push((key, generation));
                            }
                            "delivered"
                        }
                        DirectFinishDecision::Aborted => "aborted",
                    };
                    self.record_trace(
                        step,
                        "direct",
                        format!("gen={generation}"),
                        "finish_attach",
                        label,
                    );
                }
                SimEv::DirectReply {
                    generation,
                    op_id,
                    msg_type,
                    rc,
                    body_rejected,
                } => {
                    let outcome = match self.direct_submit.claim_reply_waiter(generation, op_id) {
                        DirectClaimDecision::Early => "early_ignored",
                        DirectClaimDecision::Missing => "missing",
                        DirectClaimDecision::Claimed { .. } => {
                            let eval = self.direct_submit.complete_claimed_reply(
                                generation,
                                op_id,
                                msg_type,
                                rc,
                                body_rejected,
                                self.clock.now(),
                            );
                            let _ = self.direct_submit.abort_claimed_reply(
                                generation,
                                op_id,
                                self.clock.now(),
                            );
                            if !matches!(eval, DirectClaimedReplyDecision::AlreadyTerminated { .. })
                            {
                                *self.submitted_direct.entry(op_id).or_insert(0) += 1;
                            }
                            match eval {
                                DirectClaimedReplyDecision::AlreadyTerminated { .. } => {
                                    "already_terminated"
                                }
                                DirectClaimedReplyDecision::ReadyToCommit { .. } => "committed",
                                DirectClaimedReplyDecision::BodyRejected { .. } => "body_rejected",
                                DirectClaimedReplyDecision::Expired { .. } => "expired",
                                DirectClaimedReplyDecision::InvalidHeader { .. } => {
                                    "invalid_header"
                                }
                            }
                        }
                    };
                    self.record_trace(step, "direct", format!("op={op_id}"), "reply", outcome);
                }
                SimEv::DirectCancel { op_id } => {
                    let outcome = if let Some(grant_gen) =
                        self.direct_submit.cancel_call(op_id, self.clock.now())
                    {
                        self.direct_provider.record_cancel(grant_gen, op_id);
                        *self.submitted_direct.entry(op_id).or_insert(0) += 1;
                        "cancelled"
                    } else {
                        "cancel_miss"
                    };
                    self.record_trace(step, "direct", format!("op={op_id}"), "cancel", outcome);
                }
                SimEv::DirectReplyAck {
                    generation,
                    op_id,
                    status,
                } => {
                    let dec = self.direct_submit.on_reply_ack(generation, op_id, status);
                    if !matches!(dec, DirectReplyAckDecision::Ignored) {
                        *self.submitted_direct_acks.entry(op_id).or_insert(0) += 1;
                    }
                    let outcome = match dec {
                        DirectReplyAckDecision::Accepted => "ack_accepted",
                        DirectReplyAckDecision::StaleHandle => "ack_stale",
                        DirectReplyAckDecision::ResourceExhausted => "ack_exhausted",
                        DirectReplyAckDecision::Rejected => "ack_rejected",
                        DirectReplyAckDecision::PrematureAck => "ack_premature",
                        DirectReplyAckDecision::Ignored => "ack_ignored",
                    };
                    self.record_trace(step, "direct", format!("ack={op_id}"), "reply_ack", outcome);
                }
            }
            self.assert_invariants(replay);
        }
    }
}

fn run_seeded_stage4_simulation(seed: u64, steps: usize, tie_order: TieOrder) -> TraceLog {
    let mut rng = Prng::new(seed);
    let mut replay = ReplayRecorder::new(seed, tie_order);
    let mut world = Stage4SimWorld::new(tie_order);

    for step in 0..steps {
        let roll = rng.range(100);
        match roll {
            0..=24 => {
                // Submit centralized call + schedule racing reply and/or cancel.
                let caller = SessionId(1);
                let provider = SessionId(2);
                let op = world.next_op;
                world.next_op += 1;
                if world.admissions.get_mut(&caller).unwrap().admit_operation(
                    op,
                    true,
                    true,
                    true,
                    Some(0),
                ) == AdmitOpDecision::Admitted
                {
                    let tok = world.next_token;
                    world.next_token += 1;
                    let timeout_us = 100 + rng.range_inclusive_u64(0, 500);
                    let dl = world
                        .clock
                        .now()
                        .saturating_add(MonoDuration::from_micros(timeout_us));
                    world.central_calls.insert(make_central_record(
                        tok,
                        caller,
                        op,
                        provider,
                        dl,
                        CallMode::RequestResponse,
                    ));
                    world.sdk_wait.insert_method(op, 64, dl, rng.bool_pct(40));
                    world.submitted_central.insert(tok, 0);
                    let reply_delay = rng.range_inclusive_u64(0, 600);
                    let reply_at = world
                        .clock
                        .now()
                        .saturating_add(MonoDuration::from_micros(reply_delay));
                    let (mt, rc) = match rng.range(5) {
                        0 => (message_type::ERROR, return_code::NOT_OK),
                        1 => (message_type::ERROR, return_code::OK),
                        _ => (message_type::RESPONSE, return_code::OK),
                    };
                    world.queue.schedule(
                        reply_at,
                        SimEv::CentralizedReply {
                            token: tok,
                            provider,
                            msg_type: mt,
                            rc,
                        },
                    );
                    if rng.bool_pct(35) {
                        let cancel_at = if rng.bool_pct(50) {
                            reply_at
                        } else {
                            world.clock.now().saturating_add(MonoDuration::from_micros(
                                rng.range_inclusive_u64(0, 600),
                            ))
                        };
                        world
                            .queue
                            .schedule(cancel_at, SimEv::CentralizedCancel { caller, op });
                    }
                    replay.push(step, world.clock.now(), format!("submit_central tok={tok}"));
                    world.record_trace(step, "central", format!("tok={tok}"), "submit", "admitted");
                }
            }
            25..=49 => {
                // Submit remote outbound request + schedule send completion and possibly-early reply.
                let cid = world.active_cid.unwrap_or(0x0100);
                if world.outbound.can_accept_more()
                    && !world.outbound.needs_epoch_rotation(None)
                    && let Ok((key, job_id)) =
                        world.outbound.allocate_request_ids(0x2000, 1, cid, None)
                {
                    let dl = world
                        .clock
                        .now()
                        .saturating_add(MonoDuration::from_micros(400));
                    world.outbound.insert_pending(
                        key,
                        job_id,
                        1,
                        false,
                        FineMonoTime::from_mono_time(dl),
                        None,
                    );
                    let send_at = world
                        .clock
                        .now()
                        .saturating_add(MonoDuration::from_micros(20));
                    world
                        .queue
                        .schedule(send_at, SimEv::OutboundSent { key, job_id });
                    let rx_offset = if rng.bool_pct(25) { 10 } else { 40 };
                    let rx_at = world
                        .clock
                        .now()
                        .saturating_add(MonoDuration::from_micros(rx_offset));
                    world.queue.schedule(
                        rx_at,
                        SimEv::OutboundReply {
                            key,
                            received_at: FineMonoTime::from_mono_time(rx_at),
                            msg_type: message_type::RESPONSE,
                            rc: return_code::OK,
                        },
                    );
                    replay.push(
                        step,
                        world.clock.now(),
                        format!("submit_outbound sid={}", key.session_id),
                    );
                    world.record_trace(
                        step,
                        "outbound",
                        format!("sid={}", key.session_id),
                        "submit",
                        "admitted",
                    );
                }
            }
            50..=74 => {
                // Direct grant propose / ack / revoke / direct call submit.
                if world.active_direct_grants.is_empty() || rng.bool_pct(35) {
                    let m = 1 + (rng.range(2) as u16);
                    let plans = world.direct_coord.propose_for_token(DirectProposalInput {
                        issuer_boot: 1,
                        auth_gen: world.auth_gen,
                        platform_supports_direct: true,
                        stopping: false,
                        domain_offline: false,
                        local_available: true,
                        method_paused: false,
                        caller: SessionId(1),
                        provider: SessionId(2),
                        caller_is_local_alive: true,
                        provider_is_sole_local_alive: true,
                        both_have_peer_identity: true,
                        service: svc("ecu", 0x3000, 1),
                        minor: 0,
                        token_resource: res_ref(1, 10),
                        provider_resource: res_ref(2, 20),
                        candidates: vec![DirectCandidate {
                            member: DirectGrantMember::Method {
                                id: m,
                                fire_and_forget: m == 2,
                            },
                            policy_allowed: true,
                        }],
                    });
                    for plan in plans {
                        let outcome = if plan.needs_socket_pair {
                            if rng.bool_pct(15) {
                                DirectPairOutcome::Failed
                            } else {
                                DirectPairOutcome::Created
                            }
                        } else {
                            DirectPairOutcome::NotNeeded
                        };
                        let at = world
                            .clock
                            .now()
                            .saturating_add(MonoDuration::from_micros(5));
                        world.queue.schedule(
                            at,
                            SimEv::DirectFinish {
                                key: plan.key,
                                generation: plan.generation,
                                auth_gen: plan.auth_gen,
                                outcome,
                            },
                        );
                    }
                    replay.push(step, world.clock.now(), "propose_direct");
                } else if rng.bool_pct(55) {
                    let idx = rng.range(world.active_direct_grants.len());
                    let (gkey, grant_gen) = world.active_direct_grants[idx];
                    let op = world.next_op;
                    world.next_op += 1;
                    let dl = world
                        .clock
                        .now()
                        .saturating_add(MonoDuration::from_micros(300));
                    if world
                        .direct_submit
                        .admit_call(op, gkey, grant_gen, dl, rng.bool_pct(30))
                        .is_ok()
                    {
                        world.submitted_direct.insert(op, 0);
                        if rng.bool_pct(85) {
                            world.direct_submit.mark_call_sent(op, grant_gen);
                        }
                        let reply_at = world.clock.now().saturating_add(MonoDuration::from_micros(
                            rng.range_inclusive_u64(10, 350),
                        ));
                        world.queue.schedule(
                            reply_at,
                            SimEv::DirectReply {
                                generation: grant_gen,
                                op_id: op,
                                msg_type: message_type::RESPONSE,
                                rc: return_code::OK,
                                body_rejected: rng.bool_pct(15),
                            },
                        );
                        if rng.bool_pct(30) {
                            world
                                .queue
                                .schedule(reply_at, SimEv::DirectCancel { op_id: op });
                        }
                        replay.push(step, world.clock.now(), format!("submit_direct op={op}"));
                    }
                    // Also exercise deferred ReplyAck lifecycle so pending_acks is
                    // populated across revocations and final teardown.
                    let ack_op = world.next_op;
                    world.next_op += 1;
                    if world.direct_submit.admit_ack(ack_op, grant_gen).is_ok() {
                        world.submitted_direct_acks.insert(ack_op, 0);
                        if rng.bool_pct(80) {
                            world.direct_submit.mark_ack_sent(ack_op, grant_gen);
                        }
                        if rng.bool_pct(65) {
                            let ack_at = world.clock.now().saturating_add(
                                MonoDuration::from_micros(rng.range_inclusive_u64(10, 350)),
                            );
                            world.queue.schedule(
                                ack_at,
                                SimEv::DirectReplyAck {
                                    generation: grant_gen,
                                    op_id: ack_op,
                                    status: DirectAckStatus::Accepted,
                                },
                            );
                        }
                    }
                } else {
                    let idx = rng.range(world.active_direct_grants.len());
                    let (gkey, grant_gen) = world.active_direct_grants.remove(idx);
                    if rng.bool_pct(50) {
                        let _ = world
                            .direct_coord
                            .handle_attach_ack(SessionId(1), gkey, grant_gen);
                        let _ = world
                            .direct_coord
                            .handle_attach_ack(SessionId(2), gkey, grant_gen);
                    }
                    let _ = world.direct_coord.revoke_scope(
                        DirectRevokeScope::Grant {
                            key: gkey,
                            generation: grant_gen,
                        },
                        DirectDetachCode::Cancelled,
                        false,
                    );
                    let (_, call_ids, ack_ids) = world.direct_submit.detach_grant(grant_gen);
                    for id in call_ids {
                        *world.submitted_direct.entry(id).or_insert(0) += 1;
                    }
                    for id in ack_ids {
                        *world.submitted_direct_acks.entry(id).or_insert(0) += 1;
                    }
                    world.direct_provider.detach_slot(grant_gen, true);
                    replay.push(
                        step,
                        world.clock.now(),
                        format!("revoke_direct gen={grant_gen}"),
                    );
                }
            }
            75..=84 => {
                // Epoch rotation + Client ID quarantine cycle on outbound.
                let failed = world
                    .outbound
                    .on_transport_failed(FineMonoTime::from_mono_time(world.clock.now()));
                let retire_until = world
                    .clock
                    .now()
                    .saturating_add(MonoDuration::from_micros(5_000));
                let _ = world.outbound.rotate_epoch(true, retire_until);
                if let Some(old_cid) = world.active_cid.take() {
                    world
                        .client_ids
                        .release_at(old_cid, Some(retire_until), world.clock.now());
                }
                world.active_cid = world
                    .client_ids
                    .allocate_at(0x0100, 0x01ff, world.clock.now())
                    .ok();
                replay.push(
                    step,
                    world.clock.now(),
                    format!("rotate_epoch failed={}", failed.len()),
                );
            }
            _ => {
                // Advance virtual clock + expire all subsystems.
                let delta = rng.range_inclusive_u64(25, 400);
                world.clock.advance_us(delta);
                world.drain_due_events(step, &replay);
                for term in world.central_calls.expire_at(world.clock.now()) {
                    if let Some(adm) = world.admissions.get_mut(&term.record.caller) {
                        adm.remove_in_flight(term.record.operation);
                    }
                    let _ = world.sdk_wait.complete(
                        term.record.operation,
                        SdkReplyInput::Error(TerminalKind::Timeout),
                        world.clock.now(),
                    );
                    *world
                        .submitted_central
                        .entry(term.record.token)
                        .or_insert(0) += 1;
                }
                while !matches!(
                    world.sdk_wait.poll_deadline(world.clock.now()),
                    SdkDeadlinePoll::Wait(_)
                ) {}
                let _ = world
                    .outbound
                    .expire_pending(FineMonoTime::from_mono_time(world.clock.now()), &[]);
                let _ = world.outbound.reclaim_retired(world.clock.now());
                let _ = world.direct_coord.expire_unacked_fds(world.clock.now());
                world.client_ids.reclaim_expired(world.clock.now());
                replay.push(step, world.clock.now(), format!("tick +{delta}us"));
            }
        }
        world.drain_due_events(step, &replay);
        world.assert_invariants(&replay);
    }

    // Final drain: advance past all call deadlines, expire, revoke direct grants,
    // verify zero leaked call/grant state, then advance past quarantine window and verify zero baseline.
    world.clock.advance_us(10_000_000);
    world.drain_due_events(steps, &replay);
    for term in world.central_calls.expire_at(world.clock.now()) {
        if let Some(adm) = world.admissions.get_mut(&term.record.caller) {
            adm.remove_in_flight(term.record.operation);
        }
        let _ = world.sdk_wait.complete(
            term.record.operation,
            SdkReplyInput::Error(TerminalKind::Timeout),
            world.clock.now(),
        );
        *world
            .submitted_central
            .entry(term.record.token)
            .or_insert(0) += 1;
    }
    while !matches!(
        world.sdk_wait.poll_deadline(world.clock.now()),
        SdkDeadlinePoll::Wait(_)
    ) {}
    let _ = world
        .outbound
        .expire_pending(FineMonoTime::from_mono_time(world.clock.now()), &[]);
    let _ = world.direct_coord.revoke_scope(
        DirectRevokeScope::All,
        DirectDetachCode::Disconnected,
        false,
    );
    let (_, remaining_direct_calls, remaining_direct_acks) = world.direct_submit.fail_all();
    for id in remaining_direct_calls {
        *world.submitted_direct.entry(id).or_insert(0) += 1;
    }
    for id in remaining_direct_acks {
        *world.submitted_direct_acks.entry(id).or_insert(0) += 1;
    }
    let _ = world.direct_provider.fail_all(false);

    // Every submitted call and ACK MUST have terminated exactly once.
    for (&tok, &cnt) in &world.submitted_central {
        replay.assert_or_report(
            cnt == 1,
            format!("centralized call token={tok} terminated {cnt} times"),
        );
    }
    for (&op, &cnt) in &world.submitted_direct {
        replay.assert_or_report(
            cnt == 1,
            format!("direct call op={op} terminated {cnt} times"),
        );
    }
    for (&op, &cnt) in &world.submitted_direct_acks {
        replay.assert_or_report(
            cnt == 1,
            format!("direct ack op={op} terminated {cnt} times"),
        );
    }

    // Release active Client ID and advance past maximum quarantine window -> exact zero baseline!
    if let Some(cid) = world.active_cid.take() {
        world.client_ids.release_at(cid, None, world.clock.now());
    }
    world.clock.advance_us(120_000_000);
    let _ = world.outbound.reclaim_retired(world.clock.now());
    world.client_ids.reclaim_expired(world.clock.now());

    replay.assert_or_report(world.central_calls.is_empty(), "leaked central calls");
    replay.assert_or_report(world.sdk_wait.is_empty(), "leaked sdk_wait entries");
    replay.assert_or_report(world.sdk_wait.pending_bytes() == 0, "leaked sdk_wait bytes");
    replay.assert_or_report(world.outbound.pending_len() == 0, "leaked outbound pending");
    replay.assert_or_report(
        world.outbound.retired_count() == 0,
        "leaked retired UDP sockets",
    );
    // Verify every single Client ID in the test range 0x0100..=0x01ff is completely free
    // (0 active, 0 quarantined) by allocating and releasing the entire range cleanly.
    let mut verified_cids = Vec::new();
    for expected in 0x0100u16..=0x01ff {
        let got = world
            .client_ids
            .allocate_at(0x0100, 0x01ff, world.clock.now());
        replay.assert_or_report(
            got == Ok(expected),
            format!("leaked or still-quarantined client ID: expected {expected:#x}, got {got:?}"),
        );
        if let Ok(id) = got {
            verified_cids.push(id);
        }
    }
    for id in verified_cids {
        world.client_ids.release_at(id, None, world.clock.now());
    }
    replay.assert_or_report(
        world.direct_coord.grant_count() == 0,
        "leaked direct grants",
    );
    replay.assert_or_report(
        world
            .direct_coord
            .iter()
            .filter(|(_, g)| g.is_draining())
            .count()
            == 0,
        "leaked draining direct grants",
    );
    replay.assert_or_report(
        world.direct_coord.unacked_fd_count() == 0,
        "leaked unacked FDs",
    );
    replay.assert_or_report(
        world.direct_submit.pending_bytes() == 0,
        "leaked direct pending bytes",
    );
    replay.assert_or_report(
        world.direct_submit.is_empty(),
        "leaked direct submit slots, pending calls, or pending acks",
    );
    let (rem_keys, rem_calls, rem_acks) = world.direct_submit.fail_all();
    replay.assert_or_report(
        rem_keys.is_empty(),
        "leaked direct grant keys after fail_all",
    );
    replay.assert_or_report(
        rem_calls.is_empty(),
        format!("leaked direct calls after fail_all: {rem_calls:?}"),
    );
    replay.assert_or_report(
        rem_acks.is_empty(),
        format!("leaked direct acks after fail_all: {rem_acks:?}"),
    );
    replay.assert_or_report(
        world.direct_provider.is_empty(),
        "leaked direct provider slots",
    );
    world.assert_invariants(&replay);

    world.trace
}

#[test]
fn seeded_method_and_direct_stateful_simulation() {
    let config = SimConfig::from_env(16, 200);
    for seed in config.seeds(0x5354_4734_0000_0000, 0x9e37) {
        let trace = run_seeded_stage4_simulation(seed, config.steps, config.tie_order);
        assert!(!trace.is_empty());
        if std::env::var_os("SOMEIPX_SIM_DUMP_TRACE").is_some() {
            for line in trace.render_lines() {
                println!("{line}");
            }
        }
    }
}

#[test]
fn independent_process_fifo_replay_produces_identical_normalized_trace() {
    if std::env::var_os("SOMEIPX_SIM_CHILD_REPLAY").is_some() {
        let trace = run_seeded_stage4_simulation(37, 120, TieOrder::Fifo);
        for line in trace.render_lines() {
            println!("TRACE|{line}");
        }
        return;
    }

    let exe = std::env::current_exe().expect("current test binary path");
    let run_child = || -> Vec<String> {
        let out = std::process::Command::new(&exe)
            .arg("--exact")
            .arg("independent_process_fifo_replay_produces_identical_normalized_trace")
            .arg("--nocapture")
            .env("SOMEIPX_SIM_CHILD_REPLAY", "1")
            .env("SOMEIPX_SIM_REPLAY_SEED", "37")
            .env("SOMEIPX_SIM_TIE_ORDER", "fifo")
            .output()
            .expect("spawn child replay process");
        assert!(
            out.status.success(),
            "child replay failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.strip_prefix("TRACE|").map(str::to_owned))
            .collect()
    };

    let t1 = run_child();
    let t2 = run_child();
    assert!(!t1.is_empty(), "child replay must emit non-empty trace");
    assert_eq!(
        t1, t2,
        "independent-process FIFO replay produced non-deterministic trace!"
    );
}

#[test]
fn direct_submit_fail_all_drains_both_calls_and_acks_independently() {
    // Case 1: Both pending calls and pending ACKs non-empty -> fail_all drains both and is idempotent.
    let mut sub = DirectSubmitCore::new(4096, 128, 64);
    let key = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 99,
    };
    assert!(sub.install_grant(
        1,
        Some(DirectCallerSlot {
            key,
            token_handle: HandleId(5),
            methods: BTreeSet::from([1]),
            fire_and_forget: BTreeSet::new(),
            active: true,
            draining: false,
        }),
    ));
    assert!(
        sub.admit_call(10, key, 1, MonoTime::from_micros(500), false)
            .is_ok()
    );
    assert!(sub.admit_ack(20, 1).is_ok());
    assert!(!sub.is_empty());
    let (keys, calls, acks) = sub.fail_all();
    assert_eq!(keys, vec![(1, key)]);
    assert_eq!(calls, vec![10]);
    assert_eq!(acks, vec![20]);
    assert!(sub.is_empty());
    assert_eq!(sub.pending_bytes(), 0);
    let (rem_keys, rem_calls, rem_acks) = sub.fail_all();
    assert!(rem_keys.is_empty() && rem_calls.is_empty() && rem_acks.is_empty());

    // Case 2: Only pending ACKs non-empty (provider-side grant) -> fail_all drains ACKs cleanly.
    let mut sub_ack = DirectSubmitCore::new(4096, 128, 64);
    assert!(sub_ack.install_grant(2, None));
    assert!(sub_ack.admit_ack(30, 2).is_ok());
    assert!(!sub_ack.is_empty());
    let (keys, calls, acks) = sub_ack.fail_all();
    assert!(keys.is_empty());
    assert!(calls.is_empty());
    assert_eq!(acks, vec![30]);
    assert!(sub_ack.is_empty());
    assert_eq!(sub_ack.pending_bytes(), 0);
    let (rem_keys, rem_calls, rem_acks) = sub_ack.fail_all();
    assert!(rem_keys.is_empty() && rem_calls.is_empty() && rem_acks.is_empty());

    // Case 3: Only pending calls non-empty -> fail_all drains calls cleanly.
    let mut sub_call = DirectSubmitCore::new(4096, 128, 64);
    assert!(sub_call.install_grant(
        3,
        Some(DirectCallerSlot {
            key,
            token_handle: HandleId(6),
            methods: BTreeSet::from([1]),
            fire_and_forget: BTreeSet::new(),
            active: true,
            draining: false,
        }),
    ));
    assert!(
        sub_call
            .admit_call(40, key, 3, MonoTime::from_micros(500), false)
            .is_ok()
    );
    assert!(!sub_call.is_empty());
    let (keys, calls, acks) = sub_call.fail_all();
    assert_eq!(keys, vec![(3, key)]);
    assert_eq!(calls, vec![40]);
    assert!(acks.is_empty());
    assert!(sub_call.is_empty());
    assert_eq!(sub_call.pending_bytes(), 0);
    let (rem_keys, rem_calls, rem_acks) = sub_call.fail_all();
    assert!(rem_keys.is_empty() && rem_calls.is_empty() && rem_acks.is_empty());
}
