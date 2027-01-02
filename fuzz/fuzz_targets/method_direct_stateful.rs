#![no_main]
//! Pure-protocol stateful `cargo-fuzz` target for Stage 4 method-call,
//! outbound correlation, client-ID quarantine, and direct-grant state machines.
//!
//! Zero OS sockets, zero Tokio, zero clocks, zero randomness. Decodes arbitrary
//! fuzzer bytes into bounded operation sequences and asserts step-by-step and
//! post-drain/post-quarantine zero-baseline invariants.

use libfuzzer_sys::fuzz_target;
use someipx_protocol::call::{
    AdmitOpDecision, CallMode, CallSlotState, CentralizedCallRecord, CentralizedCallTable,
    CentralizedCleanupScope, SdkDeadlinePoll, SdkReplyInput, SdkWaitTable, SendGate,
    SessionCallAdmission, TerminalKind, validate_reply_header,
};
use someipx_protocol::direct::{
    DEFAULT_MAX_DIRECT_GRANTS, DIRECT_ATTACH_FD_HOLD_MICROS, DirectCallerSlot, DirectCandidate,
    DirectDetachCode, DirectGrantCoordinator, DirectGrantKey, DirectGrantMember,
    DirectProposalInput, DirectProviderCore, DirectReplyDecision, DirectResourceRef,
    DirectRevokeScope, DirectSubmitCore,
};
use someipx_protocol::id::{DomainServiceKey, HandleId, ServiceKey, SessionId};
use someipx_protocol::outbound::{
    ClientIdLedger, OrdinaryE2eStreamKey, OutboundAssociationCore, OutboundFfSentDecision,
    OutboundPendingKey, OutboundRejectedDecision, OutboundResponseDecision, OutboundWireHeader,
};
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::protocol::{message_type, return_code};
use std::collections::{BTreeMap, BTreeSet};

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn u8(&mut self) -> u8 {
        if self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            b
        } else {
            0
        }
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    fn choose(&mut self, len: usize) -> usize {
        if len == 0 {
            0
        } else {
            usize::from(self.u8()) % len
        }
    }
}

fn svc(id: u16) -> DomainServiceKey {
    DomainServiceKey {
        domain: "ecu".to_owned(),
        service: ServiceKey {
            service: id,
            instance: 1,
            major: 1,
        },
    }
}

fn res(sess: u64, handle: u64) -> DirectResourceRef {
    DirectResourceRef {
        session_boot: 1,
        session_id: SessionId(sess),
        session_generation: 1,
        handle: HandleId(handle),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let mut c = Cursor::new(data);
    let mut now = MonoTime::from_micros(1_000);
    let mut fine_offset_ns: u128 = 0;

    let mut central = CentralizedCallTable::new();
    let mut adm1 = SessionCallAdmission::new();
    let mut adm2 = SessionCallAdmission::new();
    let mut sdk_wait = SdkWaitTable::new(4096);
    let mut outbound = OutboundAssociationCore::new(1, 32, 8);
    let mut cids = ClientIdLedger::new();
    let mut active_cid = cids.allocate_at(0x0100, 0x010f, now).ok();
    let mut coord = DirectGrantCoordinator::new(0, 4, DEFAULT_MAX_DIRECT_GRANTS);
    let mut submit = DirectSubmitCore::new(1024, 128);
    let mut provider = DirectProviderCore::new();

    let mut next_tok = 1u64;
    let mut next_op = 1u64;
    let mut central_tokens: Vec<(u64, SessionId, u64)> = Vec::new();
    let mut outbound_keys: Vec<(OutboundPendingKey, u64, FineMonoTime)> = Vec::new();
    let mut active_grants: Vec<DirectGrantKey> = Vec::new();
    let mut direct_calls: Vec<u64> = Vec::new();
    let mut central_completions: BTreeMap<u64, u32> = BTreeMap::new();
    let mut direct_completions: BTreeMap<u64, u32> = BTreeMap::new();

    for _ in 0..96 {
        if c.is_empty() {
            break;
        }
        let op = c.u8() % 11;
        let fine_now = FineMonoTime::from_nanos(
            u128::from(now.as_micros()) * 1_000 + (fine_offset_ns % 1_000),
        );

        match op {
            0 => {
                // Submit centralized call (RR or FF SendWait).
                let caller = if c.u8() & 1 == 0 {
                    SessionId(1)
                } else {
                    SessionId(2)
                };
                let handler = if caller == SessionId(1) {
                    SessionId(2)
                } else {
                    SessionId(1)
                };
                let op_id = next_op;
                next_op += 1;
                let adm = if caller == SessionId(1) {
                    &mut adm1
                } else {
                    &mut adm2
                };
                if adm.admit_operation(op_id, true, true, true, Some(0))
                    == AdmitOpDecision::Admitted
                {
                    let tok = next_tok;
                    next_tok += 1;
                    let dl =
                        now.saturating_add(MonoDuration::from_micros(50 + u64::from(c.u8()) * 10));
                    let mode = if c.u8() & 3 == 0 {
                        CallMode::FireAndForgetSendWait
                    } else {
                        CallMode::RequestResponse
                    };
                    central.insert(CentralizedCallRecord {
                        token: tok,
                        caller,
                        operation: op_id,
                        handler,
                        handler_handle: HandleId(2),
                        handler_is_remote: mode == CallMode::FireAndForgetSendWait,
                        service: svc(0x1000),
                        method: 1,
                        access_token: Some(HandleId(1)),
                        field_handle: None,
                        field_e2e: false,
                        deadline: dl,
                        slot: CallSlotState::new(
                            mode,
                            SendGate::NotRequired,
                            FineMonoTime::from_mono_time(dl),
                            c.u8() & 1 == 0,
                        ),
                    });
                    if sdk_wait.can_admit(64).is_ok() {
                        sdk_wait.insert_method(op_id, 64, dl, c.u8() & 1 == 0);
                    }
                    central_tokens.push((tok, handler, op_id));
                    central_completions.insert(tok, 0);
                }
            }
            1 => {
                // Centralized reply or FF send complete.
                if !central_tokens.is_empty() {
                    let idx = c.choose(central_tokens.len());
                    let (tok, handler, _op_id) = central_tokens[idx];
                    let mt = match c.u8() % 5 {
                        0 => message_type::RESPONSE,
                        1 => message_type::ERROR,
                        2 => message_type::REQUEST,
                        _ => c.u8(),
                    };
                    let rc = match c.u8() % 5 {
                        0 => return_code::OK,
                        1 => return_code::NOT_OK,
                        2 => return_code::TIMEOUT,
                        3 => return_code::NOT_REACHABLE,
                        _ => c.u8(),
                    };
                    if let Ok(reply_kind) = validate_reply_header(mt, rc) {
                        if let Some(term) = central.complete_reply(tok, handler, reply_kind, now) {
                            let adm = if term.record.caller == SessionId(1) {
                                &mut adm1
                            } else {
                                &mut adm2
                            };
                            adm.remove_in_flight(term.record.operation);
                            let _ = sdk_wait.complete(
                                term.record.operation,
                                SdkReplyInput::Success(reply_kind),
                                now,
                            );
                            *central_completions.entry(tok).or_insert(0) += 1;
                            central_tokens.swap_remove(idx);
                        } else if let Some(term) = central.complete_send(tok, c.u8() & 1 == 0, now)
                        {
                            let adm = if term.record.caller == SessionId(1) {
                                &mut adm1
                            } else {
                                &mut adm2
                            };
                            adm.remove_in_flight(term.record.operation);
                            let _ = sdk_wait.complete(
                                term.record.operation,
                                SdkReplyInput::AcceptedSend,
                                now,
                            );
                            *central_completions.entry(tok).or_insert(0) += 1;
                            central_tokens.swap_remove(idx);
                        }
                    }
                }
            }
            2 => {
                // Early or in-flight centralized cancel.
                let caller = if c.u8() & 1 == 0 {
                    SessionId(1)
                } else {
                    SessionId(2)
                };
                let target_op = if !central_tokens.is_empty() && c.u8() & 1 == 0 {
                    let idx = c.choose(central_tokens.len());
                    central_tokens[idx].2
                } else {
                    next_op.saturating_add(u64::from(c.u8() % 8))
                };
                let adm = if caller == SessionId(1) {
                    &mut adm1
                } else {
                    &mut adm2
                };
                let dl_elapsed = c.u8() & 1 == 0;
                let _ = adm.record_cancel(target_op, dl_elapsed);
                if let Some(term) = central.cancel_by_caller_op(caller, target_op, dl_elapsed, now)
                {
                    adm.remove_in_flight(target_op);
                    let _ = sdk_wait.complete(
                        target_op,
                        SdkReplyInput::Error(TerminalKind::Cancelled),
                        now,
                    );
                    *central_completions.entry(term.record.token).or_insert(0) += 1;
                    central_tokens.retain(|(t, _, _)| *t != term.record.token);
                }
            }
            3 => {
                // Outbound submit (ordinary E2E or standard) + send/reply/reject causality.
                let cid = active_cid.unwrap_or(0x0100);
                let ordinary = if c.u8() & 3 == 0 {
                    Some((
                        OrdinaryE2eStreamKey {
                            service_id: 0x2000,
                            method_id: 1,
                            client_id: 0x0042,
                        },
                        (c.u16() % 16).max(1),
                    ))
                } else {
                    None
                };
                if outbound.can_accept_more()
                    && !outbound.needs_epoch_rotation(ordinary)
                    && let Ok((key, job_id)) =
                        outbound.allocate_request_ids(0x2000, 1, cid, ordinary)
                {
                    let dl = FineMonoTime::from_mono_time(
                        now.saturating_add(MonoDuration::from_micros(500)),
                    );
                    let ff = c.u8() & 3 == 0;
                    outbound.insert_pending(key, job_id, 1, ff, dl, None);
                    outbound_keys.push((key, job_id, fine_now));
                }
            }
            4 => {
                // Outbound mark_send_completed, response (including sub-us early), or rejected frame.
                if !outbound_keys.is_empty() {
                    let idx = c.choose(outbound_keys.len());
                    let (key, job_id, created_at) = outbound_keys[idx];
                    match c.u8() % 4 {
                        0 => {
                            fine_offset_ns = (fine_offset_ns + 7) % 1_000;
                            let written = FineMonoTime::from_nanos(
                                u128::from(now.as_micros()) * 1_000 + fine_offset_ns,
                            );
                            let _ = outbound.mark_send_completed(key, job_id, written);
                        }
                        1 => {
                            let hdr = OutboundWireHeader {
                                service_id: key.service_id,
                                method_id: key.method_id,
                                client_id: key.client_id,
                                session_id: key.session_id,
                                interface_version: 1,
                                message_type: if c.u8() & 1 == 0 {
                                    message_type::RESPONSE
                                } else {
                                    message_type::ERROR
                                },
                                return_code: return_code::NOT_OK,
                            };
                            // Sometimes feed a timestamp strictly BEFORE send to test causality!
                            let rx_at = if c.u8() & 1 == 0 {
                                created_at
                            } else {
                                fine_now
                            };
                            if matches!(
                                outbound.on_response(&hdr, rx_at, fine_now),
                                OutboundResponseDecision::Complete { .. }
                            ) {
                                outbound_keys.swap_remove(idx);
                            }
                        }
                        2 => {
                            let hdr = OutboundWireHeader {
                                service_id: key.service_id,
                                method_id: key.method_id,
                                client_id: key.client_id,
                                session_id: key.session_id,
                                interface_version: 1,
                                message_type: message_type::RESPONSE,
                                return_code: return_code::OK,
                            };
                            if matches!(
                                outbound.on_rejected(&hdr, fine_now, fine_now),
                                OutboundRejectedDecision::FailMatched { .. }
                            ) {
                                outbound_keys.swap_remove(idx);
                            }
                        }
                        _ => {
                            if matches!(
                                outbound.on_ff_sent(key, job_id, fine_now),
                                OutboundFfSentDecision::Completed { .. }
                            ) {
                                outbound_keys.swap_remove(idx);
                            }
                        }
                    }
                }
            }
            5 => {
                // Outbound transport fail + epoch rotation + Client ID quarantine cycle.
                let _ = outbound.on_transport_failed(fine_now);
                outbound_keys.clear();
                let until = now.saturating_add(MonoDuration::from_micros(2_000));
                let _ = outbound.rotate_epoch(c.u8() & 1 == 0, until);
                if let Some(cid) = active_cid.take() {
                    let q = (c.u8() & 1 == 0).then_some(until);
                    cids.release_at(cid, q, now);
                }
                active_cid = cids.allocate_at(0x0100, 0x010f, now).ok();
            }
            6 => {
                // Direct grant 1-step propose & attach (with occasional delivery failure rollback).
                let m = 1 + u16::from(c.u8() % 3);
                let outcome = coord.propose_for_token(
                    DirectProposalInput {
                        issuer_boot: 1,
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
                        service: svc(0x3000),
                        minor: 0,
                        token_resource: res(1, 10),
                        provider_resource: res(2, 20),
                        candidates: vec![DirectCandidate {
                            member: DirectGrantMember::Method {
                                id: m,
                                fire_and_forget: m == 2,
                            },
                            policy_allowed: c.u8() & 7 != 0,
                        }],
                    },
                    now,
                    MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS),
                );
                for action in outcome.revocations {
                    if let someipx_protocol::direct::DirectCoordAction::NotifyDetach {
                        key, ..
                    } = action
                    {
                        active_grants.retain(|&k| k != key);
                        if submit.grant_key() == Some(key) {
                            let (_, calls) = submit.fail_all();
                            for id in calls {
                                *direct_completions.entry(id).or_insert(0) += 1;
                                direct_calls.retain(|&op| op != id);
                            }
                            let _ = provider.fail_all(false);
                            submit = DirectSubmitCore::new(1024, 128);
                            provider = DirectProviderCore::new();
                        }
                    }
                }
                for issued in outcome.issued {
                    if c.u8() & 7 == 0 {
                        let _ = coord.on_attach_delivery_failed(issued.key, Some(SessionId(2)));
                    } else if !submit.is_closed() && submit.grant_key().is_none() {
                        submit.install_grant(
                            issued.key,
                            Some(DirectCallerSlot {
                                key: issued.key,
                                token_handle: HandleId(10),
                                methods: BTreeSet::from([1, 2, 3]),
                                fire_and_forget: BTreeSet::from([2]),
                                active: true,
                            }),
                        );
                        provider.install_slot(issued.key, BTreeSet::from([1, 2, 3]));
                        active_grants.push(issued.key);
                    }
                }
            }
            7 => {
                // DirectAttachAck (valid, duplicate, or wrong peer) or 1:1 Direct revoke/close.
                if !active_grants.is_empty() {
                    let idx = c.choose(active_grants.len());
                    let key = active_grants[idx];
                    match c.u8() % 4 {
                        0 => {
                            let peer_sess = SessionId(1 + u64::from(c.u8() % 3));
                            let _ = coord.handle_attach_ack(peer_sess, key);
                        }
                        1 => {
                            let _ = provider.close_peer_detached();
                            if submit.grant_key() == Some(key) {
                                for id in submit.deactivate_caller_slot() {
                                    *direct_completions.entry(id).or_insert(0) += 1;
                                    direct_calls.retain(|&op| op != id);
                                }
                            }
                        }
                        _ => {
                            active_grants.swap_remove(idx);
                            let _ = coord.revoke_scope(
                                DirectRevokeScope::Grant { key },
                                DirectDetachCode::Cancelled,
                            );
                            if submit.grant_key() == Some(key) {
                                let (_, calls) = submit.fail_all();
                                for id in calls {
                                    *direct_completions.entry(id).or_insert(0) += 1;
                                    direct_calls.retain(|&op| op != id);
                                }
                                let _ = provider.fail_all(false);
                                submit = DirectSubmitCore::new(1024, 128);
                                provider = DirectProviderCore::new();
                            }
                        }
                    }
                }
            }
            8 => {
                // Direct call admit / mark_sent / resolve_reply / cancel / expire.
                if !active_grants.is_empty() && c.u8() & 1 == 0 {
                    let idx = c.choose(active_grants.len());
                    let key = active_grants[idx];
                    let op_id = next_op;
                    next_op += 1;
                    let dl = now.saturating_add(MonoDuration::from_micros(300));
                    if submit.admit_call(op_id, key, dl, c.u8() & 1 == 0).is_ok() {
                        if c.u8() & 3 != 0 {
                            submit.mark_call_sent(op_id);
                        }
                        direct_calls.push(op_id);
                        direct_completions.insert(op_id, 0);
                    }
                } else if !direct_calls.is_empty() {
                    let idx = c.choose(direct_calls.len());
                    let op_id = direct_calls[idx];
                    match c.u8() % 4 {
                        0 => {
                            let mt = if c.u8() & 1 == 0 {
                                message_type::RESPONSE
                            } else {
                                message_type::ERROR
                            };
                            let rc = c.u8() % 4;
                            let eval = submit.resolve_reply(op_id, mt, rc, c.u8() & 3 == 0, now);
                            if !matches!(
                                eval,
                                DirectReplyDecision::Early | DirectReplyDecision::Missing
                            ) {
                                *direct_completions.entry(op_id).or_insert(0) += 1;
                                direct_calls.swap_remove(idx);
                            }
                        }
                        1 => {
                            if submit.cancel_call(op_id, now) {
                                provider.record_cancel(op_id);
                                *direct_completions.entry(op_id).or_insert(0) += 1;
                                direct_calls.swap_remove(idx);
                            }
                        }
                        2 => {
                            if submit.expire_call(op_id, now).is_some() {
                                *direct_completions.entry(op_id).or_insert(0) += 1;
                                direct_calls.swap_remove(idx);
                            }
                        }
                        _ => {
                            submit.mark_call_sent(op_id);
                        }
                    }
                }
            }
            9 => {
                // Provider admit_request + final_admit + can_send_reply checks.
                if !active_grants.is_empty() {
                    let idx = c.choose(active_grants.len());
                    let key = active_grants[idx];
                    let ff = c.u8() & 1 == 0;
                    let m = 1 + u16::from(c.u8() % 4);
                    let op_id = 1 + u64::from(c.u8());
                    let exp = match c.u8() % 3 {
                        0 => Some(false),
                        1 => Some(true),
                        _ => None,
                    };
                    let _ = provider.admit_request(op_id, m, ff, exp, c.u8() & 3 == 0, true);
                    let _ = provider.final_admit(
                        key,
                        op_id,
                        m,
                        ff,
                        c.u8() & 1 == 0,
                        c.u8() & 1 == 0,
                        true,
                    );
                    let _ = provider.can_send_reply(key, op_id);
                }
            }
            _ => {
                // Virtual clock advance + expire all tables.
                let delta = 1 + u64::from(c.u16() % 6_000);
                now = now.saturating_add(MonoDuration::from_micros(delta));
                let fine_now = FineMonoTime::from_mono_time(now);
                for term in central.expire_at(now) {
                    let adm = if term.record.caller == SessionId(1) {
                        &mut adm1
                    } else {
                        &mut adm2
                    };
                    adm.remove_in_flight(term.record.operation);
                    let _ = sdk_wait.complete(
                        term.record.operation,
                        SdkReplyInput::Error(TerminalKind::Timeout),
                        now,
                    );
                    *central_completions.entry(term.record.token).or_insert(0) += 1;
                    central_tokens.retain(|(t, _, _)| *t != term.record.token);
                }
                while !matches!(sdk_wait.poll_deadline(now), SdkDeadlinePoll::Wait(_)) {}
                let expired_outbound = outbound.expire_pending(fine_now, &[]);
                if !expired_outbound.is_empty() {
                    outbound_keys.retain(|(k, j, _)| {
                        !expired_outbound.iter().any(|(ek, ej)| ek == k && ej == j)
                    });
                }
                let _ = outbound.reclaim_retired(now);
                let _ = coord.expire_unacked_fds(now);
                cids.reclaim_expired(now);
            }
        }

        // Step invariants.
        central.check_invariants().unwrap();
        coord.check_invariants().unwrap();
        assert_eq!(
            adm1.in_flight_count() + adm2.in_flight_count(),
            central.len()
        );
        for &cnt in central_completions.values() {
            assert!(cnt <= 1, "centralized call completed more than once");
        }
        for &cnt in direct_completions.values() {
            assert!(cnt <= 1, "direct call completed more than once");
        }
    }

    // Final drain + post-quarantine zero baseline check.
    now = now.saturating_add(MonoDuration::from_micros(10_000_000));
    for term in central.drain_scope(
        CentralizedCleanupScope::All,
        TerminalKind::Disconnected,
        now,
    ) {
        let adm = if term.record.caller == SessionId(1) {
            &mut adm1
        } else {
            &mut adm2
        };
        adm.remove_in_flight(term.record.operation);
        *central_completions.entry(term.record.token).or_insert(0) += 1;
    }
    let _ = sdk_wait.disconnect();
    let _ = outbound.on_transport_failed(FineMonoTime::from_mono_time(now));
    let _ = coord.revoke_scope(DirectRevokeScope::All, DirectDetachCode::Disconnected);
    let (_, rem_calls) = submit.fail_all();
    for id in rem_calls {
        *direct_completions.entry(id).or_insert(0) += 1;
    }
    let _ = provider.fail_all(false);
    if let Some(cid) = active_cid.take() {
        cids.release_at(cid, None, now);
    }

    // Every submitted call terminated exactly once.
    for &cnt in central_completions.values() {
        assert_eq!(cnt, 1);
    }
    for &cnt in direct_completions.values() {
        assert_eq!(cnt, 1);
    }

    // Advance past all quarantine windows and verify exact zero baseline.
    now = now.saturating_add(MonoDuration::from_micros(120_000_000));
    let _ = outbound.reclaim_retired(now);
    cids.reclaim_expired(now);

    assert!(central.is_empty());
    assert_eq!(adm1.in_flight_count() + adm2.in_flight_count(), 0);
    assert!(sdk_wait.is_empty());
    assert_eq!(sdk_wait.pending_bytes(), 0);
    assert!(outbound.is_pending_empty());
    assert_eq!(outbound.retired_count(), 0);
    // Verify entire Client ID range 0x0100..=0x010f is completely free (0 active, 0 quarantined).
    for expected in 0x0100u16..=0x010f {
        assert_eq!(cids.allocate_at(0x0100, 0x010f, now), Ok(expected));
    }
    for id in 0x0100u16..=0x010f {
        cids.release_at(id, None, now);
    }
    assert_eq!(coord.grant_count(), 0);
    assert_eq!(coord.unacked_fd_count(), 0);
    assert_eq!(submit.pending_bytes(), 0);
    assert!(submit.is_empty());
    let (rem_key, rem_calls) = submit.fail_all();
    assert!(rem_key.is_none());
    assert!(rem_calls.is_empty());
    assert!(provider.is_empty());
    central.check_invariants().unwrap();
    coord.check_invariants().unwrap();
});
