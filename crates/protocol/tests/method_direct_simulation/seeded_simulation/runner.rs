use super::super::*;
use super::*;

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
            .arg("seeded_simulation::runner::independent_process_fifo_replay_produces_identical_normalized_trace")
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
