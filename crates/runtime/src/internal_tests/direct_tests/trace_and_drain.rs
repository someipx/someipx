use super::*;

#[test]
fn trace_include_direct_suspends_method_grants_and_restores_on_finish_and_drop() {
    let prov_doc = someipx_config::ConfigDocument::parse(
        "prov",
        "schema_version = 1\n\
         [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
         [[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nudp_port = 30500\n\
         [[services.methods]]\nid = 1\ntransport = 'udp'\n\
         [[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'udp'\n",
    )
    .unwrap();
    let cons_doc = someipx_config::ConfigDocument::parse(
        "cons",
        "schema_version = 1\n\
         [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
         [[remote_services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\naddress = '127.0.0.1'\nudp_port = 30500\n\
         [[remote_services.methods]]\nid = 1\ntransport = 'udp'\n\
         [[remote_services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'udp'\n",
    )
    .unwrap();
    let r = std::sync::Arc::new(Runtime::new(77));
    let service = sample_service();
    let (ptx, mut prx) = crate::runtime_channel(64);
    let (ctx, mut crx) = crate::runtime_channel(64);
    let prov = r.attach_configured("prov".into(), ptx, &prov_doc).unwrap();
    let cons = r.attach_configured("cons".into(), ctx, &cons_doc).unwrap();
    prov.set_peer_identity(test_peer());
    cons.set_peer_identity(test_peer());

    let _ = r
        .execute(
            prov.id,
            1,
            Command::RegisterMethod {
                service: service.clone(),
                method: 1,
            },
        )
        .unwrap();
    let _ = r
        .execute(
            prov.id,
            2,
            Command::RegisterEvent {
                service: service.clone(),
                event: 0x8001,
            },
        )
        .unwrap();
    let _ = r
        .execute(
            prov.id,
            3,
            Command::Provide {
                service: service.clone(),
            },
        )
        .unwrap();
    let Reply::Handle { handle: token } = r
        .execute(
            cons.id,
            1,
            Command::AcquireService {
                service: service.clone(),
                minor: 0,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("expected token");
    };
    let _ = r
        .execute(
            cons.id,
            2,
            Command::SubscribeWithToken {
                handle: token,
                events: vec![0x8001],
            },
        )
        .unwrap();
    // Both method grant and event subscription grant are established.
    let active_grants = || {
        r.inspect()
            .shards
            .iter()
            .map(|s| s.direct_grant_count)
            .sum::<usize>()
    };
    assert_eq!(active_grants(), 2);
    let _ = drain_events(&mut crx);
    let _ = drain_events(&mut prx);

    // 1) Normal finish: pauses method direct grants while preserving event direct grants.
    let window = r.start_request_trace(0x1234, 1, 2, true).unwrap();
    assert_eq!(
        active_grants(),
        1,
        "only method direct grant should be revoked; event direct grant remains"
    );
    let revoked_grant = drain_events(&mut crx)
        .into_iter()
        .find_map(|e| match e {
            Event::DirectDetach {
                key, generation, ..
            } => Some((key, generation)),
            _ => None,
        })
        .expect("caller must receive DirectDetach");
    assert!(
        drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { key, generation, .. } if (*key, *generation) == revoked_grant))
    );
    // Late detach for already-revoked grant is a clean idempotent no-op.
    assert!(
        r.execute(
            cons.id,
            3,
            Command::DirectDetach {
                key: revoked_grant.0,
                generation: revoked_grant.1,
                reason: Error::new(ErrorCode::StaleHandle, "already revoked"),
            },
        )
        .is_ok()
    );
    assert!(drain_events(&mut prx).is_empty());
    // No new method direct grants proposed while paused.
    assert!(r.maybe_propose_direct_for_service(&service).is_empty());

    let _summary = window.finish();
    assert_eq!(
        active_grants(),
        2,
        "method direct grant must be automatically restored on finish"
    );
    assert!(
        drain_events(&mut crx)
            .iter()
            .any(|e| matches!(e, Event::DirectAttach { .. }))
    );
    assert!(
        drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectAttach { .. }))
    );

    // 2) Raced finish_direct_attachment: a plan created before pause must be
    //    dropped without emitting DirectAttach once pause activates.
    let revoked_before_race = r.revoke_direct_grants(
        {
            let service = service.clone();
            move |info| info.service == &service && info.subscription.is_none()
        },
        "prep race",
    );
    assert_eq!(revoked_before_race, 1);
    let _ = drain_events(&mut crx);
    let _ = drain_events(&mut prx);
    let raced_plans = r.maybe_propose_direct_for_service(&service);
    assert_eq!(raced_plans.len(), 1);
    let early = r.start_request_trace(0x1234, 1, 30, true).unwrap();
    for plan in raced_plans {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
    assert!(
        drain_events(&mut crx)
            .iter()
            .all(|e| !matches!(e, Event::DirectAttach { .. })),
        "raced finish_direct_attachment must not emit DirectAttach while service is trace-paused"
    );
    assert_eq!(active_grants(), 1);
    let _ = drain_events(&mut prx);

    // 3) Early Drop (client SIGKILL/EOF): RAII Drop restores method direct grant immediately.
    drop(early);
    assert_eq!(
        active_grants(),
        2,
        "method direct grant must be automatically restored on early Drop"
    );
    assert!(
        drain_events(&mut crx)
            .iter()
            .any(|e| matches!(e, Event::DirectAttach { .. }))
    );

    let events = r
        .flight_recorder()
        .export(r.boot(), None, Some("direct"), 64);
    assert!(
        events["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["event"] == "trace_pause")
    );
    assert!(
        events["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["event"] == "trace_resume")
    );

    r.disconnect(&cons);
    r.disconnect(&prov);
}

#[test]
fn b3_direct_grant_partial_delivery_rollback_fd_reclaim_and_zero_centralized_charge() {
    use someipx_ipc::{Event, ServerMessage};

    // 1) Partial delivery failure: provider receives DirectAttach, caller's 1-slot
    //    control queue is already full -> rollback immediately drops BOTH daemon-held
    //    OS FDs, removes direct_endpoints, and queues DirectDetach to the provider.
    {
        let r = Runtime::new(78);
        let (ptx, mut prx) = crate::runtime_channel(32);
        let (ctx, mut crx) = crate::runtime_channel(1);
        let provider = r
            .attach_configured("provider2".into(), ptx, &rr_config("local"))
            .unwrap();
        let caller = r
            .attach_configured("caller2".into(), ctx.clone(), &consumer_config("local"))
            .unwrap();
        r.set_peer_identity(&provider, test_peer());
        r.set_peer_identity(&caller, test_peer());
        let svc = sample_service();
        let _ = r
            .execute(
                provider.id,
                1,
                Command::RegisterMethod {
                    service: svc.clone(),
                    method: 1,
                },
            )
            .unwrap();
        let _ = r
            .execute(
                provider.id,
                2,
                Command::RegisterMethod {
                    service: svc.clone(),
                    method: 2,
                },
            )
            .unwrap();
        let _ = r
            .execute(
                provider.id,
                3,
                Command::Provide {
                    service: svc.clone(),
                },
            )
            .unwrap();
        let _ = r
            .execute(
                caller.id,
                1,
                Command::AcquireService {
                    service: svc.clone(),
                    minor: 0,
                },
            )
            .unwrap();
        // Pause & resume domain to obtain the planned DirectAttachment before delivery.
        assert!(r.pause_domain(&svc.domain));
        while crx.try_recv().is_ok() {}
        while prx.try_recv().is_ok() {}

        let (resumed, plans) = r.resume_domain(&svc.domain);
        assert!(resumed);
        assert_eq!(plans.len(), 1);
        // Drain any Service state event queued by resume_domain, then fill caller's 1-slot Control lane.
        while crx.try_recv().is_ok() {}
        while prx.try_recv().is_ok() {}
        ctx.try_send(ServerMessage::Result {
            id: 900,
            result: Ok(Reply::Accepted),
        })
        .unwrap();
        for plan in plans {
            let pair = plan.socket_pair();
            r.finish_direct_attachment(plan, pair);
        }

        // Partial delivery failure rolled back: 0 active grants, 0 direct_endpoints (FDs dropped),
        // provider received DirectAttach followed by rollback DirectDetach, and 0 calls_quota used.
        let shard = r.test_sole_shard();
        assert_eq!(shard.direct.grant_count(), 0);
        assert_eq!(shard.direct_endpoints.len(), 0);
        assert_eq!(shard.calls_lease.used(), 0);
        drop(shard);
        assert_eq!(r.global.calls_quota.leased(), 0);
        assert_eq!(caller.0.session_quota.pending_calls_used(), 0);

        let mut saw_attach = false;
        let mut saw_detach = false;
        while let Ok(msg) = prx.try_recv() {
            match msg {
                ServerMessage::Event(Event::DirectAttach { .. }) => saw_attach = true,
                ServerMessage::Event(Event::DirectDetach { .. }) => saw_detach = true,
                _ => {}
            }
        }
        assert!(
            saw_attach,
            "provider should have received first DirectAttach"
        );
        assert!(
            saw_detach,
            "partial delivery failure must roll back provider with DirectDetach"
        );
        r.disconnect(&caller);
        r.disconnect(&provider);
    }

    // 2) Active direct grants consume 0 calls_quota / 0 SessionQuota.pending_calls,
    //    and unacked FD 5 s expiry drops daemon-held FDs while preserving active grant.
    {
        let (r, provider, mut prx, caller, mut crx, _, _) = setup_direct_runtime();
        while prx.try_recv().is_ok() {}
        while crx.try_recv().is_ok() {}
        {
            let shard = r.test_sole_shard();
            assert!(shard.direct.grant_count() >= 1);
            assert_eq!(shard.calls_lease.used(), 0);
            assert!(
                shard
                    .direct_endpoints
                    .values()
                    .any(|ep| ep.provider_fd.is_some() || ep.caller_fd.is_some()),
                "unacked direct grant holds daemon-side FDs until ACK or 5s expiry"
            );
        }
        assert_eq!(r.global.calls_quota.leased(), 0);
        assert_eq!(caller.0.session_quota.pending_calls_used(), 0);

        // Expire unacked FDs at DIRECT_ATTACH_FD_HOLD + 1s: FDs drop, active grants stay intact.
        let active_before = r.test_sole_shard().direct.grant_count();
        let future = r.global.now() + DIRECT_ATTACH_FD_HOLD + Duration::from_secs(1);
        r.test_sole_shard()
            .expire_direct_attach_fds_instant(&r.global, future);
        {
            let shard = r.test_sole_shard();
            assert_eq!(shard.direct.grant_count(), active_before);
            assert_eq!(shard.direct.unacked_fd_count(), 0);
            assert!(
                shard
                    .direct_endpoints
                    .values()
                    .all(|ep| ep.provider_fd.is_none() && ep.caller_fd.is_none()),
                "5s expiry must drop all unacked daemon-held FDs without revoking active grants"
            );
        }
        r.disconnect(&caller);
        r.disconnect(&provider);
        assert_eq!(r.test_sole_shard().direct.grant_count(), 0);
        assert_eq!(r.test_sole_shard().direct_endpoints.len(), 0);
        assert_eq!(r.global.calls_quota.leased(), 0);
        assert_eq!(r.global.registry_quota.leased(), 0);
    }
}

#[test]
fn token_release_detaches_direct_grants_with_stale_handle_not_cancelled() {
    let (r, provider, mut prx, caller, mut crx, _, token) = setup_direct_runtime();
    while prx.try_recv().is_ok() {}
    while crx.try_recv().is_ok() {}

    r.execute(caller.id(), 77, Command::Release { handle: token })
        .unwrap();

    let mut provider_detach_codes = Vec::new();
    while let Ok(msg) = prx.try_recv() {
        if let ServerMessage::Event(Event::DirectDetach { reason, .. }) = msg {
            provider_detach_codes.push(reason.code);
        }
    }
    assert!(
        !provider_detach_codes.is_empty(),
        "releasing caller access token must emit DirectDetach to provider"
    );
    assert!(
        provider_detach_codes
            .iter()
            .all(|c| *c == ErrorCode::StaleHandle),
        "normal caller token release must detach with StaleHandle, got {provider_detach_codes:?}"
    );

    r.disconnect(&caller);
    r.disconnect(&provider);
}
