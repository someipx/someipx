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
    let drained_grant = drain_events(&mut crx)
        .into_iter()
        .find_map(|e| match e {
            Event::DirectDetach {
                key,
                generation,
                drain: true,
                ..
            } => Some((key, generation)),
            _ => None,
        })
        .expect("caller must receive soft-drain DirectDetach");
    assert!(
        drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { drain: true, .. }))
    );
    // Simulate caller finishing soft-drain cleanly: retires draining grant without
    // emitting a racing hard detach to the provider.
    assert!(
        r.execute(
            cons.id,
            3,
            Command::DirectDetach {
                key: drained_grant.0,
                generation: drained_grant.1,
                reason: Error::new(ErrorCode::StaleHandle, "soft drain complete"),
            },
        )
        .is_ok()
    );
    assert!(
        drain_events(&mut prx).is_empty(),
        "clean caller soft-drain completion must not emit a racing detach to provider"
    );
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
fn soft_drain_hard_revocation_overrides_across_all_lifecycle_triggers() {
    struct DenyMethods;
    impl crate::Authorizer for DenyMethods {
        fn authorize(&self, _: &Command, _: &crate::AuthorizationContext<'_>) -> Result<(), Error> {
            Ok(())
        }
        fn authorize_direct(&self, ctx: &crate::DirectGrantContext<'_>) -> Result<(), Error> {
            match ctx.member {
                crate::DirectMember::Method { .. } => {
                    Err(Error::new(ErrorCode::NotOwner, "denied"))
                }
                crate::DirectMember::Event { .. } => Ok(()),
            }
        }
    }

    let setup = || {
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
        let Reply::Handle { handle: method_h } = r
            .execute(
                prov.id,
                1,
                Command::RegisterMethod {
                    service: service.clone(),
                    method: 1,
                },
            )
            .unwrap()
            .unwrap()
        else {
            panic!("expected method handle");
        };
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
        let _ = drain_events(&mut crx);
        let _ = drain_events(&mut prx);
        (r, service, prov, prx, cons, crx, method_h, token)
    };

    let hard_detaches = |evs: Vec<Event>| -> Vec<(GrantKey, u64)> {
        evs.into_iter()
            .filter_map(|e| match e {
                Event::DirectDetach {
                    key,
                    generation,
                    drain: false,
                    ..
                } => Some((key, generation)),
                _ => None,
            })
            .collect()
    };
    let soft_detach = |evs: Vec<Event>| -> (GrantKey, u64) {
        evs.into_iter()
            .find_map(|e| match e {
                Event::DirectDetach {
                    key,
                    generation,
                    drain: true,
                    ..
                } => Some((key, generation)),
                _ => None,
            })
            .expect("expected soft DirectDetach")
    };

    // 1) Policy tightening (`set_authorizer`) overrides soft-draining method grant,
    //    emitting hard detach to BOTH caller & provider while keeping sibling Event grant.
    {
        let (r, _svc, prov, mut prx, cons, mut crx, _, _) = setup();
        let _w = r.start_request_trace(0x1234, 1, 5, true).unwrap();
        let soft = soft_detach(drain_events(&mut crx));
        let _ = drain_events(&mut prx);
        r.set_authorizer(Box::new(DenyMethods));
        assert!(hard_detaches(drain_events(&mut crx)).contains(&soft));
        assert!(hard_detaches(drain_events(&mut prx)).contains(&soft));
        let active: usize = r
            .inspect()
            .shards
            .iter()
            .map(|s| s.direct_grant_count)
            .sum();
        assert_eq!(active, 1, "sibling Event grant must stay active");
        r.disconnect(&cons);
        r.disconnect(&prov);
    }

    // 2) Explicit `revoke_direct_grants` overrides soft-draining method grant.
    {
        let (r, svc, prov, mut prx, cons, mut crx, _, _) = setup();
        let _w = r.start_request_trace(0x1234, 1, 5, true).unwrap();
        let soft = soft_detach(drain_events(&mut crx));
        let _ = drain_events(&mut prx);
        let revoked = r.revoke_direct_grants(
            {
                let svc = svc.clone();
                move |info| info.service == &svc && info.subscription.is_none()
            },
            "explicit hard revoke during drain",
        );
        assert_eq!(revoked, 1);
        assert!(hard_detaches(drain_events(&mut crx)).contains(&soft));
        assert!(hard_detaches(drain_events(&mut prx)).contains(&soft));
        r.disconnect(&cons);
        r.disconnect(&prov);
    }

    // 3) Consumer token release during soft-drain emits hard detach to provider.
    {
        let (r, _svc, prov, mut prx, cons, mut crx, _, token) = setup();
        let _w = r.start_request_trace(0x1234, 1, 5, true).unwrap();
        let soft = soft_detach(drain_events(&mut crx));
        let _ = drain_events(&mut prx);
        let _ = r
            .execute(cons.id, 10, Command::Release { handle: token })
            .unwrap();
        assert!(hard_detaches(drain_events(&mut prx)).contains(&soft));
        r.disconnect(&cons);
        r.disconnect(&prov);
    }

    // 4) Provider method unregister during soft-drain emits hard detach to caller.
    {
        let (r, _svc, prov, mut prx, cons, mut crx, method_h, _) = setup();
        let _w = r.start_request_trace(0x1234, 1, 5, true).unwrap();
        let soft = soft_detach(drain_events(&mut crx));
        let _ = drain_events(&mut prx);
        let _ = r
            .execute(prov.id, 10, Command::Release { handle: method_h })
            .unwrap();
        assert!(hard_detaches(drain_events(&mut crx)).contains(&soft));
        r.disconnect(&cons);
        r.disconnect(&prov);
    }

    // 5) Domain pause during soft-drain emits hard detach to BOTH caller & provider.
    {
        let (r, svc, prov, mut prx, cons, mut crx, _, _) = setup();
        let _w = r.start_request_trace(0x1234, 1, 5, true).unwrap();
        let soft = soft_detach(drain_events(&mut crx));
        let _ = drain_events(&mut prx);
        assert!(r.pause_domain(&svc.domain));
        assert!(hard_detaches(drain_events(&mut crx)).contains(&soft));
        assert!(hard_detaches(drain_events(&mut prx)).contains(&soft));
        r.disconnect(&cons);
        r.disconnect(&prov);
    }

    // 6) Control disconnect during soft-drain emits hard detach to surviving peer.
    {
        let (r, _svc, prov, mut prx, cons, mut crx, _, _) = setup();
        let _w = r.start_request_trace(0x1234, 1, 5, true).unwrap();
        let soft = soft_detach(drain_events(&mut crx));
        let _ = drain_events(&mut prx);
        r.disconnect(&cons);
        assert!(hard_detaches(drain_events(&mut prx)).contains(&soft));
        r.disconnect(&prov);
    }

    // 7) Trace end restores a fresh generation while old draining generation remains
    //    independently hard-revocable and stale peer detaches never affect the new grant.
    {
        let (r, _svc, prov, mut prx, cons, mut crx, _, _) = setup();
        let w = r.start_request_trace(0x1234, 1, 5, true).unwrap();
        let soft = soft_detach(drain_events(&mut crx));
        let _ = drain_events(&mut prx);
        let _ = w.finish();
        let new_attach = drain_events(&mut crx)
            .into_iter()
            .find_map(|e| match e {
                Event::DirectAttach { grant, .. } => Some((grant.key, grant.generation)),
                _ => None,
            })
            .expect("fresh replacement method grant must attach after trace finish");
        assert_ne!(new_attach, soft);
        let _ = drain_events(&mut prx);
        // Late soft-drain completion for old generation retires ONLY the old generation!
        assert!(
            r.execute(
                cons.id,
                99,
                Command::DirectDetach {
                    key: soft.0,
                    generation: soft.1,
                    reason: Error::new(ErrorCode::StaleHandle, "late drain done"),
                },
            )
            .is_ok()
        );
        let active: usize = r
            .inspect()
            .shards
            .iter()
            .map(|s| s.direct_grant_count)
            .sum();
        assert_eq!(
            active, 2,
            "new method grant and event grant must both stay active"
        );
        r.disconnect(&cons);
        r.disconnect(&prov);
    }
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
        assert_eq!(plans.len(), 2);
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
        if let ServerMessage::Event(Event::DirectDetach { reason, drain, .. }) = msg {
            assert!(!drain);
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
