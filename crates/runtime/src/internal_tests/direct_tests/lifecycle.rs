use super::*;

#[test]
fn control_disconnect_revokes_active_grant() {
    let (r, provider, mut prx, caller, mut crx, _, _) = setup_direct_runtime();
    let attach = |rx: &mut crate::RuntimeReceiver| {
        drain_events(rx)
            .into_iter()
            .find_map(|e| match e {
                Event::DirectAttach {
                    grant,
                    endpoint: Some(fd),
                } => Some((grant, fd)),
                _ => None,
            })
            .unwrap()
    };
    let (p, _left) = attach(&mut prx);
    let (c, _right) = attach(&mut crx);
    assert_eq!(p.key, c.key);
    assert_eq!(p.provider_resource.session, provider.session());
    r.disconnect_with_reason(&caller, TerminationReason::ControlDisconnect);
    assert!(
        drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { key, .. } if *key == p.key))
    );
    assert!(r.test_sole_shard().direct.grant_count() == 0);
}

#[test]
fn ff_and_scoped_event_without_rr_revoke_independently() {
    let prov_cfg = someipx_config::ConfigDocument::parse(
        "ff-only-prov.toml",
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups=[1]\n[[services.events]]\nid=0x8001\ngroups=[1]\ntransport='tcp'\n[[services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n",
    )
    .unwrap();
    let cons_cfg = someipx_config::ConfigDocument::parse(
        "ff-only-cons.toml",
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups=[1]\n[[remote_services.events]]\nid=0x8001\ngroups=[1]\ntransport='tcp'\n[[remote_services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n",
    )
    .unwrap();
    let r = Runtime::new(79);
    let (ptx, mut prx) = crate::runtime_channel(32);
    let (ctx, mut crx) = crate::runtime_channel(32);
    let provider = r
        .attach_configured("provider".into(), ptx, &prov_cfg)
        .unwrap();
    let caller = r
        .attach_configured("caller".into(), ctx, &cons_cfg)
        .unwrap();
    r.set_peer_identity(&provider, test_peer());
    r.set_peer_identity(&caller, test_peer());
    let service = sample_service();
    r.execute(
        provider.id,
        1,
        Command::RegisterMethod {
            service: service.clone(),
            method: 2,
        },
    )
    .unwrap();
    r.execute(
        provider.id,
        2,
        Command::Provide {
            service: service.clone(),
        },
    )
    .unwrap();
    let Reply::Handle { handle: token } = r
        .execute(caller.id, 1, Command::AcquireService { service, minor: 0 })
        .unwrap()
        .unwrap()
    else {
        panic!("token");
    };
    assert!(drain_events(&mut crx).into_iter().any(|e| matches!(
        e,
        Event::DirectAttach { grant, .. } if grant.fire_and_forget == [2] && grant.methods == [2]
    )));
    let Some(Reply::Handle { handle }) = r
        .execute(
            caller.id,
            9,
            Command::SubscribeWithToken {
                handle: token,
                events: vec![0x8001],
            },
        )
        .unwrap()
    else {
        panic!()
    };
    r.execute(
        provider.id,
        10,
        Command::RegisterEvent {
            service: sample_service(),
            event: 0x8001,
        },
    )
    .unwrap();
    assert!(drain_events(&mut prx).into_iter().any(|e| matches!(
        e,
        Event::DirectAttach { grant, .. } if grant.subscription == Some(handle) && grant.methods == [0x8001]
    )));
    assert_eq!(r.test_sole_shard().direct.grant_count(), 2);
    r.execute(caller.id, 11, Command::Release { handle })
        .unwrap();
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);
    assert!(
        r.test_sole_shard()
            .direct
            .iter()
            .all(|(_, g)| g.scope.members().len() == 1 && g.scope.contains_member(2))
    );
}

#[test]
fn token_and_subscription_own_dedicated_socketpairs_and_repropose_on_member_change() {
    let r = Runtime::new(78);
    let (ptx, mut prx) = crate::runtime_channel(32);
    let (ctx, mut crx) = crate::runtime_channel(32);
    let provider = r
        .attach_configured("provider".into(), ptx, &rr_config("local"))
        .unwrap();
    let caller = r
        .attach_configured("caller".into(), ctx, &consumer_config("local"))
        .unwrap();
    r.set_peer_identity(&provider, test_peer());
    r.set_peer_identity(&caller, test_peer());
    let service = sample_service();
    let Reply::Handle { handle: m1_handle } = r
        .execute(
            provider.id,
            1,
            Command::RegisterMethod {
                service: service.clone(),
                method: 1,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("m1 handle");
    };
    r.execute(
        provider.id,
        2,
        Command::RegisterMethod {
            service: service.clone(),
            method: 2,
        },
    )
    .unwrap();
    r.execute(
        provider.id,
        3,
        Command::Provide {
            service: service.clone(),
        },
    )
    .unwrap();
    let Reply::Handle { handle: token } = r
        .execute(
            caller.id,
            1,
            Command::AcquireService {
                service: service.clone(),
                minor: 0,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("token");
    };
    let p_attaches: Vec<_> = drain_events(&mut prx)
        .into_iter()
        .filter_map(|e| match e {
            Event::DirectAttach { grant, endpoint } => Some((grant, endpoint.is_some())),
            _ => None,
        })
        .collect();
    let c_attaches: Vec<_> = drain_events(&mut crx)
        .into_iter()
        .filter_map(|e| match e {
            Event::DirectAttach { grant, endpoint } => Some((grant, endpoint.is_some())),
            _ => None,
        })
        .collect();
    // Both methods of the token collapse into 1 dedicated 1:1 method socketpair.
    assert_eq!(p_attaches.len(), 1);
    assert_eq!(c_attaches.len(), 1);
    assert!(p_attaches[0].1 && c_attaches[0].1);
    assert_eq!(p_attaches[0].0.methods, vec![1, 2]);
    assert_eq!(c_attaches[0].0.methods, vec![1, 2]);

    let Reply::Handle { handle: sub } = r
        .execute(
            caller.id,
            2,
            Command::SubscribeWithToken {
                handle: token,
                events: vec![0x8001],
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("sub");
    };
    r.execute(
        provider.id,
        4,
        Command::RegisterEvent {
            service: service.clone(),
            event: 0x8001,
        },
    )
    .unwrap();
    let p_ev: Vec<_> = drain_events(&mut prx)
        .into_iter()
        .filter_map(|e| match e {
            Event::DirectAttach { grant, endpoint } => Some((grant, endpoint.is_some())),
            _ => None,
        })
        .collect();
    let c_ev: Vec<_> = drain_events(&mut crx)
        .into_iter()
        .filter_map(|e| match e {
            Event::DirectAttach { grant, endpoint } => Some((grant, endpoint.is_some())),
            _ => None,
        })
        .collect();
    assert_eq!(p_ev.len(), 1);
    assert_eq!(c_ev.len(), 1);
    assert!(
        p_ev[0].1 && c_ev[0].1,
        "event subscription must own a dedicated socketpair"
    );
    assert_eq!(p_ev[0].0.subscription, Some(sub));
    assert_eq!(r.test_sole_shard().direct.grant_count(), 2);

    // Releasing required method 1 revokes the [1, 2] method grant without touching
    // the independent event subscription grant.
    r.execute(provider.id, 5, Command::Release { handle: m1_handle })
        .unwrap();
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);
    assert!(
        r.test_sole_shard()
            .direct
            .iter()
            .all(|(_, g)| g.scope.subscription() == Some(HandleId(sub)))
    );

    // Releasing the event subscription revokes the remaining event grant.
    r.execute(caller.id, 3, Command::Release { handle: sub })
        .unwrap();
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);
    assert_eq!(r.test_sole_shard().direct.grant_count(), 0);

    // Re-registering method 1 restores local completeness and attaches a fresh [1, 2] dedicated socketpair.
    r.execute(
        provider.id,
        6,
        Command::RegisterMethod { service, method: 1 },
    )
    .unwrap();
    let reattached: Vec<_> = drain_events(&mut crx)
        .into_iter()
        .filter_map(|e| match e {
            Event::DirectAttach { grant, endpoint } => Some((grant, endpoint.is_some())),
            _ => None,
        })
        .collect();
    assert_eq!(reattached.len(), 1);
    assert!(
        reattached[0].1,
        "replacement method grant must carry its own dedicated FD"
    );
    assert_eq!(reattached[0].0.methods, vec![1, 2]);
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);
}

#[test]
fn auto_direct_allows_e2e_and_excludes_field_multi_provider_and_remote_proxy() {
    // 1) E2E-protected methods share the local direct channel with ordinary methods.
    let prov_e2e = someipx_config::ConfigDocument::parse(
        "prov-e2e.toml",
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n[[services.methods]]\nid = 1\ntransport = 'tcp'\n[[services.methods]]\nid = 2\ntransport = 'tcp'\ne2e = { profile = 'p04m', data_id = 0x11223344, max_delta_counter = 1 }\n[[services.events]]\nid = 0x8001\ntransport = 'tcp'\ngroups = [1]\ne2e = { profile = 'p04', data_id = 0x55667788, max_delta_counter = 1 }\n",
    )
    .unwrap();
    let cons_e2e = someipx_config::ConfigDocument::parse(
        "cons-e2e.toml",
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n[[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n[[remote_services.methods]]\nid = 2\ntransport = 'tcp'\ne2e = { profile = 'p04m', data_id = 0x11223344, max_delta_counter = 1, source_id = 7 }\n[[remote_services.events]]\nid = 0x8001\ntransport = 'tcp'\ngroups = [1]\ne2e = { profile = 'p04', data_id = 0x55667788, max_delta_counter = 1 }\n",
    )
    .unwrap();
    let r = Runtime::new(80);
    let (ptx, _prx) = crate::runtime_channel(32);
    let (ctx, _crx) = crate::runtime_channel(32);
    let prov = r.attach_configured("prov".into(), ptx, &prov_e2e).unwrap();
    let cons = r.attach_configured("cons".into(), ctx, &cons_e2e).unwrap();
    r.set_peer_identity(&prov, test_peer());
    r.set_peer_identity(&cons, test_peer());
    let service = sample_service();
    for method in [1, 2] {
        r.execute(
            prov.id,
            u64::from(method),
            Command::RegisterMethod {
                service: service.clone(),
                method,
            },
        )
        .unwrap();
    }
    r.execute(
        prov.id,
        3,
        Command::Provide {
            service: service.clone(),
        },
    )
    .unwrap();
    r.execute(
        prov.id,
        4,
        Command::RegisterEvent {
            service: service.clone(),
            event: 0x8001,
        },
    )
    .unwrap();
    let Some(Reply::Handle { handle: token }) = r
        .execute(
            cons.id,
            1,
            Command::AcquireService {
                service: service.clone(),
                minor: 0,
            },
        )
        .unwrap()
    else {
        panic!("expected service handle");
    };
    r.execute(
        cons.id,
        2,
        Command::SubscribeWithToken {
            handle: token,
            events: vec![0x8001],
        },
    )
    .unwrap();
    let mut granted: Vec<u16> = r
        .test_sole_shard()
        .direct
        .iter()
        .flat_map(|(_, g)| g.scope.members().iter().copied())
        .collect();
    granted.sort_unstable();
    assert_eq!(granted, vec![1, 2, 0x8001]);

    // 2) Field-only service stays centralized (no direct grant).
    let prov_field = someipx_config::ConfigDocument::parse(
        "prov-field.toml",
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n[[services.methods]]\nid = 0x100\ntransport = 'tcp'\n[[services.methods]]\nid = 0x101\ntransport = 'tcp'\n[[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n[[services.fields]]\nname = 'f1'\ngetter = 0x100\nsetter = 0x101\nnotifier = 0x8001\n",
    )
    .unwrap();
    let cons_field = someipx_config::ConfigDocument::parse(
        "cons-field.toml",
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n[[remote_services.methods]]\nid = 0x100\ntransport = 'tcp'\n[[remote_services.methods]]\nid = 0x101\ntransport = 'tcp'\n[[remote_services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n[[remote_services.fields]]\nname = 'f1'\ngetter = 0x100\nsetter = 0x101\nnotifier = 0x8001\n",
    )
    .unwrap();
    let r_field = Runtime::new(81);
    let (ptx, _prx) = crate::runtime_channel(32);
    let (ctx, _crx) = crate::runtime_channel(32);
    let prov = r_field
        .attach_configured("prov".into(), ptx, &prov_field)
        .unwrap();
    let cons = r_field
        .attach_configured("cons".into(), ctx, &cons_field)
        .unwrap();
    r_field.set_peer_identity(&prov, test_peer());
    r_field.set_peer_identity(&cons, test_peer());
    r_field
        .execute(
            prov.id,
            1,
            Command::RegisterField {
                service: service.clone(),
                field: 1,
                getter: Some(0x100),
                setter: Some(0x101),
                notifier: Some(0x8001),
                initial: Some(vec![1].into()),
                initial_wire_prefix: None,
            },
        )
        .unwrap();
    r_field
        .execute(
            prov.id,
            2,
            Command::Provide {
                service: service.clone(),
            },
        )
        .unwrap();
    let Reply::Handle { handle: tok } = r_field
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
        panic!("token");
    };
    r_field
        .execute(
            cons.id,
            2,
            Command::SubscribeWithToken {
                handle: tok,
                events: vec![0x8001],
            },
        )
        .unwrap();
    assert!(r_field.test_sole_shard().direct.grant_count() == 0);

    // 3) Multi-provider collaborative service stays centralized.
    let r_collab = Runtime::new(82);
    let (p1tx, _p1rx) = crate::runtime_channel(32);
    let (p2tx, _p2rx) = crate::runtime_channel(32);
    let (ctx, _crx) = crate::runtime_channel(32);
    let p1 = r_collab
        .attach_configured("p1".into(), p1tx, &rr_config("local"))
        .unwrap();
    let p2 = r_collab
        .attach_configured("p2".into(), p2tx, &rr_config("local"))
        .unwrap();
    let cons = r_collab
        .attach_configured("cons".into(), ctx, &consumer_config("local"))
        .unwrap();
    for handle in [&p1, &p2, &cons] {
        r_collab.set_peer_identity(handle, test_peer());
    }
    r_collab
        .execute(
            p1.id,
            1,
            Command::RegisterMethod {
                service: service.clone(),
                method: 1,
            },
        )
        .unwrap();
    r_collab
        .execute(
            p2.id,
            1,
            Command::RegisterMethod {
                service: service.clone(),
                method: 2,
            },
        )
        .unwrap();
    r_collab
        .execute(
            p1.id,
            2,
            Command::Provide {
                service: service.clone(),
            },
        )
        .unwrap()
        .unwrap();
    r_collab
        .execute(
            p2.id,
            2,
            Command::Provide {
                service: service.clone(),
            },
        )
        .unwrap()
        .unwrap();
    r_collab
        .execute(
            cons.id,
            1,
            Command::AcquireService {
                service: service.clone(),
                minor: 0,
            },
        )
        .unwrap()
        .unwrap();
    assert!(r_collab.test_sole_shard().direct.grant_count() == 0);

    // 4) Remote proxy service (cross-node) stays centralized.
    let r_remote = Runtime::new(83);
    let (ptx, _prx) = crate::runtime_channel(32);
    let (ctx, _crx) = crate::runtime_channel(32);
    let cons = r_remote
        .attach_configured("cons".into(), ctx, &consumer_config("local"))
        .unwrap();
    r_remote.set_peer_identity(&cons, test_peer());
    r_remote
        .execute(
            cons.id,
            1,
            Command::Use {
                service: service.clone(),
            },
        )
        .unwrap()
        .unwrap();
    let period = r_remote
        .used_service_period(&service)
        .expect("service interest period");
    let proxy = r_remote
        .attach_remote_proxy("remote-proxy".into(), ptx, &rr_config("local"), period)
        .unwrap();
    for method in [1, 2] {
        r_remote
            .execute(
                proxy.id,
                u64::from(method),
                Command::RegisterMethod {
                    service: service.clone(),
                    method,
                },
            )
            .unwrap()
            .unwrap();
    }
    r_remote
        .execute(
            proxy.id,
            3,
            Command::Provide {
                service: service.clone(),
            },
        )
        .unwrap()
        .unwrap();
    r_remote
        .execute(cons.id, 2, Command::AcquireService { service, minor: 0 })
        .unwrap()
        .unwrap();
    assert!(r_remote.test_sole_shard().direct.grant_count() == 0);
}

#[test]
fn offline_domain_revokes_and_suppresses_and_stale_epoch_tokens_are_skipped() {
    let (r, _provider, mut prx, caller, _crx, _prov_handle, token) = setup_direct_runtime();
    let service = sample_service();
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);

    // Going offline revokes active grants in that domain and blocks new proposals.
    r.set_domain_online(&service.domain, false);
    assert!(r.test_sole_shard().direct.grant_count() == 0);
    assert!(
        drain_events(&mut prx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count()
            == 1
    );
    r.test_sole_shard()
        .maybe_propose_direct_for_token(&r.global, &caller.0, token, &service, 0);
    assert!(r.test_sole_shard().direct.grant_count() == 0);

    // Bringing the domain back online does not re-propose for a stale token incarnation
    // after the provider withdraws and re-provides.
    r.set_domain_online(&service.domain, true);
    r.execute(
        _provider.id,
        90,
        Command::Release {
            handle: _prov_handle,
        },
    )
    .unwrap()
    .unwrap();
    r.execute(
        _provider.id,
        91,
        Command::Provide {
            service: service.clone(),
        },
    )
    .unwrap()
    .unwrap();
    r.maybe_propose_direct_for_service(&service);
    assert!(r.test_sole_shard().direct.grant_count() == 0);

    // A newly acquired token matching the new incarnation is eligible again once online.
    let Reply::Handle { handle: _fresh_tok } = r
        .execute(
            caller.id,
            92,
            Command::AcquireService {
                service: service.clone(),
                minor: 0,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("expected fresh token")
    };
    r.maybe_propose_direct_for_service(&service);
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);
}

#[test]
fn direct_attach_holds_fds_until_ack_or_expiry() {
    let (r, provider, mut prx, caller, mut crx, _, _) = setup_direct_runtime();
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);

    let first_key = {
        let shard = r.test_sole_shard();
        shard
            .direct
            .iter()
            .find(|&(&k, _)| {
                shard
                    .direct_endpoints
                    .get(&k)
                    .is_some_and(|ep| ep.provider_fd.is_some() && ep.caller_fd.is_some())
            })
            .map(|(&k, _)| from_proto_grant_key(k))
            .expect("channel-opening grant holds both socketpair fds")
    };
    let proto_first_key = to_proto_grant_key(first_key);

    // Wrong app cannot clear either fd.
    r.test_sole_shard()
        .handle_direct_attach_ack(&r.global, 99999, first_key);
    {
        let shard = r.test_sole_shard();
        let ep = shard.direct_endpoints.get(&proto_first_key).unwrap();
        assert!(ep.provider_fd.is_some());
        assert!(ep.caller_fd.is_some());
    }

    // Provider ack clears only provider_fd; caller ack clears caller_fd.
    r.test_sole_shard()
        .handle_direct_attach_ack(&r.global, provider.id, first_key);
    {
        let shard = r.test_sole_shard();
        let ep = shard.direct_endpoints.get(&proto_first_key).unwrap();
        assert!(ep.provider_fd.is_none());
        assert!(ep.caller_fd.is_some());
    }

    r.test_sole_shard()
        .handle_direct_attach_ack(&r.global, caller.id, first_key);
    {
        let shard = r.test_sole_shard();
        let ep = shard.direct_endpoints.get(&proto_first_key).unwrap();
        assert!(ep.provider_fd.is_none());
        assert!(ep.caller_fd.is_none());
        assert_eq!(shard.direct.unacked_fd_count(), 0);
    }

    // Expiry releases unacked fds on a fresh grant if peers never acknowledge,
    // without revoking the active grant itself.
    let (r2, _, _, _, _, _, _) = setup_direct_runtime();
    let unacked_key = {
        let shard = r2.test_sole_shard();
        shard
            .direct
            .iter()
            .find(|&(&k, _)| {
                shard
                    .direct_endpoints
                    .get(&k)
                    .is_some_and(|ep| ep.provider_fd.is_some() && ep.caller_fd.is_some())
            })
            .map(|(&k, _)| k)
            .expect("fresh grant holds unacked fds")
    };
    let grant_count_before = r2.test_sole_shard().direct.grant_count();
    r2.test_sole_shard().expire_direct_attach_fds_instant(
        &r2.global,
        Instant::now() + DIRECT_ATTACH_FD_HOLD + Duration::from_secs(1),
    );
    {
        let shard = r2.test_sole_shard();
        let ep = shard.direct_endpoints.get(&unacked_key).unwrap();
        assert!(ep.provider_fd.is_none());
        assert!(ep.caller_fd.is_none());
        assert_eq!(shard.direct.unacked_fd_count(), 0);
        assert_eq!(shard.direct.grant_count(), grant_count_before);
    }
}

#[test]
fn direct_event_fanout_tracks_acked_direct_vs_centralized_and_sd() {
    let (r, provider, mut prx, caller, mut crx, _, token) = setup_direct_runtime();
    let service = sample_service();
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);

    r.execute(
        provider.id,
        10,
        Command::RegisterEvent {
            service: service.clone(),
            event: 0x8001,
        },
    )
    .unwrap();
    let Reply::Handle { handle: _sub } = r
        .execute(
            caller.id,
            10,
            Command::SubscribeWithToken {
                handle: token,
                events: vec![0x8001],
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("expected subscription handle");
    };

    let ev_grant = drain_events(&mut prx)
        .into_iter()
        .find_map(|e| match e {
            Event::DirectAttach { grant, .. } if grant.subscription.is_some() => Some(grant.key),
            _ => None,
        })
        .expect("provider receives event DirectAttach");

    // Before provider acknowledges attachment, DirectEventFanout(false) must NOT be sent.
    assert!(
        drain_events(&mut prx)
            .iter()
            .all(|e| !matches!(e, Event::DirectEventFanout { .. }))
    );

    // Provider ACK transitions has_non_direct -> false when only direct subscribers exist.
    r.execute(provider.id, 11, Command::DirectAttachAck { key: ev_grant })
        .unwrap();
    assert!(drain_events(&mut prx).iter().any(|e| matches!(
        e,
        Event::DirectEventFanout {
            event: 0x8001,
            has_non_direct: false,
            ..
        }
    )));

    // Adding a centralized-only subscriber (unscoped Subscribe) flips has_non_direct -> true.
    let (c2tx, _c2rx) = crate::runtime_channel(32);
    let central = r
        .attach_configured("central".into(), c2tx, &consumer_config("local"))
        .unwrap();
    let Reply::Handle {
        handle: central_sub,
    } = r
        .execute(
            central.id,
            1,
            Command::Subscribe {
                service: service.clone(),
                events: vec![0x8001],
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("expected central sub");
    };
    assert!(drain_events(&mut prx).iter().any(|e| matches!(
        e,
        Event::DirectEventFanout {
            event: 0x8001,
            has_non_direct: true,
            ..
        }
    )));

    // Releasing the centralized subscriber flips has_non_direct back -> false.
    r.execute(
        central.id,
        2,
        Command::Release {
            handle: central_sub,
        },
    )
    .unwrap();
    assert!(drain_events(&mut prx).iter().any(|e| matches!(
        e,
        Event::DirectEventFanout {
            event: 0x8001,
            has_non_direct: false,
            ..
        }
    )));

    // Activating SD on the domain flips has_non_direct -> true; deactivating flips -> false.
    r.set_sd_domain_active(&service.domain, true);
    assert!(drain_events(&mut prx).iter().any(|e| matches!(
        e,
        Event::DirectEventFanout {
            event: 0x8001,
            has_non_direct: true,
            ..
        }
    )));
    r.set_sd_domain_active(&service.domain, false);
    assert!(drain_events(&mut prx).iter().any(|e| matches!(
        e,
        Event::DirectEventFanout {
            event: 0x8001,
            has_non_direct: false,
            ..
        }
    )));
}
