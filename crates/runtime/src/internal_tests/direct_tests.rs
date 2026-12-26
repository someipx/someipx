use super::*;
use someipx_ipc::{Command, Reply};

fn sample_service() -> ServiceKey {
    ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    }
}

fn test_peer() -> someipx_ipc::local_auth::PeerIdentity {
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    someipx_ipc::local_auth::unix_peer_identity(&a).unwrap()
}

fn rr_config(domain: &str) -> someipx_config::ConfigDocument {
    someipx_config::ConfigDocument::parse(
        "rr.toml",
        &format!(
            "schema_version = 1\n[[domains]]\nname = '{domain}'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[services]]\ndomain = '{domain}'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups=[1]\n[[services.events]]\nid=0x8001\ngroups=[1]\ntransport='tcp'\n[[services.methods]]\nid = 1\ntransport = 'tcp'\n[[services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n"
        ),
    )
    .unwrap()
}

fn consumer_config(domain: &str) -> someipx_config::ConfigDocument {
    someipx_config::ConfigDocument::parse(
        "consumer.toml",
        &format!(
            "schema_version = 1\n[[domains]]\nname = '{domain}'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = '{domain}'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups=[1]\n[[remote_services.events]]\nid=0x8001\ngroups=[1]\ntransport='tcp'\n[[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n[[remote_services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n"
        ),
    )
    .unwrap()
}

fn setup_direct_runtime() -> (
    Runtime,
    crate::SessionHandle,
    crate::RuntimeReceiver,
    crate::SessionHandle,
    crate::RuntimeReceiver,
    u64,
    u64,
) {
    let r = Runtime::new(77);
    let (ptx, prx) = crate::runtime_channel(32);
    let (ctx, crx) = crate::runtime_channel(32);
    let provider = r
        .attach_configured("provider".into(), ptx, &rr_config("local"))
        .unwrap();
    let caller = r
        .attach_configured("caller".into(), ctx, &consumer_config("local"))
        .unwrap();
    r.set_peer_identity(&provider, test_peer());
    r.set_peer_identity(&caller, test_peer());
    let service = sample_service();
    let Reply::Handle { handle: _ } = r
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
        panic!("handle");
    };
    let Reply::Handle { handle: _ } = r
        .execute(
            provider.id,
            2,
            Command::RegisterMethod {
                service: service.clone(),
                method: 2,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("handle");
    };
    let Reply::Handle {
        handle: provider_handle,
    } = r
        .execute(
            provider.id,
            3,
            Command::Provide {
                service: service.clone(),
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("provide handle");
    };
    let Reply::Handle {
        handle: token_handle,
    } = r
        .execute(caller.id, 1, Command::AcquireService { service, minor: 0 })
        .unwrap()
        .unwrap()
    else {
        panic!("token handle");
    };
    (r, provider, prx, caller, crx, provider_handle, token_handle)
}

fn drain_events(rx: &mut crate::RuntimeReceiver) -> Vec<Event> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let someipx_ipc::ServerMessage::Event(ev) = msg {
            out.push(ev);
        }
    }
    out
}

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
    assert!(r.test_sole_shard().direct.grants.is_empty());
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
    assert_eq!(r.test_sole_shard().direct.grants.len(), 2);
    r.execute(caller.id, 11, Command::Release { handle })
        .unwrap();
    assert_eq!(r.test_sole_shard().direct.grants.len(), 1);
    assert!(
        r.test_sole_shard()
            .direct
            .grants
            .values()
            .all(|g| g.methods == [2])
    );
}

#[test]
fn incremental_members_share_one_socketpair_and_revoke_individually() {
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
    let mut p_attaches: Vec<_> = drain_events(&mut prx)
        .into_iter()
        .filter_map(|e| match e {
            Event::DirectAttach { grant, endpoint } => Some((grant, endpoint.is_some())),
            _ => None,
        })
        .collect();
    let mut c_attaches: Vec<_> = drain_events(&mut crx)
        .into_iter()
        .filter_map(|e| match e {
            Event::DirectAttach { grant, endpoint } => Some((grant, endpoint.is_some())),
            _ => None,
        })
        .collect();
    assert_eq!(p_attaches.len(), 2);
    assert_eq!(c_attaches.len(), 2);
    let shared_channel = p_attaches[0].0.channel;
    assert_eq!(shared_channel, p_attaches[0].0.generation);
    assert!(p_attaches[0].1 && c_attaches[0].1);
    assert_eq!(p_attaches[1].0.channel, shared_channel);
    assert_eq!(c_attaches[1].0.channel, shared_channel);
    assert!(!p_attaches[1].1 && !c_attaches[1].1);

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
    for (grant, has_fd) in drain_events(&mut prx).into_iter().filter_map(|e| match e {
        Event::DirectAttach { grant, endpoint } => Some((grant, endpoint.is_some())),
        _ => None,
    }) {
        assert_eq!(grant.channel, shared_channel);
        assert!(!has_fd, "incremental attachment must reuse shared socket");
        p_attaches.push((grant, has_fd));
    }
    for (grant, has_fd) in drain_events(&mut crx).into_iter().filter_map(|e| match e {
        Event::DirectAttach { grant, endpoint } => Some((grant, endpoint.is_some())),
        _ => None,
    }) {
        assert_eq!(grant.channel, shared_channel);
        assert!(!has_fd, "incremental attachment must reuse shared socket");
        c_attaches.push((grant, has_fd));
    }
    assert_eq!(p_attaches.len(), 3);
    assert_eq!(c_attaches.len(), 3);
    assert_eq!(r.test_sole_shard().direct.grants.len(), 3);

    r.execute(provider.id, 5, Command::Release { handle: m1_handle })
        .unwrap();
    assert_eq!(r.test_sole_shard().direct.grants.len(), 2);
    assert!(
        r.test_sole_shard()
            .direct
            .grants
            .values()
            .all(|g| g.channel == Some(shared_channel))
    );
    assert!(
        r.test_sole_shard()
            .direct
            .grants
            .values()
            .all(|g| g.methods != [1])
    );

    r.execute(caller.id, 3, Command::Release { handle: sub })
        .unwrap();
    assert_eq!(r.test_sole_shard().direct.grants.len(), 1);
    assert!(
        r.test_sole_shard()
            .direct
            .grants
            .values()
            .all(|g| g.methods == [2] && g.channel == Some(shared_channel))
    );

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
    assert_eq!(reattached[0].0.channel, shared_channel);
    assert!(!reattached[0].1);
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
        .grants
        .values()
        .flat_map(|g| g.methods.iter().copied())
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
    assert!(r_field.test_sole_shard().direct.grants.is_empty());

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
    assert!(r_collab.test_sole_shard().direct.grants.is_empty());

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
    let period = r_remote.test_sole_shard().service_interests[&service];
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
    assert!(r_remote.test_sole_shard().direct.grants.is_empty());
}

#[test]
fn offline_domain_revokes_and_suppresses_and_stale_epoch_tokens_are_skipped() {
    let (r, _provider, mut prx, caller, _crx, _prov_handle, token) = setup_direct_runtime();
    let service = sample_service();
    assert_eq!(r.test_sole_shard().direct.grants.len(), 2);

    // Going offline revokes active grants in that domain and blocks new proposals.
    r.set_domain_online(&service.domain, false);
    assert!(r.test_sole_shard().direct.grants.is_empty());
    assert!(
        drain_events(&mut prx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count()
            == 2
    );
    {
        let mut attachments = Vec::new();
        r.test_sole_shard().maybe_propose_direct_for_token(
            &r.global,
            &caller.0,
            token,
            &service,
            0,
            &mut attachments,
        );
        assert!(attachments.is_empty());
    }
    assert!(r.test_sole_shard().direct.grants.is_empty());

    // Bringing the domain back online does not re-propose for a stale token epoch.
    r.set_domain_online(&service.domain, true);
    r.test_sole_shard()
        .access_tokens
        .get_mut(&token)
        .unwrap()
        .epoch += 1;
    assert!(r.maybe_propose_direct_for_service(&service).is_empty());
    assert!(r.test_sole_shard().direct.grants.is_empty());

    // A matching epoch token is eligible again once the domain is online.
    let current_gen = r.test_sole_shard().provider_generation(&service);
    r.test_sole_shard()
        .access_tokens
        .get_mut(&token)
        .unwrap()
        .epoch = current_gen;
    for plan in r.maybe_propose_direct_for_service(&service) {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
    assert_eq!(r.test_sole_shard().direct.grants.len(), 2);
}

#[test]
fn direct_attach_holds_fds_until_ack_or_expiry() {
    let (r, provider, mut prx, caller, mut crx, _, _) = setup_direct_runtime();
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);

    let (first_key, first_gen) = r
        .test_sole_shard()
        .direct
        .grants
        .values()
        .find(|g| g.provider_fd.is_some() && g.caller_fd.is_some())
        .map(|g| (g.key, g.generation))
        .expect("channel-opening grant holds both socketpair fds");

    // Wrong app cannot clear either fd.
    r.test_sole_shard()
        .handle_direct_attach_ack(99999, first_key, first_gen);
    {
        let shard = r.test_sole_shard();
        let entry = shard.direct.grants.get(&first_key).unwrap();
        assert!(entry.provider_fd.is_some());
        assert!(entry.caller_fd.is_some());
    }

    // Provider ack clears only provider_fd; caller ack clears caller_fd.
    r.test_sole_shard()
        .handle_direct_attach_ack(provider.id, first_key, first_gen);
    {
        let shard = r.test_sole_shard();
        let entry = shard.direct.grants.get(&first_key).unwrap();
        assert!(entry.provider_fd.is_none());
        assert!(entry.caller_fd.is_some());
    }

    r.test_sole_shard()
        .handle_direct_attach_ack(caller.id, first_key, first_gen);
    {
        let shard = r.test_sole_shard();
        let entry = shard.direct.grants.get(&first_key).unwrap();
        assert!(entry.provider_fd.is_none());
        assert!(entry.caller_fd.is_none());
    }

    // Expiry releases unacked fds if a peer never acknowledges.
    r.test_sole_shard()
        .direct
        .grants
        .get_mut(&first_key)
        .unwrap()
        .provider_fd = Some(std::sync::Arc::new(
        std::os::unix::net::UnixStream::pair().unwrap().0.into(),
    ));
    r.test_sole_shard()
        .expire_direct_attach_fds(Instant::now() + DIRECT_ATTACH_FD_HOLD + Duration::from_secs(1));
    assert!(
        r.test_sole_shard()
            .direct
            .grants
            .get(&first_key)
            .unwrap()
            .provider_fd
            .is_none()
    );
}

#[test]
fn default_authorizer_denies_direct_grants_and_receives_peer_identity() {
    use std::sync::{Arc, Mutex};
    struct AllowCommands(Arc<Mutex<Vec<Option<someipx_ipc::local_auth::PeerIdentity>>>>);
    impl crate::Authorizer for AllowCommands {
        fn authorize(
            &self,
            _: &Command,
            context: &crate::AuthorizationContext<'_>,
        ) -> Result<(), Error> {
            self.0.lock().unwrap().push(context.peer_identity.cloned());
            Ok(())
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let r = Runtime::new(101);
    r.set_authorizer(Box::new(AllowCommands(seen.clone())));
    let (ptx, mut prx) = crate::runtime_channel(32);
    let (ctx, mut crx) = crate::runtime_channel(32);
    let provider = r
        .attach_configured("provider".into(), ptx, &rr_config("local"))
        .unwrap();
    let caller = r
        .attach_configured("caller".into(), ctx, &consumer_config("local"))
        .unwrap();
    let provider_peer = test_peer();
    let caller_peer = test_peer();
    r.set_peer_identity(&provider, provider_peer.clone());
    r.set_peer_identity(&caller, caller_peer.clone());
    let service = sample_service();
    for (id, method) in [(1, 1), (2, 2)] {
        r.execute(
            provider.id,
            id,
            Command::RegisterMethod {
                service: service.clone(),
                method,
            },
        )
        .unwrap();
    }
    r.execute(
        provider.id,
        3,
        Command::RegisterEvent {
            service: service.clone(),
            event: 0x8001,
        },
    )
    .unwrap();
    r.execute(
        provider.id,
        4,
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
    r.execute(
        caller.id,
        2,
        Command::SubscribeWithToken {
            handle: token,
            events: vec![0x8001],
        },
    )
    .unwrap();
    assert!(r.test_sole_shard().direct.grants.is_empty());
    assert!(
        !drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectAttach { .. }))
    );
    assert!(
        !drain_events(&mut crx)
            .iter()
            .any(|e| matches!(e, Event::DirectAttach { .. }))
    );
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|id| id.as_ref() == Some(&caller_peer)),
        "Authorizer::authorize must receive kernel-verified caller PeerIdentity"
    );
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|id| id.as_ref() == Some(&provider_peer)),
        "Authorizer::authorize must receive kernel-verified provider PeerIdentity"
    );
}

#[test]
fn selective_authorizer_grants_only_allowed_members_and_revokes_on_policy_change() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct Selective {
        caller_uid: u32,
        service: ServiceKey,
        allow_method_1: Arc<AtomicBool>,
    }
    impl crate::Authorizer for Selective {
        fn authorize(&self, _: &Command, _: &crate::AuthorizationContext<'_>) -> Result<(), Error> {
            Ok(())
        }
        fn authorize_direct(&self, ctx: &crate::DirectGrantContext<'_>) -> Result<(), Error> {
            if ctx.caller_identity.uid != self.caller_uid || ctx.service != &self.service {
                return Err(Error::new(ErrorCode::NotOwner, "peer/service denied"));
            }
            match ctx.member {
                crate::DirectMember::Method { id: 1, .. }
                    if self.allow_method_1.load(Ordering::SeqCst) =>
                {
                    Ok(())
                }
                _ => Err(Error::new(ErrorCode::NotOwner, "member denied")),
            }
        }
    }
    let service = sample_service();
    let provider_peer = test_peer();
    let caller_peer = test_peer();
    let allow_m1 = Arc::new(AtomicBool::new(true));
    let r = Runtime::new(102);
    r.set_authorizer(Box::new(Selective {
        caller_uid: caller_peer.uid,
        service: service.clone(),
        allow_method_1: allow_m1.clone(),
    }));
    let (ptx, mut prx) = crate::runtime_channel(32);
    let (ctx, mut crx) = crate::runtime_channel(32);
    let provider = r
        .attach_configured("provider".into(), ptx, &rr_config("local"))
        .unwrap();
    let caller = r
        .attach_configured("caller".into(), ctx, &consumer_config("local"))
        .unwrap();
    r.set_peer_identity(&provider, provider_peer);
    r.set_peer_identity(&caller, caller_peer.clone());
    for (id, method) in [(1, 1), (2, 2)] {
        r.execute(
            provider.id,
            id,
            Command::RegisterMethod {
                service: service.clone(),
                method,
            },
        )
        .unwrap();
    }
    r.execute(
        provider.id,
        3,
        Command::RegisterEvent {
            service: service.clone(),
            event: 0x8001,
        },
    )
    .unwrap();
    r.execute(
        provider.id,
        4,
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
    r.execute(
        caller.id,
        2,
        Command::SubscribeWithToken {
            handle: token,
            events: vec![0x8001],
        },
    )
    .unwrap();
    assert_eq!(r.test_sole_shard().direct.grants.len(), 1);
    let grant = r
        .test_sole_shard()
        .direct
        .grants
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(grant.methods, vec![1]);
    assert!(grant.subscription.is_none());
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);

    // Revoking via policy revalidation notifies both peers immediately.
    allow_m1.store(false, Ordering::SeqCst);
    assert_eq!(r.revalidate_direct_grants("policy tightened"), 1);
    assert!(r.test_sole_shard().direct.grants.is_empty());
    assert!(
        drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { key, .. } if *key == grant.key))
    );
    assert!(
        drain_events(&mut crx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { key, .. } if *key == grant.key))
    );

    // Re-allow, establish again, then revoke selectively via revoke_direct_grants.
    allow_m1.store(true, Ordering::SeqCst);
    for plan in r.maybe_propose_direct_for_service(&service) {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
    assert_eq!(r.test_sole_shard().direct.grants.len(), 1);
    let grant2_key = r
        .test_sole_shard()
        .direct
        .grants
        .values()
        .next()
        .unwrap()
        .key;
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);
    let revoked = r.revoke_direct_grants(
        |info| {
            info.caller_identity == Some(&caller_peer)
                && info.service == &service
                && info.methods == [1]
        },
        "external IAM revoke",
    );
    assert_eq!(revoked, 1);
    assert!(r.test_sole_shard().direct.grants.is_empty());
    assert!(
        drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { key, .. } if *key == grant2_key))
    );
    assert!(
        drain_events(&mut crx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { key, .. } if *key == grant2_key))
    );
}

#[test]
fn set_authorizer_revokes_previously_unrestricted_direct_grants() {
    struct DenyDirect;
    impl crate::Authorizer for DenyDirect {
        fn authorize(&self, _: &Command, _: &crate::AuthorizationContext<'_>) -> Result<(), Error> {
            Ok(())
        }
    }
    let (r, _provider, mut prx, _caller, mut crx, _, _) = setup_direct_runtime();
    assert_eq!(r.test_sole_shard().direct.grants.len(), 2);
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);
    r.set_authorizer(Box::new(DenyDirect));
    assert!(r.test_sole_shard().direct.grants.is_empty());
    assert_eq!(
        drain_events(&mut prx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count(),
        2
    );
    assert_eq!(
        drain_events(&mut crx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count(),
        2
    );
}

#[test]
fn domain_pause_revokes_and_resume_reproposes_local_direct_grants() {
    let (r, _provider, mut prx, _caller, mut crx, _, _) = setup_direct_runtime();
    let service = sample_service();
    assert_eq!(r.test_sole_shard().direct.grants.len(), 2);
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);

    assert!(r.pause_domain(&service.domain));
    assert!(r.test_sole_shard().direct.grants.is_empty());
    assert_eq!(
        drain_events(&mut prx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count(),
        2
    );
    assert_eq!(
        drain_events(&mut crx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count(),
        2
    );

    let (resumed, plans) = r.resume_domain(&service.domain);
    assert!(resumed);
    assert_eq!(plans.len(), 2);
    for plan in plans {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
    assert_eq!(r.test_sole_shard().direct.grants.len(), 2);
    assert_eq!(
        drain_events(&mut prx)
            .iter()
            .filter(|e| matches!(e, Event::DirectAttach { .. }))
            .count(),
        2
    );
    assert_eq!(
        drain_events(&mut crx)
            .iter()
            .filter(|e| matches!(e, Event::DirectAttach { .. }))
            .count(),
        2
    );
}

#[test]
fn finish_direct_attachment_drops_grant_when_authorizer_gen_advances_before_shard_scan() {
    struct DenyDirect;
    impl crate::Authorizer for DenyDirect {
        fn authorize(&self, _: &Command, _: &crate::AuthorizationContext<'_>) -> Result<(), Error> {
            Ok(())
        }
    }

    let (r, _provider, mut prx, _caller, mut crx, _, _) = setup_direct_runtime();
    let service = sample_service();
    assert!(r.pause_domain(&service.domain));
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);

    let (resumed, plans) = r.resume_domain(&service.domain);
    assert!(resumed);
    assert_eq!(plans.len(), 2);
    let pairs: Vec<_> = plans.iter().map(DirectAttachment::socket_pair).collect();

    // Simulate `set_authorizer` having published a stricter policy and bumped
    // `authorizer_gen` before its sequential shard scan reaches this shard.
    *r.global.authorizer.write() = Some(std::sync::Arc::new(DenyDirect));
    r.global
        .authorizer_gen
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(r.test_sole_shard().direct.grants.len(), 2);

    for (plan, pair) in plans.into_iter().zip(pairs) {
        r.finish_direct_attachment(plan, pair);
    }

    assert!(r.test_sole_shard().direct.grants.is_empty());
    assert!(
        !drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectAttach { .. })),
        "provider must not receive DirectAttach after authorizer generation advanced"
    );
    assert!(
        !drain_events(&mut crx)
            .iter()
            .any(|e| matches!(e, Event::DirectAttach { .. })),
        "caller must not receive DirectAttach after authorizer generation advanced"
    );
}

#[test]
fn virtual_clock_and_field_completion_drive_direct_grants_and_inspect_invariants() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    let prov_doc = someipx_config::ConfigDocument::parse(
        "prov-mixed.toml",
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n[[services.methods]]\nid = 1\ntransport = 'tcp'\n[[services.methods]]\nid = 0x100\ntransport = 'tcp'\n[[services.events]]\nid = 0x8002\ngroups = [1]\ntransport = 'tcp'\n[[services.fields]]\nname = 'f1'\ngetter = 0x100\nnotifier = 0x8002\n",
    )
    .unwrap();
    let cons_doc = someipx_config::ConfigDocument::parse(
        "cons-mixed.toml",
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n[[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n[[remote_services.methods]]\nid = 0x100\ntransport = 'tcp'\n[[remote_services.events]]\nid = 0x8002\ngroups = [1]\ntransport = 'tcp'\n[[remote_services.fields]]\nname = 'f1'\ngetter = 0x100\nnotifier = 0x8002\n",
    )
    .unwrap();

    let base = Instant::now();
    let offset_ms = Arc::new(AtomicU64::new(0));
    let clock_ms = Arc::clone(&offset_ms);
    let r = Runtime::with_config(
        130,
        crate::RuntimeConfig {
            worker_count: 2,
            registry_quota_bytes: 16 * 1024,
            calls_quota_bytes: 16 * 1024,
            quota_chunk_bytes: 2048,
            clock: Some(Arc::new(move || {
                base + Duration::from_millis(clock_ms.load(Ordering::Acquire))
            })),
            ..crate::RuntimeConfig::default()
        },
    );
    let service = sample_service();
    let (ptx, _prx) = crate::runtime_channel(64);
    let (ctx, mut crx) = crate::runtime_channel(64);
    let prov = r.attach_configured("prov".into(), ptx, &prov_doc).unwrap();
    let cons = r.attach_configured("cons".into(), ctx, &cons_doc).unwrap();
    r.set_peer_identity(&prov, test_peer());
    r.set_peer_identity(&cons, test_peer());

    let m_init = match r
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
    {
        Reply::Handle { handle } => handle,
        other => panic!("unexpected {other:?}"),
    };
    let f_init = match r
        .execute(
            prov.id,
            2,
            Command::RegisterField {
                service: service.clone(),
                field: 1,
                getter: Some(0x100),
                setter: None,
                notifier: Some(0x8002),
                initial: Some(vec![7].into()),
                initial_wire_prefix: None,
            },
        )
        .unwrap()
        .unwrap()
    {
        Reply::Handle { handle } => handle,
        other => panic!("unexpected {other:?}"),
    };
    r.execute(
        prov.id,
        3,
        Command::Provide {
            service: service.clone(),
        },
    )
    .unwrap();
    r.execute(
        cons.id,
        1,
        Command::AcquireService {
            service: service.clone(),
            minor: 0,
        },
    )
    .unwrap();

    // Release both `m_init` and `f_init` (revoking `Method 1` grant and making service incomplete),
    // re-register `Method 1` + uninitialized `f1`, then initialize `f1` via `UpdateField`:
    // completing the Field capability restores `local_available` and proposes the `Method 1` direct grant.
    r.execute(prov.id, 4, Command::Release { handle: m_init })
        .unwrap();
    r.execute(prov.id, 5, Command::Release { handle: f_init })
        .unwrap();
    r.execute(
        prov.id,
        6,
        Command::RegisterMethod {
            service: service.clone(),
            method: 1,
        },
    )
    .unwrap();
    let f_uninit = match r
        .execute(
            prov.id,
            7,
            Command::RegisterField {
                service: service.clone(),
                field: 1,
                getter: Some(0x100),
                setter: None,
                notifier: Some(0x8002),
                initial: None,
                initial_wire_prefix: None,
            },
        )
        .unwrap()
        .unwrap()
    {
        Reply::Handle { handle } => handle,
        other => panic!("unexpected {other:?}"),
    };
    assert!(!r.local_available(&service));
    assert_eq!(
        r.inspect()
            .shards
            .iter()
            .map(|s| s.direct_grant_count)
            .sum::<usize>(),
        0
    );

    r.execute(
        prov.id,
        8,
        Command::UpdateField {
            handle: f_uninit,
            payload: vec![9].into(),
            notify: true,
            wire_prefix: None,
        },
    )
    .unwrap();
    assert!(r.local_available(&service));
    let _ = drain_events(&mut crx);
    let snap = r.inspect();
    assert_eq!(
        snap.shards
            .iter()
            .map(|s| s.direct_grant_count)
            .sum::<usize>(),
        1
    );
    assert_eq!(
        snap.shards
            .iter()
            .map(|s| s.unacked_direct_fd_count)
            .sum::<usize>(),
        1
    );
    assert_eq!(snap.orphan_in_flight_ops, 0);
    assert_eq!(
        snap.registry_quota.total_shard_used_bytes,
        snap.registry_quota.exact_live_charged_bytes
    );

    // Advance virtual clock past `DIRECT_ATTACH_FD_HOLD` (5000 ms) without sleeping.
    offset_ms.store(5001, Ordering::Release);
    r.expire();
    assert_eq!(
        r.inspect()
            .shards
            .iter()
            .map(|s| s.unacked_direct_fd_count)
            .sum::<usize>(),
        0
    );

    r.disconnect(&cons);
    r.disconnect(&prov);
    let drained = r.inspect();
    assert_eq!(drained.active_sessions, 0);
    assert_eq!(drained.registry_quota.global_leased_bytes, 0);
    assert_eq!(drained.registry_quota.total_shard_used_bytes, 0);
    assert_eq!(drained.calls_quota.global_leased_bytes, 0);
    assert_eq!(drained.calls_quota.total_shard_used_bytes, 0);
}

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
    assert!(
        drain_events(&mut crx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { drain: true, .. }))
    );
    assert!(
        drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { drain: true, .. }))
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
        |info| info.service == &service && info.subscription.is_none(),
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
