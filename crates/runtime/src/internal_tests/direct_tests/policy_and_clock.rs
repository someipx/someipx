use super::*;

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
    assert!(r.test_sole_shard().direct.grant_count() == 0);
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
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);
    let grant = r.test_sole_shard().direct.iter().next().unwrap().1.clone();
    assert_eq!(
        grant.scope.members().iter().copied().collect::<Vec<_>>(),
        vec![1]
    );
    assert!(grant.scope.subscription().is_none());
    let grant_ipc_key = from_proto_grant_key(grant.key);
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);

    // Revoking via policy revalidation notifies both peers immediately.
    allow_m1.store(false, Ordering::SeqCst);
    assert_eq!(r.revalidate_direct_grants("policy tightened"), 1);
    assert_eq!(r.test_sole_shard().direct.grant_count(), 0);
    assert!(
        drain_events(&mut prx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { key, .. } if *key == grant_ipc_key))
    );
    assert!(
        drain_events(&mut crx)
            .iter()
            .any(|e| matches!(e, Event::DirectDetach { key, .. } if *key == grant_ipc_key))
    );

    // Re-allow, establish again, then revoke selectively via revoke_direct_grants.
    allow_m1.store(true, Ordering::SeqCst);
    for plan in r.maybe_propose_direct_for_service(&service) {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);
    let grant2_key = from_proto_grant_key(*r.test_sole_shard().direct.iter().next().unwrap().0);
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);
    let revoked = r.revoke_direct_grants(
        {
            let service = service.clone();
            let caller_peer = caller_peer.clone();
            move |info| {
                info.caller_identity == Some(&caller_peer)
                    && info.service == &service
                    && info.methods == [1]
            }
        },
        "external IAM revoke",
    );
    assert_eq!(revoked, 1);
    assert!(r.test_sole_shard().direct.grant_count() == 0);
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
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);
    r.set_authorizer(Box::new(DenyDirect));
    assert!(r.test_sole_shard().direct.grant_count() == 0);
    assert_eq!(
        drain_events(&mut prx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count(),
        1
    );
    assert_eq!(
        drain_events(&mut crx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count(),
        1
    );
}

#[test]
fn domain_pause_revokes_and_resume_reproposes_local_direct_grants() {
    let (r, _provider, mut prx, _caller, mut crx, _, _) = setup_direct_runtime();
    let service = sample_service();
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);
    let _ = drain_events(&mut prx);
    let _ = drain_events(&mut crx);

    assert!(r.pause_domain(&service.domain));
    assert!(r.test_sole_shard().direct.grant_count() == 0);
    assert_eq!(
        drain_events(&mut prx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count(),
        1
    );
    assert_eq!(
        drain_events(&mut crx)
            .iter()
            .filter(|e| matches!(e, Event::DirectDetach { .. }))
            .count(),
        1
    );

    let (resumed, plans) = r.resume_domain(&service.domain);
    assert!(resumed);
    assert_eq!(plans.len(), 1);
    for plan in plans {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);
    assert_eq!(
        drain_events(&mut prx)
            .iter()
            .filter(|e| matches!(e, Event::DirectAttach { .. }))
            .count(),
        1
    );
    assert_eq!(
        drain_events(&mut crx)
            .iter()
            .filter(|e| matches!(e, Event::DirectAttach { .. }))
            .count(),
        1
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
    assert_eq!(plans.len(), 1);
    let pairs: Vec<_> = plans.iter().map(DirectAttachment::socket_pair).collect();

    // Simulate `set_authorizer` having published a stricter policy and bumped
    // `authorizer_gen` before its sequential shard scan reaches this shard.
    *r.global.authorizer.write() = Some(std::sync::Arc::new(DenyDirect));
    r.global
        .authorizer_gen
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(r.test_sole_shard().direct.grant_count(), 1);

    for (plan, pair) in plans.into_iter().zip(pairs) {
        r.finish_direct_attachment(plan, pair);
    }

    assert!(r.test_sole_shard().direct.grant_count() == 0);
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
