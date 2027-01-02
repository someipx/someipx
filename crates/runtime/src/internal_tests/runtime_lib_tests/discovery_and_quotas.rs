use super::*;

#[test]
fn snapshot_objects_are_bounded_redacted_and_track_recovery() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "provider");
    let (b, _) = app(&r, "consumer");
    let secret = b"SECRET_FIELD_PAYLOAD_NEVER_EXPORT".to_vec();
    r.execute(
        a.id,
        1,
        Command::RegisterField {
            service: service(),
            field: 1,
            getter: Some(1),
            setter: None,
            notifier: Some(0x8001),
            initial: Some(secret.into()),
            initial_wire_prefix: None,
        },
    )
    .unwrap();
    let Reply::Handle { handle } = r
        .alloc_kind(
            b.id,
            RegistrationKind::Subscribe {
                service: to_proto_service(&service()),
                events: BTreeSet::from([0x8001]),
                groups: BTreeSet::new(),
                parent_token: None,
            },
            None,
        )
        .unwrap()
    else {
        panic!()
    };
    r.discovery_status(service(), true);
    r.set_transport_ready(service(), true);
    r.network_subscription_status(&service(), &[0x8001], SubscriptionState::Active, None);
    let snapshot = r.snapshot();
    let encoded = serde_json::to_string(&snapshot).unwrap();
    assert!(!encoded.contains("SECRET_FIELD"));
    assert!(!encoded.contains("83,69,67,82,69,84"));
    assert_eq!(snapshot["objects"]["services"][0]["transport_ready"], true);
    assert_eq!(snapshot["objects"]["subscriptions"][0]["handle"], handle);
    assert_eq!(snapshot["objects"]["subscriptions"][0]["state"], "Active");
    r.discovery_status(service(), false);
    let snapshot = r.snapshot();
    assert_eq!(snapshot["objects"]["services"][0]["transport_ready"], false);
    assert_eq!(
        snapshot["objects"]["subscriptions"][0]["state"],
        "WaitingService"
    );
    r.discovery_status(service(), true);
    r.set_transport_ready(service(), true);
    assert_eq!(
        r.snapshot()["objects"]["services"][0]["transport_ready"],
        true
    );
    for i in 1..300 {
        let mut key = service();
        key.instance_id = i;
        r.discovered(key.clone(), 0, true).unwrap();
        r.discovery_status(key, true);
    }
    let snapshot = r.snapshot();
    assert_eq!(
        snapshot["objects"]["services"].as_array().unwrap().len(),
        256
    );
    assert!(snapshot["truncated"]["services"].as_u64().unwrap() > 0);
    assert!(serde_json::to_vec(&snapshot).unwrap().len() < MAX_FRAME);
    r.shutdown();
    assert_eq!(r.snapshot()["core_ready"], false);
}
#[test]
fn retired_service_and_domain_state_does_not_accumulate_history() {
    let r = Runtime::new(1);
    let (owner, rx) = app(&r, "owner");
    r.set_domain_online("still-configured", false);
    let mut previous_epoch = 0;
    for index in 0..1024 {
        let mut key = service();
        key.domain = format!("removed-{index}");
        // Unknown/withdrawn traffic must not create permanent false rows.
        r.discovery_status(key.clone(), false);
        assert!(r.test_sole_shard().registry.discovery_map().is_empty());
        r.discovered(key.clone(), 0, true).unwrap();
        r.discovery_status(key.clone(), true);
        assert_eq!(r.test_sole_shard().registry.discovery_map().len(), 1);
        let method = handle(
            r.execute(
                owner.id,
                1,
                Command::RegisterMethod {
                    service: key.clone(),
                    method: 1,
                },
            )
            .unwrap(),
        );
        let offer = handle(
            r.execute(
                owner.id,
                2,
                Command::Provide {
                    service: key.clone(),
                },
            )
            .unwrap(),
        );
        let used = handle(
            r.execute(
                owner.id,
                3,
                Command::Use {
                    service: key.clone(),
                },
            )
            .unwrap(),
        );
        let epoch = r.provider_generation(&key);
        assert_ne!(epoch, previous_epoch);
        previous_epoch = epoch;
        r.set_domain_online(&key.domain, false);
        r.execute(owner.id, 4, Command::Release { handle: offer })
            .unwrap();
        assert!(
            r.test_sole_shard()
                .registry
                .suspended_services()
                .contains(&to_proto_service(&key)),
            "temporary outage preserves an active Use"
        );
        r.execute(owner.id, 5, Command::Release { handle: method })
            .unwrap();
        r.execute(owner.id, 6, Command::Release { handle: used })
            .unwrap();
        r.discovered(key.clone(), 0, false).unwrap();
        r.discovery_status(key.clone(), false);
        r.forget_domain(&key.domain);
        assert!(r.test_sole_shard().registry.discovery_map().is_empty());
        assert!(
            r.test_sole_shard()
                .registry
                .transport_ready_map()
                .is_empty()
        );
        assert!(r.test_sole_shard().registry.found().is_empty());
        assert!(
            r.test_sole_shard()
                .registry
                .service_incarnations()
                .is_empty()
        );
        assert!(r.test_sole_shard().registry.suspended_services().is_empty());
        assert!(r.test_sole_shard().registry.live_services().is_empty());
        assert!(r.test_sole_shard().registry.service_interests().is_empty());
        assert_eq!(r.test_sole_shard().registry.offline_domains().len(), 1);
        assert!(
            r.test_sole_shard()
                .registry
                .offline_domains()
                .contains("still-configured")
        );
        assert_eq!(
            r.connections().snapshot()["interface_recovery_in_progress"],
            0
        );
        while rx.try_recv().is_ok() {}
    }
    r.forget_domain("still-configured");
    assert!(r.test_sole_shard().registry.offline_domains().is_empty());
    assert!(r.test_sole_shard().registry.registrations().is_empty());
}
#[test]
fn discovery_version_change_revokes_old_access_before_new_minor_is_visible() {
    let runtime = Runtime::new(1);
    let (provider, _provider_events) = proxy(&runtime, "remote-provider");
    let (client, _client_events) = app(&runtime, "client");
    runtime
        .execute(
            provider.id,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 1,
            },
        )
        .unwrap();
    runtime
        .execute(provider.id, 2, Command::Provide { service: service() })
        .unwrap();
    runtime.discovered(service(), 1, true).unwrap();
    runtime.discovery_status(service(), true);
    let old = handle(
        runtime
            .execute(
                client.id,
                1,
                Command::AcquireService {
                    service: service(),
                    minor: 1,
                },
            )
            .unwrap(),
    );
    runtime.discovered(service(), 2, true).unwrap();
    assert_eq!(runtime.service_minor(&service()), Some(2));
    assert!(runtime.access_service(client.id, old).is_err());
    assert_eq!(
        runtime
            .execute(
                client.id,
                2,
                Command::AcquireService {
                    service: service(),
                    minor: 2
                }
            )
            .unwrap_err()
            .code,
        ErrorCode::Unavailable
    );
    // Only the caller's accepted replacement route re-enables access.
    runtime.discovery_status(service(), true);
    let new = handle(
        runtime
            .execute(
                client.id,
                3,
                Command::AcquireService {
                    service: service(),
                    minor: 2,
                },
            )
            .unwrap(),
    );
    runtime.discovered(service(), 1, false).unwrap();
    runtime.discovered(service(), 2, true).unwrap();
    assert_eq!(runtime.access_service(client.id, new).unwrap(), service());
    runtime.discovered(service(), 2, false).unwrap();
    assert!(runtime.access_service(client.id, new).is_err());
}
#[test]
fn discovery_admission_and_find_replay_share_one_bounded_current_version() {
    let runtime = Runtime::new(1);
    let (owner, events) = app(&runtime, "discovery-owner");
    let target = service();
    invoke(
        &runtime,
        &owner,
        1,
        Command::Find {
            domain: target.domain.clone(),
            service_id: target.service_id,
            instance_id: None,
            major: None,
            minor: None,
        },
    );
    assert!(matches!(events.recv(), Some(ServerMessage::Result { .. })));
    // Other admitted identities fill the shared cache without flooding this query.
    for instance in 0..MAX_DISCOVERED_SERVICES {
        let mut other = target.clone();
        other.service_id += 1;
        other.instance_id = instance as u16;
        runtime.discovered(other, 1, true).unwrap();
    }
    let error = runtime.discovered(target.clone(), 2, true).unwrap_err();
    assert_eq!(error.code, ErrorCode::ResourceExhausted);
    assert!(events.try_recv().is_err());
    assert!(
        !runtime
            .test_sole_shard()
            .registry
            .found()
            .contains_key(&to_proto_service(&target))
    );
    // A later Find cannot report a rejected announcement either.
    invoke(
        &runtime,
        &owner,
        2,
        Command::Find {
            domain: target.domain.clone(),
            service_id: target.service_id,
            instance_id: None,
            major: None,
            minor: None,
        },
    );
    assert!(matches!(events.recv(), Some(ServerMessage::Result { .. })));
    assert!(events.try_recv().is_err());
    let (released, minor) = {
        let shard = runtime.test_sole_shard();
        let (k, v) = shard.registry.found().first_key_value().unwrap();
        (from_proto_service(k), *v)
    };
    runtime.discovered(released, minor, false).unwrap();
    runtime.discovered(target.clone(), 2, true).unwrap();
    assert!(matches!(
        events.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 2,
            available: true,
            ..
        }))
    ));
    assert_eq!(runtime.discovery_capacity(), 0);
    // Updating an existing identity needs no new slot. All queries observe
    // the old version disappearing before the replacement is announced.
    runtime.discovered(target.clone(), 3, true).unwrap();
    assert!(matches!(
        events.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 2,
            available: false,
            ..
        }))
    ));
    assert!(matches!(
        events.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 3,
            available: true,
            ..
        }))
    ));
    runtime.discovered(target.clone(), 2, false).unwrap();
    runtime.discovered(target.clone(), 3, true).unwrap();
    assert!(events.try_recv().is_err());
    let (later, replay) = app(&runtime, "later-find");
    invoke(
        &runtime,
        &later,
        1,
        Command::Find {
            domain: target.domain.clone(),
            service_id: target.service_id,
            instance_id: None,
            major: None,
            minor: None,
        },
    );
    assert!(matches!(
        replay.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 3,
            available: true,
            ..
        }))
    ));
    assert!(matches!(replay.recv(), Some(ServerMessage::Result { .. })));
    assert!(replay.try_recv().is_err());
    runtime.discovered(target.clone(), 3, false).unwrap();
    assert!(matches!(
        events.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 3,
            available: false,
            ..
        }))
    ));
    assert_eq!(runtime.discovery_capacity(), 1);
}
#[test]
fn wildcard_find_metadata_is_owned_and_does_not_route() {
    let r = Runtime::new(1);
    let (a, rx) = app(&r, "consumer");
    invoke(
        &r,
        &a,
        1,
        Command::Find {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: None,
            major: None,
            minor: Some(2),
        },
    );
    let ServerMessage::Result {
        result: Ok(Reply::Handle { handle }),
        ..
    } = rx.recv().unwrap()
    else {
        panic!()
    };
    assert_eq!(r.discovery_queries().len(), 1);
    let mut found = service();
    found.instance_id = 22;
    found.major = 7;
    r.discovered(found.clone(), 1, true).unwrap();
    assert!(rx.try_recv().is_err());
    r.discovered(found.clone(), 2, true).unwrap();
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Event(Event::Discovered {
            minor: 2,
            available: true,
            ..
        })
    ));
    assert!(!r.available(&found));
    invoke(&r, &a, 2, Command::Release { handle });
    rx.recv().unwrap();
    assert!(r.discovery_queries().is_empty());
    r.discovered(found, 2, false).unwrap();
    assert!(rx.try_recv().is_err());
    let doc = someipx_config::ConfigDocument::parse("observer", "schema_version=1").unwrap();
    let (tx, observer_rx) = sync_channel(4);
    let observer = r.attach_configured("observer".into(), tx, &doc).unwrap();
    invoke(
        &r,
        &observer,
        1,
        Command::Find {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: None,
            major: None,
            minor: None,
        },
    );
    assert!(matches!(
        observer_rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::NotOwner,
                ..
            }),
            ..
        }
    ));
}
#[test]
fn withdrawal_blocks_proxy_before_worker_removal() {
    let r = Runtime::new(1);
    let (remote, _) = proxy(&r, "remote-test");
    let (client, rx) = app(&r, "client");
    r.alloc_kind(
        remote.id,
        RegistrationKind::Method {
            service: to_proto_service(&service()),
            method: 1,
        },
        None,
    )
    .unwrap();
    r.alloc_kind(
        remote.id,
        RegistrationKind::Provide(to_proto_service(&service())),
        None,
    )
    .unwrap();
    r.discovery_status(service(), false);
    r.set_transport_ready(service(), true);
    assert!(!r.ready(&service()));
    assert!(!r.available(&service()));
    while rx.try_recv().is_ok() {}
    invoke(
        &r,
        &client,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Unavailable,
                ..
            }),
            ..
        }
    ));
    assert!(r.test_sole_shard().calls.is_empty());
    r.discovery_status(service(), true);
    assert!(r.available(&service()));
}
#[test]
fn centralized_calls_scale_past_old_counts_and_enforce_byte_budget() {
    let r = Runtime::new(1);
    let (a, rx) = app(&r, "a");
    let (p, _prx) = app(&r, "p");
    r.execute(
        p.id,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    )
    .unwrap();
    r.execute(p.id, 2, Command::Provide { service: service() })
        .unwrap();
    // >128 and >1024 ordinary calls must not be capped by the removed count limits.
    for seq in 1..=1025u64 {
        let token = crate::shard::encode_shard_id(seq, 0);
        let dl = r
            .global
            .mono_from_instant(Instant::now() + Duration::from_secs(10));
        r.test_sole_shard().insert_call_for_test(
            &r.global,
            someipx_protocol::call::CentralizedCallRecord {
                token,
                caller: someipx_protocol::id::SessionId(a.0.id()),
                operation: seq,
                handler: someipx_protocol::id::SessionId(p.0.id()),
                handler_handle: HandleId(1),
                handler_is_remote: false,
                service: to_proto_service(&service()),
                method: 1,
                access_token: None,
                field_handle: None,
                field_e2e: false,
                deadline: dl,
                slot: someipx_protocol::call::CallSlotState::new(
                    someipx_protocol::call::CallMode::RequestResponse,
                    someipx_protocol::call::SendGate::NotRequired,
                    someipx_protocol::time::FineMonoTime::from_mono_time(dl),
                    false,
                ),
            },
            PendingCallResources {
                charged_bytes: 0,
                session_memory: None,
                session_call: None,
                site: CallSite {
                    progress: Default::default(),
                    service: Some(service()),
                    method: 1,
                    handle: None,
                    trace_id: 0,
                    origin: RequestOrigin::Unknown,
                    outbound: None,
                },
                caller: std::sync::Arc::clone(&a.0),
                handler: std::sync::Arc::clone(&p.0),
            },
        );
    }
    assert_eq!(r.test_sole_shard().calls.len(), 1025);
    assert!(r.test_sole_shard().calls_lease.used() > 0);
    // Drain admitted count-growth proof, then simulate byte budget exhaustion.
    for seq in 1..=1025u64 {
        let token = crate::shard::encode_shard_id(seq, 0);
        assert!(r.test_sole_shard().remove_call(&r.global, token).is_some());
    }
    assert_eq!(r.test_sole_shard().calls_lease.used(), 0);
    assert_eq!(r.global.calls_quota.leased(), 0);
    r.global
        .calls_quota
        .set_leased_for_test(CENTRALIZED_CALLS_MEMORY_BYTES);
    while rx.try_recv().is_ok() {}
    invoke(
        &r,
        &a,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::ResourceExhausted,
                ..
            }),
            ..
        }
    ));
    assert!(r.test_sole_shard().calls.is_empty());
    r.global.calls_quota.set_leased_for_test(0);
    let Reply::Snapshot { value } = r.observer_snapshot(99).unwrap() else {
        panic!("snapshot");
    };
    assert_eq!(
        value["capacity"]["centralized_calls_bytes_limit"],
        CENTRALIZED_CALLS_MEMORY_BYTES
    );
    assert!(value["capacity"].get("pending_total").is_none());
    assert!(value["capacity"].get("pending_per_application").is_none());
    assert!(value["capacity"].get("resources_total").is_none());
    assert!(value["capacity"].get("resources_per_application").is_none());
    assert_eq!(
        value["capacity"]["outbound_pending_per_peer"],
        OUTBOUND_PENDING_CALLS
    );
    assert_eq!(
        value["capacity"]["callback_probe_history"],
        CALLBACK_PROBE_HISTORY
    );
}
#[test]
fn registry_scales_past_old_counts_and_enforces_byte_budget() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "a");
    let mut handles = Vec::with_capacity(4097);
    for _ in 0..4097 {
        let Reply::Handle { handle } = r
            .alloc_kind(
                a.id,
                RegistrationKind::Use(to_proto_service(&service())),
                None,
            )
            .unwrap()
        else {
            panic!("handle");
        };
        handles.push(handle);
    }
    assert_eq!(r.test_sole_shard().registry.registrations().len(), 4097);
    let used = r.test_sole_shard().registry_lease.used();
    let leased = r.global.registry_quota.leased();
    assert!(used > 0 && used < REGISTRY_MEMORY_BYTES);
    let saved_reserved = r.test_sole_shard().registry_lease.reserved();
    // Exhaust both the shard's remaining slack and the global ceiling so the next alloc fails.
    r.global
        .registry_quota
        .set_leased_for_test(REGISTRY_MEMORY_BYTES);
    let slack = saved_reserved - used;
    let mut filler = Vec::new();
    while r.test_sole_shard().registry_lease.used() + 64 <= saved_reserved {
        if let Ok(Reply::Handle { handle }) = r.alloc_kind(
            a.id,
            RegistrationKind::Use(to_proto_service(&service())),
            None,
        ) {
            filler.push(handle);
        } else {
            break;
        }
    }
    let _ = slack;
    assert_eq!(
        r.alloc_kind(
            a.id,
            RegistrationKind::Use(to_proto_service(&service())),
            None,
        )
        .unwrap_err()
        .code,
        ErrorCode::ResourceExhausted
    );
    r.global.registry_quota.set_leased_for_test(leased);
    for h in filler.into_iter().chain(handles) {
        assert!(r.remove_resource(h, "test_release"));
    }
    assert_eq!(r.test_sole_shard().registry_lease.used(), 0);
    assert_eq!(r.global.registry_quota.leased(), 0);
    // Verify disconnect also returns registry bytes to zero.
    r.alloc_kind(
        a.id,
        RegistrationKind::Use(to_proto_service(&service())),
        None,
    )
    .unwrap();
    assert!(r.test_sole_shard().registry_lease.used() > 0);
    r.disconnect(&a);
    assert_eq!(r.test_sole_shard().registry_lease.used(), 0);
    assert_eq!(r.global.registry_quota.leased(), 0);
}
#[test]
fn callback_probe_history_is_bounded_independently() {
    let r = Runtime::new(1);
    let (caller, _crx) = app(&r, "caller");
    let (tx, _hrx) = sync_channel(CALLBACK_PROBE_HISTORY + 16);
    let handler = r.attach("handler".into(), tx).unwrap();
    handler
        .0
        .require_service_tokens
        .store(true, std::sync::atomic::Ordering::Release);
    for i in 1..=(CALLBACK_PROBE_HISTORY as u64 + 5) {
        let dl = r
            .global
            .mono_from_instant(Instant::now() + Duration::from_secs(1));
        let rec = someipx_protocol::call::CentralizedCallRecord {
            token: i,
            caller: someipx_protocol::id::SessionId(caller.0.id()),
            operation: i,
            handler: someipx_protocol::id::SessionId(handler.0.id()),
            handler_handle: HandleId(1),
            handler_is_remote: false,
            service: to_proto_service(&service()),
            method: 1,
            access_token: None,
            field_handle: None,
            field_e2e: false,
            deadline: dl,
            slot: someipx_protocol::call::CallSlotState::new(
                someipx_protocol::call::CallMode::RequestResponse,
                someipx_protocol::call::SendGate::NotRequired,
                someipx_protocol::time::FineMonoTime::from_mono_time(dl),
                false,
            ),
        };
        let res = PendingCallResources {
            charged_bytes: 0,
            session_memory: None,
            session_call: None,
            site: CallSite {
                progress: Default::default(),
                service: Some(service()),
                method: 1,
                handle: None,
                trace_id: i,
                origin: RequestOrigin::Unknown,
                outbound: None,
            },
            caller: std::sync::Arc::clone(&caller.0),
            handler: std::sync::Arc::clone(&handler.0),
        };
        r.test_sole_shard().finish_call(
            &r.global,
            &rec,
            &res,
            Err(Error::new(ErrorCode::Timeout, "timeout")),
            "timeout",
        );
    }
    let probes = handler.0.callback_probes.lock();
    assert_eq!(probes.len(), CALLBACK_PROBE_HISTORY);
    assert_eq!(probes.front().copied(), Some(6));
}
#[test]
fn session_queue_distinguishes_items_bytes_oversize_and_isolates_recovery() {
    let r = Runtime::new(1);
    let (slow_tx, slow_rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let slow = r.attach("slow".into(), slow_tx).unwrap();
    let (healthy_tx, _healthy_rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let healthy = r.attach("healthy".into(), healthy_tx).unwrap();
    let small_invocation = |id| {
        ServerMessage::Event(Event::Invocation {
            timing_ns: None,
            context: Box::new(RequestContext::default()),
            token: id,
            service: service(),
            method: 1,
            payload: vec![1u8; 23].into(),
            fire_and_forget: false,
            wire_prefix: None,
        })
    };
    for i in 1..=SESSION_QUEUE_ITEMS as u64 {
        r.try_send(&slow, small_invocation(i)).unwrap();
    }
    let err = r.try_send(&slow, small_invocation(999)).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert_eq!(err.resource_cause, Some(ResourceCause::ItemsExhausted));
    assert!(slow.0.rejections.has_active());
    assert!(!healthy.0.rejections.has_active());

    // Sending to a healthy session or the slow session's control lane must not clear it.
    r.try_send(&healthy, small_invocation(1)).unwrap();
    r.try_send(
        &slow,
        ServerMessage::Result {
            id: 1,
            result: Ok(Reply::Accepted),
        },
    )
    .unwrap();
    assert!(slow.0.rejections.has_active());

    // Draining slow's data lane and succeeding clears only slow's rejection.
    let mut slow_rx = slow_rx;
    while slow_rx.try_recv().is_ok() {}
    r.try_send(&slow, small_invocation(1000)).unwrap();
    assert!(!slow.0.rejections.has_active());

    // Large payloads hit BytesExhausted; > SESSION_QUEUE_BYTES hits SingleItemTooLarge.
    let (bytes_tx, bytes_rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let bytes_app = r.attach("bytes".into(), bytes_tx).unwrap();
    let big = |n| {
        ServerMessage::Event(Event::Notification {
            subscription: None,
            service: service(),
            event: 0x8001,
            payload: vec![0u8; n].into(),
            wire_prefix: None,
        })
    };
    let mut accepted = 0;
    loop {
        match r.try_send(&bytes_app, big(512 * 1024)) {
            Ok(()) => accepted += 1,
            Err(e) => {
                assert_eq!(e.resource_cause, Some(ResourceCause::BytesExhausted));
                break;
            }
        }
    }
    assert!(accepted < SESSION_QUEUE_ITEMS);
    let oversize = r
        .try_send(&bytes_app, big(SESSION_QUEUE_BYTES + 1))
        .unwrap_err();
    assert_eq!(
        oversize.resource_cause,
        Some(ResourceCause::SingleItemTooLarge)
    );
    drop(bytes_rx);
}
