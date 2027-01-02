use super::*;

#[test]
fn use_snapshot_and_domain_edges_support_discovery_without_polling() {
    let r = Runtime::new(1);
    let (p, _) = app(&r, "provider");
    let (c, rx) = app(&r, "watcher");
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
    service_events(&rx);
    r.execute(c.id, 1, Command::Use { service: service() })
        .unwrap();
    assert_eq!(service_events(&rx), vec![(true, true)]);
    assert!(
        r.test_sole_shard()
            .registry
            .transport_ready_entries()
            .next()
            .is_none()
    ); // No transport success is needed for local edge delivery.
    r.set_domain_online("local", false);
    assert_eq!(service_events(&rx), vec![(false, false)]);
    assert!(
        r.execute(
            c.id,
            2,
            Command::AcquireService {
                service: service(),
                minor: 0
            }
        )
        .is_err()
    );
    r.execute(c.id, 3, Command::Use { service: service() })
        .unwrap();
    assert_eq!(service_events(&rx), vec![(false, false)]);
    r.set_domain_online("local", true);
    assert_eq!(service_events(&rx), vec![(true, true)]);
    acquire(&r, &c);
}
#[test]
fn discovered_before_proxy_ready_is_followed_by_provider_event() {
    let r = Runtime::new(1);
    let (c, rx) = app(&r, "watcher");
    let (p, _) = proxy(&r, "remote-static");
    r.execute(c.id, 1, Command::Use { service: service() })
        .unwrap();
    assert_eq!(service_events(&rx), vec![(false, false)]);
    r.discovery_status(service(), true);
    assert_eq!(service_events(&rx), vec![(true, false)]);
    assert!(
        r.execute(
            c.id,
            2,
            Command::AcquireService {
                service: service(),
                minor: 0
            }
        )
        .is_err()
    );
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
    assert_eq!(service_events(&rx), vec![(true, false)]);
    acquire(&r, &c);
    r.disconnect(&p);
    assert_eq!(service_events(&rx), vec![(false, false)]);
}
#[test]
fn event_only_remote_proxy_exposes_route_without_claiming_notifier() {
    let r = Runtime::new(1);
    let (c, rx) = app(&r, "watcher");
    let (tx, _) = runtime_channel(32);
    let mut doc = token_doc();
    doc.services[0].methods.clear();
    doc.services[0].fields.push(someipx_config::Field {
        e2e: None,
        name: Some("remote-value".into()),
        getter: None,
        setter: None,
        notifier: Some(0x8001),
    });
    r.execute(c.id, 0, Command::Use { service: service() })
        .unwrap();
    let period = r.used_services()[0].1;
    service_events(&rx);
    let p = r
        .attach_remote_proxy("notifier-proxy".into(), tx, &doc, period)
        .unwrap();
    r.execute(p.id, 1, Command::Provide { service: service() })
        .unwrap();
    assert_eq!(service_events(&rx), vec![(true, false)]);
    assert!(!r.local_available(&service()));
    assert!(!r.owns_event(&service(), 0x8001));
    acquire(&r, &c);
}
#[test]
fn repeated_transport_readiness_does_not_flood_status_queue() {
    let r = Runtime::new(1);
    let (_, rx) = app(&r, "observer");
    r.set_transport_ready(service(), true);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Event(Event::Service {
            transport_ready: true,
            ..
        })
    ));
    for _ in 0..1000 {
        r.set_transport_ready(service(), true)
    }
    assert!(rx.try_recv().is_err());
    r.set_transport_ready(service(), false);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Event(Event::Service {
            transport_ready: false,
            ..
        })
    ));
}
#[test]
fn publication_queue_keeps_global_limits_and_domain_fifo_without_copying_the_backlog() {
    let runtime = Runtime::new(1);
    let (owner, _rx) = app(&runtime, "publisher");
    let publisher = handle(Some(
        runtime
            .alloc_kind(
                owner.id,
                RegistrationKind::Event {
                    service: to_proto_service(&service()),
                    event: 0x8001,
                },
                None,
            )
            .unwrap(),
    ));
    runtime
        .alloc_kind(
            owner.id,
            RegistrationKind::Provide(to_proto_service(&service())),
            None,
        )
        .unwrap();
    let validity = runtime.publication_validity(publisher, &service());
    let publication = |domain: &str, payload: Payload| {
        let mut key = service();
        key.domain = domain.into();
        NetworkPublication {
            service: key,
            event: 0x8001,
            payload,
            validity: validity.clone(),
            wire_prefix: None,
            _session_memory: None,
        }
    };
    let mut queue = PublicationQueue::default();
    for n in 0..4096 {
        assert!(queue.push(publication(
            if n % 2 == 0 { "a" } else { "b" },
            vec![(n / 2) as u8].into()
        )));
    }
    assert_eq!((queue.items, queue.bytes), (4096, 4096 * 64));
    assert!(!queue.push(publication("overflow", Payload::new())));
    let other_head = queue.domains["b"]
        .front()
        .unwrap()
        .payload
        .as_slice()
        .as_ptr();
    for n in 0..2048 {
        assert_eq!(queue.pop("a").unwrap().payload.as_slice(), &[n as u8]);
    }
    assert_eq!(
        queue.domains["b"]
            .front()
            .unwrap()
            .payload
            .as_slice()
            .as_ptr(),
        other_head
    );
    assert!(queue.domains["a"].is_empty());
    assert_eq!(queue.domains["a"].bytes, 0);
    queue.forget_domain("a");
    assert!(!queue.domains.contains_key("a"));
    assert_eq!((queue.items, queue.bytes), (2048, 2048 * 64));
    queue.clear();
    let large: Payload = vec![0; 4 * 1024 * 1024].into();
    assert!(queue.push(publication("a", large.clone())));
    assert!(queue.push(publication("b", large)));
    assert!(!queue.push(publication("c", vec![1].into())));
    drop(queue.pop("a"));
    assert_eq!((queue.items, queue.bytes), (1, 4 * 1024 * 1024));
    assert!(queue.push(publication("c", vec![1].into())));
    runtime.disconnect(&owner);
    queue.retain(|publication| publication.validity.is_valid());
    assert_eq!((queue.items, queue.bytes), (0, 0));
    assert!(queue.domains.values().all(|q| q.is_empty()));
    queue.clear();
    assert!(queue.domains.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn publication_wakeups_are_domain_scoped_coalesced_and_rearmed_for_backlog() {
    let runtime = Runtime::new(1);
    let (owner, _rx) = app(&runtime, "publisher");
    let publisher = handle(Some(
        runtime
            .alloc_kind(
                owner.id,
                RegistrationKind::Event {
                    service: to_proto_service(&service()),
                    event: 0x8001,
                },
                None,
            )
            .unwrap(),
    ));
    runtime
        .alloc_kind(
            owner.id,
            RegistrationKind::Provide(to_proto_service(&service())),
            None,
        )
        .unwrap();
    let wake = runtime.network_publication_wakeup("local");
    let other = runtime.network_publication_wakeup("other");
    assert!(std::sync::Arc::ptr_eq(
        &wake,
        &runtime.network_publication_wakeup("local")
    ));
    for value in 0..8 {
        runtime.publish(
            publisher,
            &service(),
            0x8001,
            None,
            vec![value].into(),
            true,
            &[],
        );
    }
    for value in 0..8 {
        // The first publish precedes arming this future. A saved permit
        // prevents a missed wakeup; taking one re-arms the remaining work.
        tokio::time::timeout(Duration::from_millis(50), wake.notified())
            .await
            .unwrap();
        let publications = runtime.take_network_publications("local", 1, usize::MAX).0;
        assert_eq!(publications.len(), 1);
        assert_eq!(publications[0].payload.as_slice(), &[value]);
    }
    assert!(
        tokio::time::timeout(Duration::ZERO, other.notified())
            .await
            .is_err()
    );
    assert!(
        runtime
            .take_network_publications("local", 1, usize::MAX)
            .0
            .is_empty()
    );
    drop(other);
    let replacement = runtime.network_publication_wakeup("replacement");
    assert!(
        !runtime
            .test_sole_shard()
            .publication_wakeups
            .contains_key("other")
    );
    runtime.forget_domain("replacement");
    assert!(
        !runtime
            .test_sole_shard()
            .publication_wakeups
            .contains_key("replacement")
    );
    drop(replacement);
}

#[test]
fn fanout_and_field_cache_share_one_payload_allocation() {
    let r = Runtime::new(1);
    let (a, ra) = app(&r, "a");
    let (b, rb) = app(&r, "b");
    r.alloc_kind(
        a.id,
        RegistrationKind::Subscribe {
            service: to_proto_service(&service()),
            events: BTreeSet::from([0x8001]),
            groups: BTreeSet::new(),
            parent_token: None,
        },
        None,
    )
    .unwrap();
    r.alloc_kind(
        b.id,
        RegistrationKind::Subscribe {
            service: to_proto_service(&service()),
            events: BTreeSet::from([0x8001]),
            groups: BTreeSet::new(),
            parent_token: None,
        },
        None,
    )
    .unwrap();
    let publisher = handle(Some(
        r.alloc_kind(
            a.id,
            RegistrationKind::Event {
                service: to_proto_service(&service()),
                event: 0x8001,
            },
            None,
        )
        .unwrap(),
    ));
    r.alloc_kind(
        a.id,
        RegistrationKind::Provide(to_proto_service(&service())),
        None,
    )
    .unwrap();
    let payload: Payload = vec![7; 64 * 1024].into();
    let ptr = payload.as_slice().as_ptr();
    r.publish(
        publisher,
        &service(),
        0x8001,
        None,
        payload.clone(),
        true,
        &[],
    );
    for rx in [ra, rb] {
        match rx.recv().unwrap() {
            ServerMessage::Event(Event::Notification { payload, .. }) => {
                assert_eq!(payload.as_slice().as_ptr(), ptr)
            }
            _ => panic!(),
        }
    }
    r.execute(
        a.id,
        1,
        Command::RegisterField {
            service: service(),
            field: 1,
            getter: Some(1),
            setter: None,
            notifier: Some(0x8002),
            initial: Some(payload),
            initial_wire_prefix: None,
        },
    )
    .unwrap();
    r.alloc_kind(
        a.id,
        RegistrationKind::Provide(to_proto_service(&service())),
        None,
    )
    .unwrap();
    assert_eq!(
        r.field_initial_values(&service(), &[0x8002])[0]
            .payload
            .as_slice()
            .as_ptr(),
        ptr
    );
}
#[test]
fn lanes_have_independent_budgets_and_control_priority() {
    let (tx, mut rx) = runtime_channel(2);
    let data = || {
        ServerMessage::Event(Event::Notification {
            subscription: None,
            service: service(),
            event: 0x8001,
            payload: vec![0; 512 * 1024].into(),
            wire_prefix: None,
        })
    };
    tx.try_send(data()).unwrap();
    tx.try_send(data()).unwrap();
    assert!(tx.try_send(data()).is_err());
    tx.try_send(ServerMessage::Result {
        id: 9,
        result: Ok(Reply::Accepted),
    })
    .unwrap();
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 9, .. }
    ));
    let (mut control, mut data) = rx.split();
    assert!(control.try_recv().is_err());
    assert!(data.try_recv().is_ok());
}
#[test]
fn reordered_operations_are_unique_and_cancel_before_call_prevents_dispatch() {
    let r = Runtime::new(1);
    let (s, rx) = app(&r, "caller");
    invoke(
        &r,
        &s,
        2,
        Command::Cancel {
            operation: 1,
            deadline_elapsed: false,
        },
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            id: 2,
            result: Ok(Reply::Accepted)
        }
    ));
    invoke(
        &r,
        &s,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 100,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            id: 1,
            result: Err(Error {
                code: ErrorCode::Cancelled,
                ..
            })
        }
    ));
    invoke(&r, &s, 1, Command::Snapshot);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            id: 1,
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            })
        }
    ));
    for id in 3..5000 {
        invoke(
            &r,
            &s,
            id,
            Command::Cancel {
                operation: id + 1,
                deadline_elapsed: false,
            },
        );
        rx.recv().unwrap();
    }
    assert!(s.0.admission.lock().highest_seen() >= 4999);
    assert!(s.0.admission.lock().pending_cancel_count() <= 4096);
    invoke(&r, &s, 2, Command::Snapshot);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            }),
            ..
        }
    ));
}
#[test]
fn scheduler_lag_metrics_are_observed_not_inferred() {
    let r = Runtime::new(1);
    for us in [100, 10000, 11000] {
        r.observe_scheduler_lag(Duration::from_micros(us));
    }
    let value = r.snapshot();
    assert_eq!(value["scheduler"]["samples"], 3);
    assert_eq!(value["scheduler"]["max_us"], 11000);
    assert_eq!(value["scheduler"]["over_10ms"], 1);
    assert_eq!(value["network_runtime"], "async_gateway");
}
#[test]
fn session_queue_byte_budget_is_reclaimed_on_receive_and_drop() {
    let (tx, mut rx) = runtime_channel(128);
    let message = || {
        ServerMessage::Event(Event::Notification {
            subscription: None,
            service: service(),
            event: 0x8001,
            payload: vec![0; 512 * 1024].into(),
            wire_prefix: None,
        })
    };
    let mut accepted = 0;
    while tx.try_send(message()).is_ok() {
        accepted += 1;
    }
    assert!(accepted < 128);
    assert!(tx.queued_bytes() <= SESSION_QUEUE_BYTES);
    rx.try_recv().unwrap();
    assert!(tx.try_send(message()).is_ok());
    drop(rx);
    assert_eq!(tx.queued_bytes(), 0);
}
#[test]
fn local_request_failure_has_unique_terminal_and_remaining_deadline() {
    let r = Runtime::new(1);
    let (client, rx) = app(&r, "caller");
    let (handler, _hrx) = app(&r, "dummy-handler");
    let tok10 = crate::shard::encode_shard_id(10, 0);
    let tok11 = crate::shard::encode_shard_id(11, 0);
    let deadline10 = r
        .global
        .mono_from_instant(Instant::now() + Duration::from_millis(30));
    r.test_sole_shard().insert_call_for_test(
        &r.global,
        someipx_protocol::call::CentralizedCallRecord {
            token: tok10,
            caller: someipx_protocol::id::SessionId(client.0.id()),
            operation: 1,
            handler: someipx_protocol::id::SessionId(handler.0.id()),
            handler_handle: HandleId(999),
            handler_is_remote: false,
            service: to_proto_service(&service()),
            method: 1,
            access_token: None,
            field_handle: None,
            field_e2e: false,
            deadline: deadline10,
            slot: someipx_protocol::call::CallSlotState::new(
                someipx_protocol::call::CallMode::RequestResponse,
                someipx_protocol::call::SendGate::NotRequired,
                someipx_protocol::time::FineMonoTime::from_mono_time(deadline10),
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
            caller: std::sync::Arc::clone(&client.0),
            handler: std::sync::Arc::clone(&handler.0),
        },
    );
    assert!(r.request_remaining(tok10).unwrap() <= Duration::from_millis(30));
    r.fail_request(
        tok10,
        Error::new(ErrorCode::Transport, "connection refused"),
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Transport,
                ..
            }),
            ..
        }
    ));
    assert!(r.request_remaining(tok10).is_none());
    r.fail_request(tok10, Error::new(ErrorCode::Transport, "late duplicate"));
    assert!(rx.try_recv().is_err());
    let deadline11 = someipx_protocol::time::MonoTime::ZERO;
    r.test_sole_shard().insert_call_for_test(
        &r.global,
        someipx_protocol::call::CentralizedCallRecord {
            token: tok11,
            caller: someipx_protocol::id::SessionId(client.0.id()),
            operation: 2,
            handler: someipx_protocol::id::SessionId(handler.0.id()),
            handler_handle: HandleId(999),
            handler_is_remote: false,
            service: to_proto_service(&service()),
            method: 1,
            access_token: None,
            field_handle: None,
            field_e2e: false,
            deadline: deadline11,
            slot: someipx_protocol::call::CallSlotState::new(
                someipx_protocol::call::CallMode::RequestResponse,
                someipx_protocol::call::SendGate::NotRequired,
                someipx_protocol::time::FineMonoTime::from_mono_time(deadline11),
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
            caller: std::sync::Arc::clone(&client.0),
            handler: std::sync::Arc::clone(&handler.0),
        },
    );
    assert!(r.request_remaining(tok11).is_none());
    r.fail_request(tok11, Error::new(ErrorCode::Transport, "late failure"));
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Timeout,
                ..
            }),
            ..
        }
    ));
}
