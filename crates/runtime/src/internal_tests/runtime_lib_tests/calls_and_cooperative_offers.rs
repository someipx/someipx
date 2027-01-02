use super::*;

#[test]
fn invocation_admission_reports_full_and_closed_without_false_ff_acceptance() {
    for remote_ff in [false, true] {
        for local_rr in [false, true] {
            if remote_ff && local_rr {
                continue;
            }
            for closed in [false, true] {
                let r = Runtime::new(1);
                let (caller, caller_rx) = app(&r, "caller");
                let (tx, provider_rx) = sync_channel(1);
                let fill = tx.clone();
                let provider = if remote_ff {
                    r.execute(caller.id, 1, Command::Use { service: service() })
                        .unwrap();
                    let period = r.used_services()[0].1;
                    r.attach_remote_proxy("provider".into(), tx, &token_doc(), period)
                        .unwrap()
                } else {
                    r.attach("provider".into(), tx).unwrap()
                };
                let method = if remote_ff { 2 } else { 1 };
                r.execute(
                    provider.id,
                    1,
                    Command::RegisterMethod {
                        service: service(),
                        method,
                    },
                )
                .unwrap();
                r.execute(provider.id, 2, Command::Provide { service: service() })
                    .unwrap();
                while provider_rx.try_recv().is_ok() {}
                while caller_rx.try_recv().is_ok() {}
                let mut provider_rx = Some(provider_rx);
                if closed {
                    drop(provider_rx.take());
                } else {
                    fill.try_send(ServerMessage::Event(Event::Notification {
                        subscription: None,
                        service: service(),
                        event: 0x8001,
                        payload: vec![7].into(),
                        wire_prefix: None,
                    }))
                    .unwrap();
                }
                let call = || Command::Call {
                    service: service(),
                    method,
                    payload: vec![1].into(),
                    timeout_ms: 5000,
                    fire_and_forget: !local_rr,
                    wire_prefix: None,
                };
                invoke(&r, &caller, 1, call());
                let expected = if closed {
                    ErrorCode::Disconnected
                } else {
                    ErrorCode::ResourceExhausted
                };
                assert!(
                    matches!(caller_rx.recv().unwrap(), ServerMessage::Result { id: 1, result: Err(Error { code, .. }) } if code == expected)
                );
                assert!(r.test_sole_shard().calls.is_empty());
                assert!(caller_rx.try_recv().is_err());
                if let Some(rx) = provider_rx.as_ref() {
                    while let Ok(message) = rx.try_recv() {
                        assert!(!matches!(
                            message,
                            ServerMessage::Event(Event::Invocation { .. })
                        ));
                    }
                }
                r.expire();
                assert_eq!(
                    r.global.sessions.read().apps.contains_key(&provider.id),
                    !closed
                );
                if !closed {
                    // Temporary backpressure rejects only this invocation.
                    // Once capacity returns the original registration works.
                    while caller_rx.try_recv().is_ok() {}
                    invoke(&r, &caller, 2, call());
                    let rx = provider_rx.as_ref().unwrap();
                    let token = loop {
                        if let ServerMessage::Event(Event::Invocation { token, .. }) =
                            rx.recv().unwrap()
                        {
                            break token;
                        }
                    };
                    if remote_ff {
                        assert!(caller_rx.try_recv().is_err());
                        r.complete_send(token, Ok(()));
                    } else if local_rr {
                        r.execute(
                            provider.id,
                            3,
                            Command::Reply {
                                confirm: true,
                                sdk_failure: None,
                                timing: None,
                                token,
                                message_type: message_type::RESPONSE,
                                return_code: return_code::OK,
                                payload: vec![2].into(),
                                wire_prefix: None,
                            },
                        )
                        .unwrap();
                    }
                    let result = caller_rx.recv().unwrap();
                    if local_rr {
                        assert!(
                            matches!(result, ServerMessage::Result { id: 2, result: Ok(Reply::Response { payload, .. }) } if payload.as_slice() == [2])
                        );
                    } else {
                        assert!(matches!(
                            result,
                            ServerMessage::Result {
                                id: 2,
                                result: Ok(Reply::Accepted)
                            }
                        ));
                    }
                    assert!(caller_rx.try_recv().is_err());
                    assert!(r.test_sole_shard().calls.is_empty());
                }
                // A failed/closed handler cannot damage another owner's
                // method or protection Event on the same service.
                let (other, other_rx) = app(&r, "other");
                r.execute(
                    other.id,
                    1,
                    Command::RegisterMethod {
                        service: service(),
                        method: 3,
                    },
                )
                .unwrap();
                let event = handle(
                    r.execute(
                        other.id,
                        2,
                        Command::RegisterEvent {
                            service: service(),
                            event: 0x8001,
                        },
                    )
                    .unwrap(),
                );
                r.execute(other.id, 3, Command::Provide { service: service() })
                    .unwrap();
                r.execute(
                    caller.id,
                    3,
                    Command::Subscribe {
                        service: service(),
                        events: vec![0x8001],
                    },
                )
                .unwrap();
                while caller_rx.try_recv().is_ok() {}
                while other_rx.try_recv().is_ok() {}
                invoke(
                    &r,
                    &caller,
                    3,
                    Command::Call {
                        service: service(),
                        method: 3,
                        payload: vec![3].into(),
                        timeout_ms: 5000,
                        fire_and_forget: true,
                        wire_prefix: None,
                    },
                );
                assert!(matches!(
                    caller_rx.recv().unwrap(),
                    ServerMessage::Result {
                        id: 3,
                        result: Ok(Reply::Accepted)
                    }
                ));
                assert!(matches!(
                    other_rx.recv().unwrap(),
                    ServerMessage::Event(Event::Invocation { method: 3, .. })
                ));
                r.execute(
                    other.id,
                    4,
                    Command::Publish {
                        handle: event,
                        payload: vec![9].into(),
                        wire_prefix: None,
                    },
                )
                .unwrap();
                assert!(
                    matches!(caller_rx.recv().unwrap(), ServerMessage::Event(Event::Notification { payload, .. }) if payload.as_slice() == [9])
                );
                assert!(r.test_sole_shard().calls.is_empty());
            }
        }
    }
}
#[test]
fn remote_ff_waits_for_local_send_result_and_has_one_terminal() {
    let r = Runtime::new(1);
    let (remote, rr) = proxy(&r, "remote-test");
    let (client, cr) = app(&r, "client");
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
    for (id, outcome) in [
        (
            1,
            Err(Error::new(ErrorCode::Transport, "injected send failure")),
        ),
        (2, Ok(())),
    ] {
        invoke(
            &r,
            &client,
            id,
            Command::Call {
                service: service(),
                method: 1,
                payload: vec![].into(),
                timeout_ms: 1000,
                fire_and_forget: true,
                wire_prefix: None,
            },
        );
        assert!(cr.try_recv().is_err());
        let ServerMessage::Event(Event::Invocation { token, .. }) = rr.recv().unwrap() else {
            panic!()
        };
        let success = outcome.is_ok();
        r.complete_send(token, outcome);
        let ServerMessage::Result { result, .. } = cr.recv().unwrap() else {
            panic!()
        };
        if success {
            assert!(matches!(result, Ok(Reply::Accepted)));
        } else {
            assert!(matches!(
                result,
                Err(Error {
                    code: ErrorCode::Transport,
                    ..
                })
            ));
        }
        r.complete_send(token, Ok(()));
        assert!(cr.try_recv().is_err());
    }
}
#[test]
fn cooperative_offer_requires_all_declared_methods_and_field_initial_values() {
    let r = Runtime::new(1);
    let mut doc = token_doc();
    doc.services[0].fields.push(someipx_config::Field {
        e2e: None,
        name: Some("value".into()),
        getter: None,
        setter: None,
        notifier: Some(0x8001),
    });
    let (a, _) = app_configured(&r, "part-one", &doc);
    let (b, _) = app_configured(&r, "part-two", &doc);
    r.execute(
        a.id,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    )
    .unwrap();
    r.execute(a.id, 2, Command::Provide { service: service() })
        .unwrap();
    assert!(!r.local_available(&service()));
    assert!(r.offered_services().is_empty());
    r.execute(
        b.id,
        3,
        Command::RegisterMethod {
            service: service(),
            method: 2,
        },
    )
    .unwrap();
    r.execute(b.id, 4, Command::Provide { service: service() })
        .unwrap();
    assert!(!r.local_available(&service()));
    let field = handle(
        r.execute(
            b.id,
            5,
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: None,
                setter: None,
                notifier: Some(0x8001),
                initial: None,
                initial_wire_prefix: None,
            },
        )
        .unwrap(),
    );
    assert!(!r.local_available(&service()));
    r.execute(
        b.id,
        6,
        Command::UpdateField {
            handle: field,
            payload: vec![42].into(),
            notify: true,
            wire_prefix: None,
        },
    )
    .unwrap();
    assert!(r.local_available(&service()));
    assert_eq!(
        r.offered_services()
            .iter()
            .map(|(service, _)| service.clone())
            .collect::<Vec<_>>(),
        vec![service()]
    );
    r.disconnect(&b);
    assert!(!r.local_available(&service()));
    assert!(r.offered_services().is_empty());
}
#[test]
fn remote_proxy_cannot_complete_or_preserve_a_local_offer() {
    for field in [
        None,
        Some((Some(2), None)),
        Some((None, Some(0x8001))),
        Some((Some(2), Some(0x8001))),
    ] {
        let r = Runtime::new(1);
        let mut local_doc = token_doc();
        local_doc.services[0]
            .methods
            .retain(|method| method.id == 1 || field.is_none_or(|(getter, _)| getter.is_some()));
        for method in &mut local_doc.services[0].methods {
            method.fire_and_forget = false;
        }
        if let Some((getter, notifier)) = field {
            local_doc.services[0].fields.push(someipx_config::Field {
                e2e: None,
                name: Some("required".into()),
                getter,
                setter: None,
                notifier,
            });
        }
        local_doc.services[0].events.push(someipx_config::Event {
            e2e: None,
            id: 0x8002,
            transport: someipx_config::Transport::Udp,
            groups: vec![],
            tp_separation_time_us: None,
        });
        let mut proxy_doc = local_doc.clone();
        proxy_doc.services[0]
            .methods
            .retain(|method| method.id != 1);
        proxy_doc.services[0]
            .events
            .retain(|event| field.is_some_and(|(_, notifier)| notifier == Some(event.id)));
        let (tx, _local_rx) = sync_channel(128);
        let local = r.attach_configured("local".into(), tx, &local_doc).unwrap();
        let (user, user_rx) = app(&r, "user");
        r.execute(user.id, 1, Command::Use { service: service() })
            .unwrap();
        let period = r.used_services()[0].1;
        let (tx, _proxy_rx) = sync_channel(128);
        let proxy = r
            .attach_remote_proxy("proxy".into(), tx, &proxy_doc, period)
            .unwrap();
        r.execute(
            local.id,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 1,
            },
        )
        .unwrap();
        let publisher = handle(
            r.execute(
                local.id,
                2,
                Command::RegisterEvent {
                    service: service(),
                    event: 0x8002,
                },
            )
            .unwrap(),
        );
        r.execute(local.id, 3, Command::Provide { service: service() })
            .unwrap();
        let register = |initial| match field {
            None => Command::RegisterMethod {
                service: service(),
                method: 2,
            },
            Some((getter, notifier)) => Command::RegisterField {
                service: service(),
                field: 1,
                getter,
                setter: None,
                notifier,
                initial,
                initial_wire_prefix: None,
            },
        };
        let remote_capability = handle(
            r.execute(proxy.id, 1, register(Some(vec![77].into())))
                .unwrap(),
        );
        r.execute(proxy.id, 2, Command::Provide { service: service() })
            .unwrap();
        assert!(
            r.available(&service()),
            "remote route remains independently usable"
        );
        assert!(!r.local_available(&service()));
        assert!(r.offered_services().is_empty());
        r.execute(
            user.id,
            2,
            Command::Subscribe {
                service: service(),
                events: vec![0x8002],
            },
        )
        .unwrap();
        while user_rx.try_recv().is_ok() {}
        assert!(
            matches!(
                r.execute(
                    local.id,
                    20,
                    Command::Publish {
                        handle: publisher,
                        payload: vec![99].into(),
                        wire_prefix: None,
                    }
                ),
                Err(Error {
                    code: ErrorCode::Unavailable,
                    ..
                })
            ),
            "an independent remote route cannot enable an incomplete local publisher"
        );
        assert!(
            r.take_network_publications("local", usize::MAX, usize::MAX)
                .0
                .is_empty()
        );
        assert!(user_rx.try_recv().is_err());
        r.execute(
            proxy.id,
            3,
            Command::Release {
                handle: remote_capability,
            },
        )
        .unwrap();
        let local_capability = handle(r.execute(local.id, 4, register(None)).unwrap());
        if field.is_some() {
            assert!(
                r.offered_services().is_empty(),
                "required local current value is missing"
            );
            r.execute(
                local.id,
                5,
                Command::UpdateField {
                    handle: local_capability,
                    payload: vec![42].into(),
                    notify: false,
                    wire_prefix: None,
                },
            )
            .unwrap();
        }
        let first = r.offered_services()[0].1;
        r.execute(
            local.id,
            6,
            Command::Publish {
                handle: publisher,
                payload: vec![1].into(),
                wire_prefix: None,
            },
        )
        .unwrap();
        let queued = r
            .take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .pop()
            .unwrap();
        let initial = r.field_initial_values(&service(), &[0x8001]).pop();
        if field.is_some_and(|(_, notifier)| notifier.is_some()) {
            assert_eq!(initial.as_ref().unwrap().payload.as_slice(), &[42]);
        }
        r.execute(
            local.id,
            7,
            Command::Release {
                handle: local_capability,
            },
        )
        .unwrap();
        assert!(r.offered_services().is_empty());
        assert!(!queued.validity.is_valid());
        if let Some(initial) = initial {
            assert!(!initial.validity.is_valid());
        }
        let remote_capability = handle(
            r.execute(proxy.id, 4, register(Some(vec![88].into())))
                .unwrap(),
        );
        assert!(
            r.offered_services().is_empty(),
            "remote takeover cannot restore local Offer"
        );
        assert!(r.field_initial_values(&service(), &[0x8001]).is_empty());
        r.execute(
            proxy.id,
            5,
            Command::Release {
                handle: remote_capability,
            },
        )
        .unwrap();
        r.execute(local.id, 8, register(Some(vec![43].into())))
            .unwrap();
        assert_ne!(r.offered_services()[0].1, first);
        if field.is_some_and(|(_, notifier)| notifier.is_some()) {
            assert_eq!(
                r.field_initial_values(&service(), &[0x8001])[0]
                    .payload
                    .as_slice(),
                &[43]
            );
        }
    }
}
#[test]
fn deferred_setter_does_not_notify_a_withdrawn_cooperative_offer() {
    let r = Runtime::new(1);
    let mut doc = token_doc();
    doc.services[0].methods[1].fire_and_forget = false;
    let mut setter = doc.services[0].methods[1].clone();
    setter.id = 3;
    doc.services[0].methods.push(setter);
    doc.services[0].fields.push(someipx_config::Field {
        e2e: None,
        name: Some("value".into()),
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8001),
    });
    let (tx, method_rx) = sync_channel(128);
    let methods = r.attach_configured("methods".into(), tx, &doc).unwrap();
    let (tx, field_rx) = sync_channel(128);
    let fields = r.attach_configured("fields".into(), tx, &doc).unwrap();
    let (client, client_rx) = app(&r, "client");
    let method = match public_reply(
        &r,
        &methods,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &method_rx,
    ) {
        Reply::Handle { handle } => handle,
        _ => panic!(),
    };
    public_reply(
        &r,
        &fields,
        1,
        Command::RegisterField {
            service: service(),
            field: 1,
            getter: Some(2),
            setter: Some(3),
            notifier: Some(0x8001),
            initial: Some(vec![41].into()),
            initial_wire_prefix: None,
        },
        &field_rx,
    );
    public_reply(
        &r,
        &methods,
        2,
        Command::Provide { service: service() },
        &method_rx,
    );
    public_reply(
        &r,
        &fields,
        2,
        Command::Provide { service: service() },
        &field_rx,
    );
    public_reply(
        &r,
        &client,
        1,
        Command::Subscribe {
            service: service(),
            events: vec![0x8001],
        },
        &client_rx,
    );
    while field_rx.try_recv().is_ok() {}
    invoke(
        &r,
        &client,
        2,
        Command::Call {
            service: service(),
            method: 3,
            payload: vec![42].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let token = match field_rx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        _ => panic!(),
    };
    public_reply(
        &r,
        &methods,
        3,
        Command::Release { handle: method },
        &method_rx,
    );
    assert!(!r.local_available(&service()));
    while client_rx.try_recv().is_ok() {}
    public_reply(
        &r,
        &fields,
        3,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::RESPONSE,
            return_code: 0,
            payload: vec![42].into(),
            wire_prefix: None,
        },
        &field_rx,
    );
    let messages: Vec<_> = std::iter::from_fn(|| client_rx.try_recv().ok()).collect();
    assert!(messages.iter().any(|message| matches!(message,
            ServerMessage::Result { id: 2, result: Ok(Reply::Response { payload, .. }) }
            if payload.as_slice() == [42])));
    assert!(
        !messages
            .iter()
            .any(|message| matches!(message, ServerMessage::Event(Event::Notification { .. }))),
        "an inactive subscription must not receive the late Setter notification"
    );
    assert!(
        r.take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .is_empty()
    );
    public_reply(
        &r,
        &methods,
        4,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &method_rx,
    );
    let messages: Vec<_> = std::iter::from_fn(|| client_rx.try_recv().ok()).collect();
    let values: Vec<_> = messages
        .iter()
        .filter_map(|message| match message {
            ServerMessage::Event(Event::Notification { payload, .. }) => Some(payload.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(
        values,
        vec![&[42][..]],
        "restored offer supplies the committed current value once"
    );
}
#[test]
fn withdrawing_provider_preserves_field_value_for_reoffer() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "provider");
    let field_handle = handle(
        r.execute(
            a.id,
            10,
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: Some(1),
                setter: None,
                notifier: Some(0x8001),
                initial: Some(vec![42].into()),
                initial_wire_prefix: None,
            },
        )
        .unwrap(),
    );
    let Reply::Handle { handle } = r
        .alloc_kind(
            a.id,
            RegistrationKind::Provide(to_proto_service(&service())),
            None,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        r.field_initial_values(&service(), &[0x8001])
            .into_iter()
            .map(|p| (p.event, p.payload))
            .collect::<Vec<_>>(),
        vec![(0x8001, vec![42].into())]
    );
    invoke(&r, &a, 1, Command::Release { handle });
    assert_eq!(
        r.test_sole_shard()
            .registry
            .meta(someipx_protocol::id::HandleId(field_handle))
            .and_then(|m| m.field_payload.as_deref())
            .and_then(|v| v.value.as_ref())
            .map(|v| v.as_slice()),
        Some(&[42][..])
    );
    assert!(!r.available(&service()));
    invoke(&r, &a, 2, Command::Provide { service: service() });
    assert!(r.available(&service()));
    assert_eq!(
        r.field_initial_values(&service(), &[0x8001])
            .into_iter()
            .map(|p| (p.event, p.payload))
            .collect::<Vec<_>>(),
        vec![(0x8001, vec![42].into())]
    );
}
