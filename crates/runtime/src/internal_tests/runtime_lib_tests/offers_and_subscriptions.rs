use super::*;

#[test]
fn local_offer_period_tracks_capabilities_not_proxy_membership_value_updates_or_offline() {
    let runtime = Runtime::new(1);
    let mut document = token_doc();
    document.services[0].methods.retain(|method| method.id == 1);
    document.services[0].fields.push(someipx_config::Field {
        e2e: None,
        name: Some("value".into()),
        getter: None,
        setter: None,
        notifier: Some(0x8001),
    });
    document.services[0].events.push(someipx_config::Event {
        e2e: None,
        id: 0x8002,
        transport: someipx_config::Transport::Udp,
        groups: vec![1],
        tp_separation_time_us: None,
    });
    let (tx, results) = sync_channel(64);
    let owner = runtime
        .attach_configured("local-provider".into(), tx, &document)
        .unwrap();
    let method = handle(Some(public_reply(
        &runtime,
        &owner,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &results,
    )));
    let offer = handle(Some(public_reply(
        &runtime,
        &owner,
        2,
        Command::Provide { service: service() },
        &results,
    )));
    assert!(runtime.offered_services().is_empty());
    let field_command = |initial| Command::RegisterField {
        service: service(),
        field: 1,
        getter: None,
        setter: None,
        notifier: Some(0x8001),
        initial,
        initial_wire_prefix: None,
    };
    let field = handle(Some(public_reply(
        &runtime,
        &owner,
        3,
        field_command(None),
        &results,
    )));
    assert!(runtime.offered_services().is_empty());
    public_reply(
        &runtime,
        &owner,
        4,
        Command::UpdateField {
            handle: field,
            payload: vec![42].into(),
            notify: true,
            wire_prefix: None,
        },
        &results,
    );
    let first = runtime.offered_services()[0].1;
    let old_publication = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0
        .pop()
        .unwrap();
    let old_initial = runtime
        .field_initial_values(&service(), &[0x8001])
        .pop()
        .unwrap();
    assert!(old_publication.validity.is_valid());
    let (interest, _interest_rx) = app(&runtime, "remote-interest");
    runtime
        .execute(interest.id, 1, Command::Use { service: service() })
        .unwrap();
    let period = runtime.used_services()[0].1;
    let (tx, proxy_results) = sync_channel(64);
    let proxy = runtime
        .attach_remote_proxy("proxy".into(), tx, &document, period)
        .unwrap();
    public_reply(
        &runtime,
        &proxy,
        1,
        Command::Provide { service: service() },
        &proxy_results,
    );
    let aggregate = runtime.provider_generation(&service());
    let (tx, member_results) = sync_channel(64);
    let member = runtime
        .attach_configured("member".into(), tx, &document)
        .unwrap();
    public_reply(
        &runtime,
        &member,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8002,
        },
        &member_results,
    );
    public_reply(
        &runtime,
        &member,
        2,
        Command::Provide { service: service() },
        &member_results,
    );
    runtime.set_domain_online("local", false);
    runtime.set_domain_online("local", true);
    public_reply(
        &runtime,
        &owner,
        5,
        Command::UpdateField {
            handle: field,
            payload: vec![43].into(),
            notify: true,
            wire_prefix: None,
        },
        &results,
    );
    assert_eq!(runtime.offered_services(), vec![(service(), first)]);
    assert!(old_initial.validity.is_valid());
    public_reply(
        &runtime,
        &owner,
        6,
        Command::Release { handle: field },
        &results,
    );
    assert!(runtime.offered_services().is_empty());
    assert!(
        runtime
            .field_initial_values(&service(), &[0x8001])
            .is_empty()
    );
    assert!(!old_publication.validity.is_valid());
    assert!(!old_initial.validity.is_valid());
    public_reply(
        &runtime,
        &owner,
        7,
        field_command(Some(vec![44].into())),
        &results,
    );
    let second = runtime.offered_services()[0].1;
    assert_ne!(first, second);
    let still_registered_field_initial = runtime
        .field_initial_values(&service(), &[0x8001])
        .pop()
        .unwrap();
    public_reply(
        &runtime,
        &owner,
        8,
        Command::Release { handle: method },
        &results,
    );
    assert!(runtime.offered_services().is_empty());
    assert!(
        !still_registered_field_initial.validity.is_valid(),
        "an unrelated required Method ends the old Field send period too"
    );
    public_reply(
        &runtime,
        &owner,
        9,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &results,
    );
    let third = runtime.offered_services()[0].1;
    assert_ne!(second, third);
    public_reply(
        &runtime,
        &owner,
        10,
        Command::Release { handle: offer },
        &results,
    );
    assert!(runtime.offered_services().is_empty());
    assert_eq!(
        runtime.provider_generation(&service()),
        aggregate,
        "aggregate token period still has other declarations"
    );
    public_reply(
        &runtime,
        &owner,
        11,
        Command::Provide { service: service() },
        &results,
    );
    let fourth = runtime.offered_services()[0].1;
    assert_ne!(third, fourth);
    runtime.disconnect(&member);
    assert_eq!(runtime.offered_services(), vec![(service(), fourth)]);
    runtime.disconnect(&owner);
    assert!(
        runtime
            .test_sole_shard()
            .registry
            .local_offers()
            .next()
            .is_none()
    );
    assert_eq!(runtime.provider_generation(&service()), aggregate);
    runtime.disconnect(&proxy);
    assert!(
        runtime
            .test_sole_shard()
            .registry
            .local_offers()
            .next()
            .is_none()
    );
    assert!(runtime.test_sole_shard().publication_lifetimes.is_empty());
}
#[test]
fn public_commands_reject_reserved_identifiers_without_allocating_resources_or_calls() {
    let runtime = Runtime::new(1);
    let (session, replies) = app(&runtime, "reserved-identifiers");
    let mut commands = Vec::new();
    for method in [0, 0x7fff, 0x8000, 0xffff] {
        commands.extend([
            Command::RegisterMethod {
                service: service(),
                method,
            },
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: Some(method),
                setter: None,
                notifier: None,
                initial: Some(vec![42].into()),
                initial_wire_prefix: None,
            },
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: None,
                setter: Some(method),
                notifier: None,
                initial: None,
                initial_wire_prefix: None,
            },
            Command::Call {
                service: service(),
                method,
                payload: Payload::new(),
                timeout_ms: 1000,
                fire_and_forget: false,
                wire_prefix: None,
            },
            Command::CallWithToken {
                handle: 0,
                method,
                payload: Payload::new(),
                timeout_ms: 1000,
                wire_prefix: None,
            },
        ]);
    }
    for event in [0, 0x7fff, 0x8000, 0xffff] {
        commands.extend([
            Command::RegisterEvent {
                service: service(),
                event,
            },
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: None,
                setter: None,
                notifier: Some(event),
                initial: Some(vec![42].into()),
                initial_wire_prefix: None,
            },
            Command::Subscribe {
                service: service(),
                events: vec![event],
            },
            Command::SubscribeWithToken {
                handle: 0,
                events: vec![event],
            },
        ]);
    }
    for (operation, command) in commands.into_iter().enumerate() {
        invoke(&runtime, &session, operation as u64 + 1, command);
        assert!(matches!(
            replies.try_recv().unwrap(),
            ServerMessage::Result {
                result: Err(Error {
                    code: ErrorCode::InvalidConfig,
                    ..
                }),
                ..
            }
        ));
    }
    assert!(
        runtime
            .test_sole_shard()
            .registry
            .registrations()
            .is_empty()
    );
    assert!(runtime.test_sole_shard().calls.is_empty());
    assert_eq!(session.0.retained_payloads.used(), 0);
    for (id, method) in [(100, 1), (101, 0x7ffe)] {
        public_reply(
            &runtime,
            &session,
            id,
            Command::RegisterMethod {
                service: service(),
                method,
            },
            &replies,
        );
    }
    for (id, event) in [(102, 0x8001), (103, 0xfffe)] {
        public_reply(
            &runtime,
            &session,
            id,
            Command::RegisterEvent {
                service: service(),
                event,
            },
            &replies,
        );
    }
    assert_eq!(runtime.test_sole_shard().registry.registrations().len(), 4);
    let (field_owner, field_replies) = app(&runtime, "boundary-field");
    let mut second = service();
    second.instance_id = 2;
    public_reply(
        &runtime,
        &field_owner,
        1,
        Command::RegisterField {
            service: second,
            field: 1,
            getter: Some(1),
            setter: Some(0x7ffe),
            notifier: Some(0xfffe),
            initial: Some(vec![42].into()),
            initial_wire_prefix: None,
        },
        &field_replies,
    );
}
#[test]
fn application_names_do_not_select_internal_roles_or_hide_local_field_capabilities() {
    for name in [
        "remote-field-provider",
        "sd-field-provider",
        "network-field-provider",
        "secure-field-provider",
    ] {
        let runtime = Runtime::new(1);
        let mut document = token_doc();
        document.services[0].methods.retain(|method| method.id == 1);
        document.services[0].fields.push(someipx_config::Field {
            e2e: None,
            name: Some("value".into()),
            getter: Some(1),
            setter: None,
            notifier: Some(0x8001),
        });
        let (tx, provider_rx) = sync_channel(32);
        let provider = runtime
            .attach_configured(name.into(), tx, &document)
            .unwrap();
        public_reply(
            &runtime,
            &provider,
            1,
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: Some(1),
                setter: None,
                notifier: Some(0x8001),
                initial: Some(vec![42].into()),
                initial_wire_prefix: None,
            },
            &provider_rx,
        );
        public_reply(
            &runtime,
            &provider,
            2,
            Command::Provide { service: service() },
            &provider_rx,
        );
        assert!(runtime.local_available(&service()), "{name}");
        assert_eq!(
            runtime
                .offered_services()
                .iter()
                .map(|(service, _)| service.clone())
                .collect::<Vec<_>>(),
            vec![service()]
        );
        let (caller, caller_rx) = app(&runtime, "consumer");
        assert!(
            matches!(public_reply(&runtime, &caller, 1, Command::Call { service: service(), method: 1, payload: Payload::new(), timeout_ms: 100, fire_and_forget: false , wire_prefix: None}, &caller_rx), Reply::Response { payload, .. } if payload.as_slice()==[42])
        );
        runtime.disconnect(&provider);
        assert!(!runtime.local_available(&service()));
        let (consumer, consumer_rx) = app(&runtime, name);
        public_reply(
            &runtime,
            &consumer,
            1,
            Command::Subscribe {
                service: service(),
                events: vec![0x8001],
            },
            &consumer_rx,
        );
        assert_eq!(runtime.subscription_intents().len(), 1, "{name}");
    }
}
#[test]
fn proxy_role_is_explicit_and_does_not_reserve_a_user_application_name() {
    let runtime = Runtime::new(1);
    let (local, _local_rx) = app(&runtime, "same-user-name");
    runtime
        .execute(local.id, 1, Command::Use { service: service() })
        .unwrap();
    let period = runtime.used_services()[0].1;
    let (tx, _rx) = sync_channel(32);
    let remote = runtime
        .attach_remote_proxy("same-user-name".into(), tx, &token_doc(), period)
        .unwrap();
    assert_eq!(local.0.role, AppRole::Local);
    assert_eq!(remote.0.role, AppRole::RemoteProxy);
    let (tx, _rx) = sync_channel(32);
    runtime
        .attach_remote_proxy(
            format!("remote-{}", "domain".repeat(24)),
            tx,
            &token_doc(),
            period,
        )
        .unwrap();
    let (tx, _) = sync_channel(32);
    assert_eq!(
        runtime
            .attach("same-user-name".into(), tx)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
}
#[test]
fn proxy_provide_and_ack_order_preserve_each_group_state_and_shared_alternative() {
    for provide_before_ack in [false, true] {
        let runtime = Runtime::new(1);
        let (consumer, consumer_rx) = app(&runtime, "consumer");
        let mut handles = Vec::new();
        for (id, event) in [(1, 0x8001), (2, 0x8002), (3, 0x8003)] {
            handles.push(handle(Some(public_reply(
                &runtime,
                &consumer,
                id,
                Command::Subscribe {
                    service: service(),
                    events: vec![event],
                },
                &consumer_rx,
            ))));
        }
        let (proxy, proxy_rx) = proxy(&runtime, "remote-state-proxy");
        public_reply(
            &runtime,
            &proxy,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 1,
            },
            &proxy_rx,
        );
        runtime.network_subscription_status(
            &service(),
            &[0x8001, 0x8002, 0x8003],
            SubscriptionState::PendingAck,
            None,
        );
        if provide_before_ack {
            public_reply(
                &runtime,
                &proxy,
                2,
                Command::Provide { service: service() },
                &proxy_rx,
            );
        }
        // Group 1 confirms both its exclusive Event and the Event also in
        // group 2. The latter group's failed local multicast bind must not
        // replace either confirmed subscription with WaitingService.
        runtime.network_subscription_status(
            &service(),
            &[0x8001, 0x8003],
            SubscriptionState::Active,
            None,
        );
        if !provide_before_ack {
            public_reply(
                &runtime,
                &proxy,
                2,
                Command::Provide { service: service() },
                &proxy_rx,
            );
        }
        runtime.network_subscription_status(
            &service(),
            &[0x8002],
            SubscriptionState::Rejected,
            None,
        );
        public_reply(
            &runtime,
            &proxy,
            3,
            Command::Provide { service: service() },
            &proxy_rx,
        );
        let mut history: HashMap<u64, Vec<SubscriptionState>> = HashMap::new();
        while let Ok(message) = consumer_rx.try_recv() {
            if let ServerMessage::Event(Event::Subscription { handle, state }) = message {
                history.entry(handle).or_default().push(state);
            }
        }
        assert_eq!(
            history[&handles[0]],
            vec![SubscriptionState::PendingAck, SubscriptionState::Active]
        );
        assert_eq!(
            history[&handles[1]],
            vec![SubscriptionState::PendingAck, SubscriptionState::Rejected]
        );
        assert_eq!(
            history[&handles[2]],
            vec![SubscriptionState::PendingAck, SubscriptionState::Active]
        );
        for (id, expected) in handles.iter().zip([
            SubscriptionStatus::Active,
            SubscriptionStatus::Rejected,
            SubscriptionStatus::Active,
        ]) {
            assert_eq!(
                runtime
                    .test_sole_shard()
                    .registry
                    .subscription_status(HandleId(*id)),
                Some(expected)
            );
        }
    }
}
#[test]
fn local_provide_projection_reports_real_withdrawal_without_duplicate_active() {
    let runtime = Runtime::new(1);
    let (consumer, consumer_rx) = app(&runtime, "consumer");
    public_reply(
        &runtime,
        &consumer,
        1,
        Command::Subscribe {
            service: service(),
            events: vec![0x8001],
        },
        &consumer_rx,
    );
    let (provider, provider_rx) = app(&runtime, "provider");
    public_reply(
        &runtime,
        &provider,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8001,
        },
        &provider_rx,
    );
    let offer = handle(Some(public_reply(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
        &provider_rx,
    )));
    let duplicate = handle(Some(public_reply(
        &runtime,
        &provider,
        3,
        Command::Provide { service: service() },
        &provider_rx,
    )));
    public_reply(
        &runtime,
        &provider,
        4,
        Command::Release { handle: offer },
        &provider_rx,
    );
    public_reply(
        &runtime,
        &provider,
        5,
        Command::Release { handle: duplicate },
        &provider_rx,
    );
    let mut states = Vec::new();
    while let Ok(message) = consumer_rx.try_recv() {
        if let ServerMessage::Event(Event::Subscription { state, .. }) = message {
            states.push(state);
        }
    }
    assert_eq!(
        states,
        vec![SubscriptionState::Active, SubscriptionState::WaitingService]
    );
}
#[test]
fn shared_network_subscription_status_is_scoped_and_projected_once() {
    let runtime = Runtime::new(1);
    let (first, first_rx) = app(&runtime, "first");
    let (second, second_rx) = app(&runtime, "second");
    let first_handle = handle(Some(
        runtime
            .alloc_kind(
                first.id,
                RegistrationKind::Subscribe {
                    service: to_proto_service(&service()),
                    events: BTreeSet::from([0x8001]),
                    groups: BTreeSet::new(),
                    parent_token: None,
                },
                None,
            )
            .unwrap(),
    ));
    runtime
        .alloc_kind(
            second.id,
            RegistrationKind::Subscribe {
                service: to_proto_service(&service()),
                events: BTreeSet::from([0x8001]),
                groups: BTreeSet::new(),
                parent_token: None,
            },
            None,
        )
        .unwrap();
    let selected = std::collections::BTreeSet::from([first_handle]);
    runtime.network_subscription_status(
        &service(),
        &[0x8001],
        SubscriptionState::Active,
        Some(&selected),
    );
    assert!(matches!(
        first_rx.try_recv().unwrap(),
        ServerMessage::Event(Event::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
    assert!(second_rx.try_recv().is_err());
    runtime.network_subscription_status(
        &service(),
        &[0x8001],
        SubscriptionState::Active,
        Some(&selected),
    );
    assert!(
        first_rx.try_recv().is_err(),
        "projection must not flood unchanged status"
    );
    runtime.deliver_network_notification(service(), 0x8001, None, vec![1].into(), None);
    assert!(matches!(
        first_rx.try_recv().unwrap(),
        ServerMessage::Event(Event::Notification { .. })
    ));
    assert!(second_rx.try_recv().is_err());
    runtime.network_subscription_status(&service(), &[0x8001], SubscriptionState::Active, None);
    assert!(first_rx.try_recv().is_err());
    assert!(matches!(
        second_rx.try_recv().unwrap(),
        ServerMessage::Event(Event::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
}
#[test]
fn remote_notifications_require_matching_ack_and_queue_is_bounded() {
    let r = Runtime::new(1);
    let (a, rx) = app(&r, "consumer");
    r.alloc_kind(
        a.id,
        RegistrationKind::Subscribe {
            service: to_proto_service(&service()),
            events: BTreeSet::from([0x8001, 0x8002]),
            groups: BTreeSet::new(),
            parent_token: None,
        },
        None,
    )
    .unwrap();
    r.network_subscription_status(&service(), &[0x8001], SubscriptionState::Active, None);
    while rx.try_recv().is_ok() {}
    r.deliver_network_notification(service(), 0x8002, None, vec![1].into(), None);
    assert!(rx.try_recv().is_err());
    r.deliver_network_notification(service(), 0x8001, None, vec![1].into(), None);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Event(Event::Notification { event: 0x8001, .. })
    ));
    let (p, _) = app(&r, "provider");
    let publisher = handle(Some(
        r.alloc_kind(
            p.id,
            RegistrationKind::Event {
                service: to_proto_service(&service()),
                event: 0x8001,
            },
            None,
        )
        .unwrap(),
    ));
    r.alloc_kind(
        p.id,
        RegistrationKind::Provide(to_proto_service(&service())),
        None,
    )
    .unwrap();
    for _ in 0..4100 {
        r.publish(
            publisher,
            &service(),
            0x8001,
            None,
            vec![].into(),
            true,
            &[],
        );
    }
    assert_eq!(
        r.take_network_publications("other", usize::MAX, usize::MAX)
            .0
            .len(),
        0
    );
    assert_eq!(
        r.take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .len(),
        2048
    );
}
