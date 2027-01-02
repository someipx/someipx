use super::*;

#[test]
fn shared_subscription_intents_preserve_consumers_and_release_each_owner() {
    let r = Runtime::new(1);
    let (a, ra) = app(&r, "first");
    let (b, rb) = app(&r, "second");
    let Reply::Handle { handle: first } = r
        .alloc_kind(
            a.id,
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
        panic!("subscription handle")
    };
    let Reply::Handle { handle: second } = r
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
        panic!("subscription handle")
    };
    let intents = r.subscription_intents();
    assert_eq!(intents.len(), 2);
    assert!(
        intents
            .iter()
            .any(|(h, s, events)| *h == first && *s == service() && events == &[0x8001])
    );
    assert!(
        intents
            .iter()
            .any(|(h, s, events)| *h == second && *s == service() && events == &[0x8001])
    );
    r.network_subscription_status(&service(), &[0x8001], SubscriptionState::Active, None);
    while ra.try_recv().is_ok() {}
    while rb.try_recv().is_ok() {}
    let recipients = std::collections::BTreeSet::from([first]);
    r.deliver_network_notification(service(), 0x8001, None, vec![42].into(), Some(&recipients));
    assert!(matches!(
        ra.try_recv().unwrap(),
        ServerMessage::Event(Event::Notification { event: 0x8001, .. })
    ));
    assert!(
        rb.try_recv().is_err(),
        "buffer replay must not duplicate an existing consumer"
    );
    r.execute(a.id, 1, Command::Release { handle: first })
        .unwrap();
    assert_eq!(
        r.subscription_intents(),
        vec![(second, service(), vec![0x8001])]
    );
    r.disconnect(&b);
    assert!(r.subscription_intents().is_empty());
}
#[test]
fn queued_network_publication_cannot_cross_a_provider_period() {
    let runtime = Runtime::new(1);
    let (provider, replies) = app(&runtime, "provider");
    let publisher = handle(Some(public_reply(
        &runtime,
        &provider,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8001,
        },
        &replies,
    )));
    let offer = handle(Some(public_reply(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
        &replies,
    )));
    public_reply(
        &runtime,
        &provider,
        3,
        Command::Publish {
            handle: publisher,
            payload: vec![7].into(),
            wire_prefix: None,
        },
        &replies,
    );
    assert!(
        runtime
            .take_network_publications("other", usize::MAX, usize::MAX)
            .0
            .is_empty()
    );
    // Keep an old record outside the queue to verify the final consumption
    // check too, not just eager removal at withdrawal.
    let old = runtime
        .test_sole_shard()
        .network_publications
        .pop("local")
        .unwrap();
    public_reply(
        &runtime,
        &provider,
        4,
        Command::Release { handle: offer },
        &replies,
    );
    assert!(
        runtime
            .test_sole_shard()
            .registry
            .provider_periods()
            .next()
            .is_none()
    );
    public_reply(
        &runtime,
        &provider,
        5,
        Command::Provide { service: service() },
        &replies,
    );
    runtime.test_sole_shard().network_publications.push(old);
    assert!(
        runtime
            .take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .is_empty()
    );
    public_reply(
        &runtime,
        &provider,
        6,
        Command::Publish {
            handle: publisher,
            payload: vec![9].into(),
            wire_prefix: None,
        },
        &replies,
    );
    let current = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].payload.as_slice(), &[9]);
}
#[test]
fn cooperative_publication_epochs_follow_each_owner_not_the_whole_service() {
    let runtime = Runtime::new(1);
    let (first, first_rx) = app(&runtime, "first-provider");
    let (second, second_rx) = app(&runtime, "second-provider");
    let first_event = handle(Some(public_reply(
        &runtime,
        &first,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8001,
        },
        &first_rx,
    )));
    let second_event = handle(Some(public_reply(
        &runtime,
        &second,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8002,
        },
        &second_rx,
    )));
    let offer = handle(Some(public_reply(
        &runtime,
        &first,
        2,
        Command::Provide { service: service() },
        &first_rx,
    )));
    let additional = handle(Some(public_reply(
        &runtime,
        &first,
        3,
        Command::Provide { service: service() },
        &first_rx,
    )));
    public_reply(
        &runtime,
        &second,
        2,
        Command::Provide { service: service() },
        &second_rx,
    );
    let service_epoch = runtime.provider_generation(&service());
    public_reply(
        &runtime,
        &first,
        4,
        Command::Publish {
            handle: first_event,
            payload: vec![1].into(),
            wire_prefix: None,
        },
        &first_rx,
    );
    public_reply(
        &runtime,
        &second,
        3,
        Command::Publish {
            handle: second_event,
            payload: vec![2].into(),
            wire_prefix: None,
        },
        &second_rx,
    );
    public_reply(
        &runtime,
        &first,
        5,
        Command::Release { handle: offer },
        &first_rx,
    );
    assert_eq!(
        runtime
            .take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .len(),
        2,
        "another Provide reference keeps the same owner period alive"
    );
    public_reply(
        &runtime,
        &first,
        6,
        Command::Publish {
            handle: first_event,
            payload: vec![3].into(),
            wire_prefix: None,
        },
        &first_rx,
    );
    public_reply(
        &runtime,
        &second,
        4,
        Command::Publish {
            handle: second_event,
            payload: vec![4].into(),
            wire_prefix: None,
        },
        &second_rx,
    );
    public_reply(
        &runtime,
        &first,
        7,
        Command::Release { handle: additional },
        &first_rx,
    );
    public_reply(
        &runtime,
        &first,
        8,
        Command::Provide { service: service() },
        &first_rx,
    );
    assert_eq!(
        runtime.provider_generation(&service()),
        service_epoch,
        "the other provider keeps the service instance alive"
    );
    public_reply(
        &runtime,
        &first,
        9,
        Command::Publish {
            handle: first_event,
            payload: vec![5].into(),
            wire_prefix: None,
        },
        &first_rx,
    );
    let current = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(
        current
            .iter()
            .map(|publication| publication.payload.as_slice())
            .collect::<Vec<_>>(),
        vec![&[4][..], &[5][..]]
    );
    public_reply(
        &runtime,
        &first,
        10,
        Command::Publish {
            handle: first_event,
            payload: vec![6].into(),
            wire_prefix: None,
        },
        &first_rx,
    );
    public_reply(
        &runtime,
        &second,
        5,
        Command::Publish {
            handle: second_event,
            payload: vec![7].into(),
            wire_prefix: None,
        },
        &second_rx,
    );
    runtime.disconnect(&first);
    let current = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].payload.as_slice(), &[7]);
    assert_eq!(
        runtime
            .test_sole_shard()
            .registry
            .provider_periods()
            .count(),
        1
    );
}
#[test]
fn releasing_the_last_use_reclaims_subscription_state_without_touching_another_application() {
    let runtime = Runtime::new(1);
    let (provider, provider_replies) = app(&runtime, "provider");
    public_reply(
        &runtime,
        &provider,
        1,
        Command::RegisterField {
            service: service(),
            field: 1,
            getter: None,
            setter: None,
            notifier: Some(32769),
            initial: Some(vec![42].into()),
            initial_wire_prefix: None,
        },
        &provider_replies,
    );
    public_reply(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
        &provider_replies,
    );
    let (other, other_replies) = app(&runtime, "other");
    let other_sub = handle(Some(public_reply(
        &runtime,
        &other,
        1,
        Command::Subscribe {
            service: service(),
            events: vec![32769],
        },
        &other_replies,
    )));
    let (consumer, replies) = app(&runtime, "consumer");
    for cycle in 0..64 {
        let usage = handle(Some(public_reply(
            &runtime,
            &consumer,
            cycle * 3 + 1,
            Command::Use { service: service() },
            &replies,
        )));
        let subscription = handle(Some(public_reply(
            &runtime,
            &consumer,
            cycle * 3 + 2,
            Command::Subscribe {
                service: service(),
                events: vec![32769],
            },
            &replies,
        )));
        assert_eq!(
            runtime
                .test_sole_shard()
                .registry
                .local_subscription_periods()
                .len(),
            2
        );
        public_reply(
            &runtime,
            &consumer,
            cycle * 3 + 3,
            Command::Release { handle: usage },
            &replies,
        );
        assert!(
            !runtime
                .test_sole_shard()
                .registry
                .registrations()
                .contains_key(&HandleId(subscription))
        );
        assert!(
            runtime
                .test_sole_shard()
                .registry
                .subscription_status(HandleId(subscription))
                .is_none()
        );
        assert!(
            !runtime
                .test_sole_shard()
                .registry
                .local_subscription_periods()
                .contains_key(&HandleId(subscription))
        );
        assert!(
            runtime
                .test_sole_shard()
                .registry
                .network_active_events(HandleId(subscription))
                .is_none()
        );
        assert!(
            !runtime
                .test_sole_shard()
                .registry
                .access_children()
                .contains_key(&HandleId(subscription))
        );
        assert_eq!(
            runtime
                .test_sole_shard()
                .registry
                .local_subscription_periods()
                .len(),
            1
        );
        assert_eq!(
            runtime
                .test_sole_shard()
                .registry
                .subscription_status(HandleId(other_sub)),
            Some(SubscriptionStatus::Active)
        );
    }
    runtime.disconnect(&other);
    assert!(
        runtime
            .test_sole_shard()
            .registry
            .local_subscription_periods()
            .is_empty()
    );
}
#[test]
fn a_waiting_local_subscription_receives_field_initial_when_its_provider_becomes_ready() {
    for readiness in 0..4 {
        let document = someipx_config::ConfigDocument::parse(
            "local-initial",
            r#"schema_version=1
[[domains]]
name="local"
interface="lo0"
address="127.0.0.1"
[[services]]
domain="local"
service_id=4660
instance_id=1
major=1
udp_port=30001
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services.fields]]
name="value"
getter=1
setter=2
notifier=32769
"#,
        )
        .unwrap();
        let runtime = Runtime::new(1);
        let (tx, provider_replies) = sync_channel(64);
        let provider = runtime
            .attach_configured("provider".into(), tx, &document)
            .unwrap();
        let (tx, consumer_replies) = sync_channel(64);
        let consumer = runtime
            .attach_configured("consumer".into(), tx, &document)
            .unwrap();
        let register = |initial| Command::RegisterField {
            service: service(),
            field: 1,
            getter: Some(1),
            setter: Some(2),
            notifier: Some(32769),
            initial,
            initial_wire_prefix: None,
        };
        let mut field = None;
        if readiness != 1 {
            field = Some(handle(Some(public_reply(
                &runtime,
                &provider,
                1,
                register((readiness == 0).then(|| vec![42].into())),
                &provider_replies,
            ))));
        }
        if readiness != 0 {
            public_reply(
                &runtime,
                &provider,
                2,
                Command::Provide { service: service() },
                &provider_replies,
            );
        }
        let Reply::Handle {
            handle: subscription,
        } = public_reply(
            &runtime,
            &consumer,
            1,
            Command::Subscribe {
                service: service(),
                events: vec![32769],
            },
            &consumer_replies,
        )
        else {
            panic!()
        };
        while consumer_replies.try_recv().is_ok() {}
        match readiness {
            0 => {
                public_reply(
                    &runtime,
                    &provider,
                    2,
                    Command::Provide { service: service() },
                    &provider_replies,
                );
            }
            1 => {
                public_reply(
                    &runtime,
                    &provider,
                    3,
                    register(Some(vec![42].into())),
                    &provider_replies,
                );
            }
            _ => {
                public_reply(
                    &runtime,
                    &provider,
                    3,
                    Command::UpdateField {
                        handle: field.unwrap(),
                        payload: vec![42].into(),
                        notify: readiness == 3,
                        wire_prefix: None,
                    },
                    &provider_replies,
                );
            }
        }
        let received: Vec<_> = std::iter::from_fn(|| consumer_replies.try_recv().ok()).collect();
        let active=received.iter().position(|message|matches!(message,ServerMessage::Event(Event::Subscription{handle,state:SubscriptionState::Active}) if *handle==subscription)).expect("subscription becomes active");
        let values: Vec<_> = received
            .iter()
            .enumerate()
            .filter_map(|(index, message)| match message {
                ServerMessage::Event(Event::Notification {
                    event: 32769,
                    payload,
                    ..
                }) => Some((index, payload.as_slice())),
                _ => None,
            })
            .collect();
        assert_eq!(
            values
                .iter()
                .map(|(_, payload)| *payload)
                .collect::<Vec<_>>(),
            vec![&[42][..]],
            "readiness path {readiness}: {received:?}"
        );
        assert!(
            active < values[0].0,
            "initial value follows activation, never before it"
        );
        runtime.notify_service(&service());
        assert!(
            !std::iter::from_fn(|| consumer_replies.try_recv().ok())
                .any(|message| matches!(message, ServerMessage::Event(Event::Notification { .. }))),
            "unchanged provider state is not a new subscription"
        );
        let original_period = runtime
            .test_sole_shard()
            .registry
            .local_subscription_periods()[&HandleId(subscription)];
        let offer = runtime
            .test_sole_shard()
            .registry
            .registrations()
            .iter()
            .find(|(_, reg)| {
                reg.owner.0 == provider.id && matches!(reg.kind, RegistrationKind::Provide(_))
            })
            .unwrap()
            .0
            .0;
        let field = runtime
            .test_sole_shard()
            .registry
            .registrations()
            .iter()
            .find(|(_, reg)| {
                reg.owner.0 == provider.id && matches!(reg.kind, RegistrationKind::Field { .. })
            })
            .unwrap()
            .0
            .0;
        public_reply(
            &runtime,
            &provider,
            10,
            Command::Release { handle: offer },
            &provider_replies,
        );
        public_reply(
            &runtime,
            &provider,
            11,
            Command::UpdateField {
                handle: field,
                payload: vec![99].into(),
                notify: false,
                wire_prefix: None,
            },
            &provider_replies,
        );
        while consumer_replies.try_recv().is_ok() {}
        public_reply(
            &runtime,
            &provider,
            12,
            Command::Provide { service: service() },
            &provider_replies,
        );
        assert_ne!(
            runtime
                .test_sole_shard()
                .registry
                .local_subscription_periods()[&HandleId(subscription)],
            original_period
        );
        let replay: Vec<_> = std::iter::from_fn(|| consumer_replies.try_recv().ok())
            .filter_map(|message| match message {
                ServerMessage::Event(Event::Notification { payload, .. }) => {
                    Some(payload.as_slice().to_vec())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            replay,
            vec![vec![99]],
            "the new providing period sends the retained current value exactly once"
        );
    }
}
#[test]
fn queued_field_notifications_are_bound_to_the_registration_and_release_payloads() {
    let runtime = Runtime::new(1);
    let (provider, replies) = app(&runtime, "field-provider");
    let field_command = |initial| Command::RegisterField {
        service: service(),
        field: 1,
        getter: Some(1),
        setter: Some(2),
        notifier: Some(0x8001),
        initial: Some(vec![initial].into()),
        initial_wire_prefix: None,
    };
    let first = handle(Some(public_reply(
        &runtime,
        &provider,
        1,
        field_command(42),
        &replies,
    )));
    public_reply(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
        &replies,
    );
    public_reply(
        &runtime,
        &provider,
        3,
        Command::UpdateField {
            handle: first,
            payload: vec![7].into(),
            notify: true,
            wire_prefix: None,
        },
        &replies,
    );
    assert_eq!(runtime.test_sole_shard().network_publications.items, 1);
    public_reply(
        &runtime,
        &provider,
        4,
        Command::Release { handle: first },
        &replies,
    );
    assert!(runtime.test_sole_shard().network_publications.items == 0);
    assert_eq!(provider.0.retained_payloads.used(), 0);
    let second = handle(Some(public_reply(
        &runtime,
        &provider,
        5,
        field_command(9),
        &replies,
    )));
    public_reply(
        &runtime,
        &provider,
        6,
        Command::UpdateField {
            handle: second,
            payload: vec![12].into(),
            notify: true,
            wire_prefix: None,
        },
        &replies,
    );
    let current = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].payload.as_slice(), &[12]);
    drop(current);
    // A successful delayed Setter reply enters the same lifecycle-bound
    // publication queue, and must also be retired with its Field.
    let (caller, caller_rx) = app(&runtime, "caller");
    invoke(
        &runtime,
        &caller,
        1,
        Command::Call {
            service: service(),
            method: 2,
            payload: vec![19].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let token = match replies.try_recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        _ => panic!("setter invocation"),
    };
    public_reply(
        &runtime,
        &provider,
        7,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![19].into(),
            wire_prefix: None,
        },
        &replies,
    );
    assert!(matches!(
        caller_rx.try_recv().unwrap(),
        ServerMessage::Result {
            result: Ok(Reply::Response { .. }),
            ..
        }
    ));
    assert_eq!(runtime.test_sole_shard().network_publications.items, 1);
    public_reply(
        &runtime,
        &provider,
        8,
        Command::Release { handle: second },
        &replies,
    );
    public_reply(&runtime, &provider, 9, field_command(20), &replies);
    assert!(
        runtime
            .take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .is_empty()
    );
    assert_eq!(provider.0.retained_payloads.used(), 1 + 128);
}
