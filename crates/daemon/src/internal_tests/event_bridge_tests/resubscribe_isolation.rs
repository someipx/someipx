use super::*;

#[tokio::test(flavor = "current_thread")]
async fn last_unsubscribe_and_immediate_resubscribe_under_live_use_isolates_old_state_and_ack() {
    tokio::task::LocalSet::new()
        .run_until(async {
            use someipx_ipc::{Command, Reply};
            let document = someipx_config::ConfigDocument::parse(
                "live-use-resub",
                &format!(
                    r#"schema_version=1
[[domains]]
name="live-use-resub"
interface="{}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="live-use-resub"
service_id=4660
instance_id=1
major=1
udp_port=30541
groups=[1, 2]
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
[[remote_services.events]]
id=32770
transport="udp"
groups=[2]
[[remote_services.fields]]
name="f1"
notifier=32769
"#,
                    if cfg!(target_os = "macos") {
                        "lo0"
                    } else {
                        "lo"
                    }
                ),
            )
            .unwrap();
            let domain = &document.domains[0];
            let remote = &document.remote_services[0];
            let key = remote.contract.key();
            let service = api(&key);
            let mut store = someipx_config::ConfigStore::new();
            store
                .attach("live-use-resub", vec![document.clone()])
                .unwrap();
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();
            let (tx, mut rx) = someipx_runtime::runtime_channel(128);
            let session = state
                .attach_configured("consumer".into(), tx, &document)
                .unwrap();
            state.set_domain_online(&domain.name, true);

            // Keep a Use handle alive across ALL subscribe/unsubscribe cycles so
            // RemoteInterestPeriod NEVER changes!
            let Reply::Handle { handle: _live_use } = command(
                &state,
                &session,
                &mut rx,
                1,
                Command::Use {
                    service: service.clone(),
                },
            ) else {
                panic!()
            };
            let initial_interest = current_interest_period(&state, &key).unwrap();

            let Reply::Handle { handle: sub1 } = command(
                &state,
                &session,
                &mut rx,
                2,
                Command::Subscribe {
                    service: service.clone(),
                    events: vec![32769],
                },
            ) else {
                panic!()
            };
            let routes = BTreeMap::from([(key.clone(), Route::from_config(remote).unwrap())]);
            let mut bridge = Bridge::new(ctx.clone());
            let mut driver = DiscoveryDriver::bind(
                "127.0.0.1:0".parse().unwrap(),
                "239.255.48.9:30490".parse().unwrap(),
                32,
            )
            .unwrap();
            bridge.reconcile(
                domain,
                store.effective(),
                &routes,
                &state,
                Some(&mut driver),
            );
            tokio::task::yield_now().await;
            bridge.reconcile(
                domain,
                store.effective(),
                &routes,
                &state,
                Some(&mut driver),
            );

            let old_sub_period = {
                let receiver = bridge.lanes[0].receivers.get_mut(&key).unwrap();
                assert_eq!(receiver.ledger.interest_period(), initial_interest);
                let sub_p = receiver.ledger.subscription_period();
                // Seed active state + static field cache on old receiver.
                let specs = event_member_specs(&remote.contract);
                let mut acts = Vec::new();
                receiver.ledger = ConsumerGroupLedger::new(
                    initial_interest,
                    sub_p,
                    true,
                    someipx_ipc::IPC_QUEUE_BYTES,
                );
                let g1_dp = state
                    .eventgroup_demand_period(&api(&key), 1)
                    .unwrap_or(EventgroupDemandPeriod(1));
                receiver.ledger.sync_groups_and_events(
                    &specs,
                    BTreeSet::from([32769]),
                    &BTreeSet::from([1]),
                    &BTreeMap::from([(1, g1_dp)]),
                    &BTreeSet::from([HandleId(sub1)]),
                    &mut acts,
                );
                receiver.ledger.bind_dynamic_group(
                    1,
                    g1_dp,
                    SdSubscriptionGeneration(1),
                    Some(SdSubscriptionAttemptState {
                        attempt: someipx_protocol::id::SdSubscriptionAttempt(1),
                        pre_ack_eligible: true,
                    }),
                    &mut acts,
                );
                receiver.ledger.on_sd_subscription_state(
                    &specs,
                    1,
                    SdSubscriptionGeneration(1),
                    someipx_protocol::id::SdSubscriptionAttempt(1),
                    WireState::Active,
                    &BTreeSet::from([HandleId(sub1)]),
                    &mut acts,
                );
                receiver.static_endpoint = Some(receiver.source);
                receiver.notification(
                    &key,
                    &remote.contract,
                    &remote.contract.events[0],
                    true,
                    None,
                    vec![0xAA].into(),
                    &state,
                    MonoTime::ZERO,
                );
                assert_eq!(receiver.known_fields.len(), 1);
                sub_p
            };

            // Case 1: Driver has NOT observed unsubscribe yet.
            // Release last subscription and IMMEDIATELY resubscribe while _live_use stays alive!
            command(
                &state,
                &session,
                &mut rx,
                3,
                Command::Release { handle: sub1 },
            );
            let Reply::Handle { handle: sub2 } = command(
                &state,
                &session,
                &mut rx,
                4,
                Command::Subscribe {
                    service: service.clone(),
                    events: vec![32769],
                },
            ) else {
                panic!()
            };
            // RemoteInterestPeriod is UNCHANGED, but SubscriptionPeriod MUST advance!
            assert_eq!(
                current_interest_period(&state, &key),
                Some(initial_interest)
            );
            let new_sub_period = current_subscription_period(&state, &key).unwrap();
            assert_ne!(new_sub_period, old_sub_period);
            while rx.try_recv().is_ok() {}

            // Old Receiver packet & old SD ACK before reconcile MUST NOT reach sub2!
            bridge.lanes[0]
                .receivers
                .get_mut(&key)
                .unwrap()
                .notification(
                    &key,
                    &remote.contract,
                    &remote.contract.events[0],
                    true,
                    None,
                    vec![0xBB].into(),
                    &state,
                    MonoTime::ZERO,
                );
            bridge.event(
                domain,
                store.effective(),
                &state,
                &mut driver,
                &SdEvent::Subscription {
                    key: wire(&key),
                    group: 1,
                    generation: SdSubscriptionGeneration(1),
                    attempt: someipx_protocol::id::SdSubscriptionAttempt(1),
                    state: WireState::Active,
                },
            );
            assert!(
                rx.try_recv().is_err(),
                "stale packet and stale ACK must be dropped"
            );

            // sync_wanted_readiness must mark group 1 unready for the retired subscription period.
            let mut machine = SdMachine::new(
                "127.0.0.1:30490".parse().unwrap(),
                "239.255.48.9:30490".parse().unwrap(),
                0,
                32,
            )
            .unwrap();
            let mut sampler = someipx_protocol::sd::FixedDelaySampler::min();
            let peer: SocketAddr = "127.0.0.2:30490".parse().unwrap();
            machine
                .find(
                    MonoTime::ZERO,
                    key.service_id,
                    key.instance_id,
                    key.major,
                    0,
                    &mut sampler,
                )
                .unwrap();
            let mut offer = someipx_wire::sd::Entry::service(
                someipx_wire::sd::entry_type::OFFER_SERVICE,
                key.service_id,
                key.instance_id,
                key.major,
                0,
                10,
            );
            offer.first_count = 1;
            machine
                .apply_message(
                    MonoTime::ZERO,
                    someipx_protocol::sd::DecodedSdMessage::from_packet(
                        someipx_wire::sd::Packet {
                            reboot: true,
                            unicast: true,
                            entries: vec![offer],
                            options: vec![OptionValue::ipv4([127, 0, 0, 2], 30541, false, false)],
                        },
                        peer,
                        1,
                        false,
                    ),
                    &mut sampler,
                )
                .unwrap();
            while machine.next_event().is_some() {}
            machine
                .subscribe(
                    MonoTime::ZERO,
                    wire(&key),
                    1,
                    0,
                    10,
                    vec![OptionValue::ipv4([127, 0, 0, 1], 30542, false, false)],
                    true,
                    &mut sampler,
                )
                .unwrap();
            if let Some(attempt) = machine.prepare_transmit(MonoTime::ZERO).unwrap() {
                machine
                    .complete_transmit(
                        attempt.id,
                        someipx_protocol::sd::TransmitOutcome::Sent,
                        MonoTime::ZERO,
                    )
                    .unwrap();
            }
            while machine.next_event().is_some() {}
            bridge.subscriptions.insert(
                (key.clone(), 1),
                LiveSubscription {
                    demand_period: EventgroupDemandPeriod(1),
                    sd_generation: SdSubscriptionGeneration(1),
                    endpoints: vec![OptionValue::ipv4([127, 0, 0, 1], 30542, false, false)],
                },
            );
            bridge.sync_wanted_readiness(&domain.name, &state, &mut machine);
            let ack = someipx_wire::sd::Entry::eventgroup(
                someipx_wire::sd::entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                key.service_id,
                key.instance_id,
                key.major,
                1,
                0,
                10,
            )
            .unwrap();
            machine
                .apply_message(
                    MonoTime::ZERO,
                    someipx_protocol::sd::DecodedSdMessage::from_packet(
                        someipx_wire::sd::Packet {
                            reboot: true,
                            unicast: true,
                            entries: vec![ack],
                            options: vec![],
                        },
                        peer,
                        2,
                        false,
                    ),
                    &mut sampler,
                )
                .unwrap();
            assert!(matches!(
                machine.next_event(),
                Some(SdEvent::Subscription {
                    state: WireState::Rejected(
                        someipx_protocol::sd::SubscriptionRejection::InvalidAck
                    ),
                    ..
                })
            ));

            // Reconcile retires old receiver completely and starts fresh for new_sub_period.
            bridge.reconcile(
                domain,
                store.effective(),
                &routes,
                &state,
                Some(&mut driver),
            );
            let receiver = &bridge.lanes[0].receivers[&key];
            assert_eq!(receiver.ledger.subscription_period(), new_sub_period);
            assert!(receiver.known_fields.is_empty());
            assert!(receiver.pending.is_empty());
            assert!(receiver.ledger.active_groups().is_empty());

            // Case 2: Driver observes unsubscribe first, then resubscribe arrives.
            command(
                &state,
                &session,
                &mut rx,
                5,
                Command::Release { handle: sub2 },
            );
            bridge.reconcile(
                domain,
                store.effective(),
                &routes,
                &state,
                Some(&mut driver),
            );
            // Complete the queued StopSubscribe transmission before Case 3 opens a
            // fresh group 1 subscription so the old unsubscribe obligation finishes first.
            let _ = driver.flush_outbound();
            assert!(!driver.is_unsubscribing(wire(&key), 1));
            assert!(!bridge.lanes[0].receivers.contains_key(&key));
            assert_eq!(
                current_interest_period(&state, &key),
                Some(initial_interest)
            );
            assert_eq!(current_subscription_period(&state, &key), None);

            // Case 3: Group 1 and Group 2 both subscribed; Group 1 restarts while Group 2 stays alive.
            // Seed a discovered Offer in `driver` so real SD subscriptions and
            // SdSubscriptionGeneration bindings are created through `bridge.reconcile`.
            {
                let mut offer = someipx_wire::sd::Entry::service(
                    someipx_wire::sd::entry_type::OFFER_SERVICE,
                    key.service_id,
                    key.instance_id,
                    key.major,
                    0,
                    60,
                );
                offer.first_count = 1;
                driver
                    .machine_mut()
                    .find(
                        MonoTime::ZERO,
                        key.service_id,
                        key.instance_id,
                        key.major,
                        0,
                        &mut sampler,
                    )
                    .unwrap();
                driver
                    .machine_mut()
                    .apply_message(
                        MonoTime::ZERO,
                        someipx_protocol::sd::DecodedSdMessage::from_packet(
                            someipx_wire::sd::Packet {
                                reboot: true,
                                unicast: true,
                                entries: vec![offer],
                                options: vec![OptionValue::ipv4(
                                    [127, 0, 0, 2],
                                    30541,
                                    false,
                                    false,
                                )],
                            },
                            peer,
                            1,
                            false,
                        ),
                        &mut sampler,
                    )
                    .unwrap();
                while driver.machine_mut().next_event().is_some() {}
            }
            let Reply::Handle { handle: g1_old } = command(
                &state,
                &session,
                &mut rx,
                6,
                Command::Subscribe {
                    service: service.clone(),
                    events: vec![32769],
                },
            ) else {
                panic!()
            };
            let Reply::Handle { handle: _g2_keep } = command(
                &state,
                &session,
                &mut rx,
                7,
                Command::Subscribe {
                    service: service.clone(),
                    events: vec![32770],
                },
            ) else {
                panic!()
            };
            bridge.reconcile(
                domain,
                store.effective(),
                &routes,
                &state,
                Some(&mut driver),
            );
            tokio::task::yield_now().await;
            bridge.reconcile(
                domain,
                store.effective(),
                &routes,
                &state,
                Some(&mut driver),
            );
            let shared_sub_period = current_subscription_period(&state, &key).unwrap();
            // Mark both groups active via SdEvent using their live SD generations.
            let g1_gen = bridge.lanes[0].receivers[&key]
                .ledger
                .group_binding(1)
                .expect("group 1 must have a fresh SD binding after StopSubscribe completes")
                .sd_generation;
            for grp in [1u16, 2u16] {
                let binding = bridge.lanes[0].receivers[&key]
                    .ledger
                    .group_binding(grp)
                    .expect("group must have an active SD binding");
                bridge.event(
                    domain,
                    store.effective(),
                    &state,
                    &mut driver,
                    &SdEvent::Subscription {
                        key: wire(&key),
                        group: grp,
                        generation: binding.sd_generation,
                        attempt: binding.attempt,
                        state: WireState::Active,
                    },
                );
            }
            assert!(
                bridge.lanes[0].receivers[&key]
                    .ledger
                    .active_groups()
                    .contains(&1)
            );
            assert!(
                bridge.lanes[0].receivers[&key]
                    .ledger
                    .active_groups()
                    .contains(&2)
            );

            // Unsubscribe group 1's sole consumer and immediately resubscribe group 1;
            // service_subscription_period stays unchanged because group 2 is still live!
            command(
                &state,
                &session,
                &mut rx,
                8,
                Command::Release { handle: g1_old },
            );
            let Reply::Handle { handle: _g1_new } = command(
                &state,
                &session,
                &mut rx,
                9,
                Command::Subscribe {
                    service: service.clone(),
                    events: vec![32769],
                },
            ) else {
                panic!()
            };
            assert_eq!(
                current_subscription_period(&state, &key),
                Some(shared_sub_period)
            );
            while rx.try_recv().is_ok() {}
            // Late ACK for group 1 before reconcile must be ignored while group 2 remains active!
            bridge.event(
                domain,
                store.effective(),
                &state,
                &mut driver,
                &SdEvent::Subscription {
                    key: wire(&key),
                    group: 1,
                    generation: g1_gen,
                    attempt: someipx_protocol::id::SdSubscriptionAttempt(1),
                    state: WireState::Active,
                },
            );
            assert!(
                rx.try_recv().is_err(),
                "stale ACK for restarted group 1 must not activate new consumer"
            );
            bridge.reconcile(
                domain,
                store.effective(),
                &routes,
                &state,
                Some(&mut driver),
            );
            let receiver = &bridge.lanes[0].receivers[&key];
            assert!(
                !receiver.ledger.active_groups().contains(&1),
                "restarted group 1 must drop old active state"
            );
            assert!(
                receiver.ledger.active_groups().contains(&2),
                "unrelated sibling group 2 must remain active"
            );
        })
        .await;
}
