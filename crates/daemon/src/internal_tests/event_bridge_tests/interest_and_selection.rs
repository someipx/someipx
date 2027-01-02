use super::*;

#[tokio::test(flavor = "current_thread")]
async fn replacement_interest_drops_receivers_and_rejects_old_notification_and_ack_before_reconcile()
 {
    tokio::task::LocalSet::new()
        .run_until(async {
            use someipx_ipc::{Command, Reply};
            let document = someipx_config::ConfigDocument::parse(
                "interest",
                &format!(
                    r#"schema_version=1
[[domains]]
name="interest"
interface="{}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="interest"
service_id=4660
instance_id=1
major=1
udp_port=30521
groups=[1]
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
[[remote_services.fields]]
name="value"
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
            store.attach("interest", vec![document.clone()]).unwrap();
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();
            let (tx, mut rx) = someipx_runtime::runtime_channel(128);
            let session = state
                .attach_configured("interest".into(), tx, &document)
                .unwrap();
            state.set_domain_online(&domain.name, true);
            let Reply::Handle { handle: old } = command(
                &state,
                &session,
                &mut rx,
                1,
                Command::Subscribe {
                    service: service.clone(),
                    events: vec![32769],
                },
            ) else {
                panic!()
            };
            let routes = BTreeMap::from([(key.clone(), Route::from_config(remote).unwrap())]);
            let mut bridge = Bridge::new(ctx.clone());
            // Use a real multicast-addressed driver only to verify SD subscription + ACK rejection.
            let mut driver = DiscoveryDriver::bind(
                "127.0.0.1:0".parse().unwrap(),
                "239.255.48.2:30490".parse().unwrap(),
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
            let receiver = bridge.lanes[0].receivers.get_mut(&key).unwrap();
            let previous = (
                receiver.ledger.interest_period(),
                receiver.ledger.subscription_period(),
            );
            let specs = event_member_specs(&remote.contract);
            let mut init_actions = Vec::new();
            receiver.ledger = ConsumerGroupLedger::new(
                previous.0,
                previous.1,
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
                &BTreeSet::from([HandleId(old)]),
                &mut init_actions,
            );
            receiver.ledger.bind_dynamic_group(
                1,
                g1_dp,
                SdSubscriptionGeneration(1),
                Some(SdSubscriptionAttemptState {
                    attempt: someipx_protocol::id::SdSubscriptionAttempt(1),
                    pre_ack_eligible: true,
                }),
                &mut init_actions,
            );
            receiver.ledger.on_sd_subscription_state(
                &specs,
                1,
                SdSubscriptionGeneration(1),
                someipx_protocol::id::SdSubscriptionAttempt(1),
                WireState::Active,
                &BTreeSet::from([HandleId(old)]),
                &mut init_actions,
            );
            receiver.static_endpoint = Some(receiver.source);
            receiver.notification(
                &key,
                &remote.contract,
                &remote.contract.events[0],
                true,
                None,
                vec![7].into(),
                &state,
                MonoTime::ZERO,
            );
            assert_eq!(receiver.known_fields.len(), 1);
            command(
                &state,
                &session,
                &mut rx,
                2,
                Command::Release { handle: old },
            );
            let Reply::Handle { handle: _ } = command(
                &state,
                &session,
                &mut rx,
                3,
                Command::Subscribe {
                    service: service.clone(),
                    events: vec![32769],
                },
            ) else {
                panic!()
            };
            assert_ne!(current_periods(&state, &key), Some(previous));
            while rx.try_recv().is_ok() {}
            // No reconcile has run: even the immediately arriving old packet or
            // queued ACK cannot activate/deliver to the replacement subscriber.
            let receiver = bridge.lanes[0].receivers.get_mut(&key).unwrap();
            receiver.notification(
                &key,
                &remote.contract,
                &remote.contract.events[0],
                true,
                None,
                vec![8].into(),
                &state,
                MonoTime::ZERO,
            );
            assert_eq!(receiver.known_fields[&32769].1.as_slice(), &[7]);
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
            assert!(rx.try_recv().is_err());
            // Synchronizing wanted readiness onto SdMachine marks the retired interest unready
            // so a late ACK is rejected without a closure validator.
            let mut machine = SdMachine::new(
                "127.0.0.1:30490".parse().unwrap(),
                "239.255.48.2:30490".parse().unwrap(),
                0,
                32,
            )
            .unwrap();
            let mut sampler = someipx_protocol::sd::FixedDelaySampler::min();
            let peer: SocketAddr = "127.0.0.2:30490".parse().unwrap();
            machine
                .find(
                    someipx_protocol::time::MonoTime::ZERO,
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
                    someipx_protocol::time::MonoTime::ZERO,
                    someipx_protocol::sd::DecodedSdMessage::from_packet(
                        someipx_wire::sd::Packet {
                            reboot: true,
                            unicast: true,
                            entries: vec![offer],
                            options: vec![OptionValue::ipv4([127, 0, 0, 2], 30521, false, false)],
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
                    someipx_protocol::time::MonoTime::ZERO,
                    wire(&key),
                    1,
                    0,
                    10,
                    vec![OptionValue::ipv4([127, 0, 0, 1], 30522, false, false)],
                    true,
                    &mut sampler,
                )
                .unwrap();
            if let Some(attempt) = machine
                .prepare_transmit(someipx_protocol::time::MonoTime::ZERO)
                .unwrap()
            {
                machine
                    .complete_transmit(
                        attempt.id,
                        someipx_protocol::sd::TransmitOutcome::Sent,
                        someipx_protocol::time::MonoTime::ZERO,
                    )
                    .unwrap();
            }
            while machine.next_event().is_some() {}
            bridge.subscriptions.insert(
                (key.clone(), 1),
                LiveSubscription {
                    demand_period: state
                        .eventgroup_demand_period(&api(&key), 1)
                        .unwrap_or(EventgroupDemandPeriod(1)),
                    sd_generation: SdSubscriptionGeneration(1),
                    endpoints: vec![OptionValue::ipv4([127, 0, 0, 1], 30522, false, false)],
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
                    someipx_protocol::time::MonoTime::ZERO,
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
            bridge.reconcile(
                domain,
                store.effective(),
                &routes,
                &state,
                Some(&mut driver),
            );
            let receiver = &bridge.lanes[0].receivers[&key];
            assert_ne!(
                (
                    receiver.ledger.interest_period(),
                    receiver.ledger.subscription_period(),
                ),
                previous
            );
            assert!(receiver.known_fields.is_empty());
            assert!(receiver.pending.is_empty());
            assert!(receiver.ledger.active_groups().is_empty());
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn field_cache_is_bounded_replacement_never_keeps_stale_value_and_group_loss_clears_it() {
    tokio::task::LocalSet::new().run_until(async {
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();
            let document = someipx_config::ConfigDocument::parse("cache", &format!(r#"schema_version=1
[[domains]]
name="cache"
interface="{}"
address="127.0.0.1"
"#, if cfg!(target_os = "macos") { "lo0" } else { "lo" })).unwrap();
            let domain = &document.domains[0];
            let interface: someipx_config::ServiceContract = serde_json::from_value(serde_json::json!({
                "domain":"cache","service_id":4660,"instance_id":1,"major":1,
                "events":[{"id":32769,"transport":"udp","groups":[1]},{"id":32770,"transport":"udp","groups":[1]},{"id":32771,"transport":"udp","groups":[2]}],
                "fields":[{"name":"first","notifier":32769},{"name":"second","notifier":32770}]
            })).unwrap();
            let source = "127.0.0.1:30500".parse().unwrap();
            let route = Route { static_subscription: None, interface: interface.clone(), udp: Some(source), tcp: None };
            let udp = secure_events::Receiver::unicast(ctx.clone(), domain, &route, None, Transport::Udp, Rc::new(tokio::sync::Notify::new())).unwrap();
            let mut declaration = document.clone();
            declaration.remote_services.push(someipx_config::ConsumedServiceConfig { address: Some("127.0.0.1".parse().unwrap()), contract: interface.clone(), static_subscription: None });
            let (tx, mut rx) = someipx_runtime::runtime_channel(64);
            let session = state.attach_configured("cache".into(), tx, &declaration).unwrap();
            use someipx_protocol::subscription::{
                STATIC_FIELD_CACHE_BYTES, STATIC_FIELD_CACHE_ENTRY_BYTES,
            };
            state.handle(&session,someipx_ipc::Request {id:1,session:Some(*session),command:someipx_ipc::Command::Use {service:api(&interface.key())}});
            let (seed_tx, mut seed_rx) = someipx_runtime::runtime_channel(64);
            let seed_session = state.attach_configured("cache-seed".into(), seed_tx, &declaration).unwrap();
            let someipx_ipc::Reply::Handle { handle: seed_sub } = command(&state, &seed_session, &mut seed_rx, 100, someipx_ipc::Command::Subscribe { service: api(&interface.key()), events: vec![32769, 32770] }) else { panic!() };
            let (interest_period, sub_period) = current_periods(&state, &interface.key()).unwrap();
            let specs = event_member_specs(&interface);
            let mut ledger = ConsumerGroupLedger::new(interest_period, sub_period, true, someipx_ipc::IPC_QUEUE_BYTES);
            let mut init_actions = Vec::new();
            let g1_dp = state
                .eventgroup_demand_period(&api(&interface.key()), 1)
                .unwrap_or(EventgroupDemandPeriod(1));
            let demand_map = BTreeMap::from([(1, g1_dp)]);
            ledger.sync_groups_and_events(&specs, BTreeSet::from([32769, 32770]), &BTreeSet::from([1]), &demand_map, &BTreeSet::from([HandleId(seed_sub)]), &mut init_actions);
            let att1 = SdSubscriptionAttemptState { attempt: someipx_protocol::id::SdSubscriptionAttempt(1), pre_ack_eligible: true };
            ledger.bind_dynamic_group(1, g1_dp, SdSubscriptionGeneration(1), Some(att1), &mut init_actions);
            ledger.on_sd_subscription_state(&specs, 1, SdSubscriptionGeneration(1), att1.attempt, WireState::Active, &BTreeSet::from([HandleId(seed_sub)]), &mut init_actions);
            let mut receiver = Receiver { ledger, udp, source, static_endpoint: Some(source), known_fields: BTreeMap::new(), pending: BTreeMap::new(), multicast: BTreeMap::new(), last_multicast_group: 0 };
            receiver.notification(&interface.key(), &interface, &interface.events[0], true, None, vec![1; STATIC_FIELD_CACHE_BYTES - STATIC_FIELD_CACHE_ENTRY_BYTES].into(), &state, MonoTime::ZERO);
            assert_eq!(receiver.known_fields.len(), 1);
            receiver.notification(&interface.key(), &interface, &interface.events[1], true, None, vec![2].into(), &state, MonoTime::ZERO);
            assert_eq!(receiver.known_fields.len(), 1);
            // Replacing a known value with one that cannot fit must discard
            // the old value; a late consumer must never see the stale sample.
            receiver.notification(&interface.key(), &interface, &interface.events[0], true, None, vec![3; STATIC_FIELD_CACHE_BYTES].into(), &state, MonoTime::ZERO);
            assert!(receiver.known_fields.is_empty());
            receiver.notification(&interface.key(), &interface, &interface.events[0], true, None, vec![4].into(), &state, MonoTime::ZERO);
            receiver.ledger.deactivate_group(1);
            receiver.retain_current_fields(&interface.key(), &interface, &state);
            assert!(receiver.known_fields.is_empty());
            receiver.notification(&interface.key(), &interface, &interface.events[0], true, None, vec![5].into(), &state, MonoTime::ZERO);
            assert!(receiver.known_fields.is_empty(), "unconfirmed relationship cannot seed a replay");
            let mut reactivate = Vec::new();
            receiver.ledger.sync_groups_and_events(&specs, BTreeSet::from([32769, 32770, 32771]), &BTreeSet::from([1]), &demand_map, &BTreeSet::from([HandleId(seed_sub)]), &mut reactivate);
            receiver.ledger.bind_dynamic_group(1, g1_dp, SdSubscriptionGeneration(1), Some(att1), &mut reactivate);
            receiver.ledger.on_sd_subscription_state(&specs, 1, SdSubscriptionGeneration(1), att1.attempt, WireState::Active, &BTreeSet::from([HandleId(seed_sub)]), &mut reactivate);
            receiver.apply_consumer_actions(&interface.key(), &state, reactivate, None);
            let someipx_ipc::Reply::Handle {handle:subscription} = command(&state, &session,&mut rx,2,someipx_ipc::Command::Subscribe {service:api(&interface.key()),events:vec![32769,32770,32771]}) else {panic!()};
            // Force both fields into uncached state via oversized payloads before projecting the new consumer.
            receiver.notification(&interface.key(), &interface, &interface.events[0], true, None, vec![1; STATIC_FIELD_CACHE_BYTES + 1].into(), &state, MonoTime::ZERO);
            receiver.notification(&interface.key(), &interface, &interface.events[1], true, None, vec![1; STATIC_FIELD_CACHE_BYTES + 1].into(), &state, MonoTime::ZERO);
            while rx.try_recv().is_ok() {}
            receiver.project_consumers(&interface.key(),&interface,&BTreeMap::from([(HandleId(subscription),vec![32769,32770,32771])]),&state);
            let rejected:Vec<_>=std::iter::from_fn(||rx.try_recv().ok()).collect();
            assert!(rejected.iter().any(|message| matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription{state:SubscriptionState::Rejected,..}))));
            // An oversized first Field cannot be retained while the second is
            // missing. Merely seeing both once is not a complete initial set.
            receiver.notification(&interface.key(),&interface,&interface.events[0],true,None,vec![1;STATIC_FIELD_CACHE_BYTES+1].into(),&state, MonoTime::ZERO);
            receiver.notification(&interface.key(),&interface,&interface.events[1],true,None,vec![2].into(),&state, MonoTime::ZERO);
            assert!(receiver.ledger.missing_initials().contains_key(&HandleId(subscription)));
            assert!(rx.try_recv().is_err());
            receiver.notification(&interface.key(),&interface,&interface.events[0],true,None,vec![3].into(),&state, MonoTime::ZERO);
            let messages:Vec<_>=std::iter::from_fn(||rx.try_recv().ok()).collect();
            assert!(messages.iter().any(|message|matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription{state:SubscriptionState::Active,..}))));
            let samples:Vec<_>=messages.iter().filter_map(|message|match message {someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Notification{event,payload,..})=>Some((*event,payload.as_slice())),_=>None}).collect();
            assert_eq!(samples,vec![(32770,&[2][..]),(32769,&[3][..])]);
            state.deliver_network_notification(api(&interface.key()),32771,None,vec![9].into(),None);
            assert!(rx.try_recv().is_err(),"a recovered Field cannot activate another unconfirmed eventgroup");
            // Dynamic recovery follows the actual 8 MiB stream allowance,
            // rather than the optional 2 MiB static replay cache.
            receiver.static_endpoint = None;
            receiver.known_fields.clear();
            let mut dyn_ledger = ConsumerGroupLedger::new(interest_period, sub_period, false, someipx_ipc::IPC_QUEUE_BYTES);
            let mut dyn_actions = Vec::new();
            dyn_ledger.sync_groups_and_events(&specs, BTreeSet::from([32769]), &BTreeSet::from([1]), &demand_map, &BTreeSet::from([HandleId(subscription)]), &mut dyn_actions);
            dyn_ledger.bind_dynamic_group(1, g1_dp, SdSubscriptionGeneration(2), Some(att1), &mut dyn_actions);
            // Simulate pending-buffer overflow so subscription enters missing_initials cleanly.
            let mut overflow_specs = specs.clone();
            for extra in 0u16..32 {
                overflow_specs.push(EventMemberSpec { id: 0x9000 + extra, transport: ProviderTransport::Udp, groups: BTreeSet::from([1]), is_field_notifier: false });
            }
            let mut overflow_events: Vec<u16> = (0u16..32).map(|extra| 0x9000 + extra).collect();
            overflow_events.push(32769);
            let overflow_consumers = BTreeMap::from([(HandleId(subscription), overflow_events)]);
            for extra in 0u16..32 {
                dyn_ledger.on_notification(MonoTime::ZERO, &overflow_specs[specs.len() + extra as usize], 1, &overflow_consumers, &mut dyn_actions);
            }
            dyn_ledger.on_notification(MonoTime::ZERO, &specs[0], 1, &overflow_consumers, &mut dyn_actions);
            dyn_ledger.on_sd_subscription_state(&specs, 1, SdSubscriptionGeneration(2), att1.attempt, WireState::Active, &BTreeSet::from([HandleId(subscription)]), &mut dyn_actions);
            receiver.ledger = dyn_ledger;
            assert!(receiver.ledger.missing_initials().contains_key(&HandleId(subscription)));
            state.network_subscription_status(&api(&interface.key()),&[32769],SubscriptionState::Rejected,Some(&BTreeSet::from([subscription])));
            while rx.try_recv().is_ok() {}
            receiver.notification(&interface.key(),&interface,&interface.events[0],true,None,vec![6;3*1024*1024].into(),&state, MonoTime::ZERO);
            assert!(!receiver.ledger.missing_initials().contains_key(&HandleId(subscription)));
            assert!(std::iter::from_fn(||rx.try_recv().ok()).any(|message|matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Notification{payload,..}) if payload.len()==3*1024*1024)));
            assert!(receiver.known_fields.is_empty(),"recovery-only dynamic samples are released after delivery");
            let mut other_route=route.clone();
            other_route.interface.tcp_port=Some(30502);
            other_route.interface.events[1].transport=Transport::Tcp;
            other_route.tcp=Some("127.0.0.1:30502".parse().unwrap());
            let udp = secure_events::Receiver::unicast(ctx.clone(), domain,&other_route,None,Transport::Tcp,Rc::new(tokio::sync::Notify::new())).unwrap();
            let other_specs = event_member_specs(&other_route.interface);
            let mut other_ledger = ConsumerGroupLedger::new(interest_period, sub_period, false, someipx_ipc::IPC_QUEUE_BYTES);
            let mut other_actions = Vec::new();
            other_ledger.sync_groups_and_events(&other_specs, BTreeSet::from([32770, 32771]), &BTreeSet::from([1]), &demand_map, &BTreeSet::from([HandleId(subscription)]), &mut other_actions);
            other_ledger.bind_dynamic_group(1, g1_dp, SdSubscriptionGeneration(2), Some(att1), &mut other_actions);
            other_ledger.on_sd_subscription_state(&other_specs, 1, SdSubscriptionGeneration(2), att1.attempt, WireState::Active, &BTreeSet::from([HandleId(subscription)]), &mut other_actions);
            other_ledger.record_cache_field(32770, 1, &mut other_actions);
            let other = Receiver { ledger: other_ledger, udp, source, static_endpoint: None, known_fields: BTreeMap::from([(32770, (None, vec![8].into()))]), pending: BTreeMap::new(), multicast: BTreeMap::new(), last_multicast_group: 0 };

            // Put UDP lane receiver into missing_initials for both 32769 and 32770.
            let mut udp_ledger = ConsumerGroupLedger::new(interest_period, sub_period, false, someipx_ipc::IPC_QUEUE_BYTES);
            let mut udp_actions = Vec::new();
            udp_ledger.sync_groups_and_events(&specs, BTreeSet::from([32769]), &BTreeSet::from([1]), &demand_map, &BTreeSet::from([HandleId(subscription)]), &mut udp_actions);
            udp_ledger.bind_dynamic_group(1, g1_dp, SdSubscriptionGeneration(2), Some(att1), &mut udp_actions);
            let mut udp_overflow_events: Vec<u16> = (0u16..32).map(|extra| 0x9000 + extra).collect();
            udp_overflow_events.extend([32769, 32770]);
            let udp_overflow_consumers = BTreeMap::from([(HandleId(subscription), udp_overflow_events)]);
            for extra in 0u16..32 {
                udp_ledger.on_notification(MonoTime::ZERO, &overflow_specs[specs.len() + extra as usize], 1, &udp_overflow_consumers, &mut udp_actions);
            }
            udp_ledger.on_notification(MonoTime::ZERO, &specs[0], 1, &udp_overflow_consumers, &mut udp_actions);
            udp_ledger.on_sd_subscription_state(&specs, 1, SdSubscriptionGeneration(2), att1.attempt, WireState::Active, &BTreeSet::from([HandleId(subscription)]), &mut udp_actions);
            receiver.ledger = udp_ledger;
            state.network_subscription_status(&api(&interface.key()),&[32769,32770,32771],SubscriptionState::Rejected,Some(&BTreeSet::from([subscription])));
            while rx.try_recv().is_ok() {}
            let mut bridge=Bridge::new(ctx.clone());
            bridge.lanes[0].receivers.insert(interface.key(),receiver);
            bridge.lanes[1].receivers.insert(interface.key(),other);
            bridge.project_other_initial_failures(1);
            let mut mixed=interface.clone(); mixed.events[2].groups=vec![1];
            bridge.lanes[1].receivers.get_mut(&interface.key()).unwrap().project_consumers(&interface.key(),&mixed,&BTreeMap::from([(HandleId(subscription),vec![32769,32770,32771])]),&state);
            bridge.restore_shared_initials(&state);
            assert!(rx.try_recv().is_err(),"ordinary Events in another transport cannot mask a missing Field initial");
            bridge.lanes[0].receivers.get_mut(&interface.key()).unwrap().notification(&interface.key(),&interface,&interface.events[0],true,None,vec![7].into(),&state, MonoTime::ZERO);
            assert!(rx.try_recv().is_err(),"one transport cannot complete a multi-transport Field initial set");
            bridge.restore_shared_initials(&state);
            let messages:Vec<_>=std::iter::from_fn(||rx.try_recv().ok()).collect();
            let values:Vec<_>=messages.iter().filter_map(|message|match message{someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Notification{event,payload,..})=>Some((*event,payload.as_slice())),_=>None}).collect();
            assert_eq!(values,vec![(32769,&[7][..]),(32770,&[8][..])]);
            assert!(messages.iter().any(|message|matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription{state:SubscriptionState::Active,..}))));
            bridge.restore_shared_initials(&state);
            assert!(rx.try_recv().is_err(),"shared recovery dispatches the initial set only once");


        }).await;
}
#[tokio::test(flavor = "current_thread")]
async fn receiver_capacity_rejects_only_the_new_interest_and_recovers_after_release() {
    tokio::task::LocalSet::new().run_until(async {
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();
            let endpoints: Vec<_> = (0..=EVENT_RECEIVERS).map(|_|std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).collect();
            let mut document = someipx_config::ConfigDocument::parse("receiver-capacity", &format!("schema_version=1\n[[domains]]\nname='receiver-capacity'\ninterface='{}'\naddress='127.0.0.1'\n",if cfg!(target_os="macos") {"lo0"} else {"lo"})).unwrap();
            for (index,endpoint) in endpoints.iter().enumerate() {
                let remote: someipx_config::ConsumedServiceConfig = serde_json::from_value(serde_json::json!({
                    "address":"127.0.0.1","domain":"receiver-capacity","service_id":50000+index,"instance_id":1,"major":1,
                    "udp_port":30500,"groups":[1],"events":[{"id":32769,"transport":"udp","groups":[1]}],
                    "static_subscription":{"groups":[1],"local_endpoint":SocketAddr::new("239.255.48.1".parse().unwrap(),endpoint.local_addr().unwrap().port())}
                })).unwrap();
                document.remote_services.push(remote);
            }
            drop(endpoints);
            let mut store = someipx_config::ConfigStore::new(); store.attach("receiver-capacity",vec![document.clone()]).unwrap();
            let effective = store.effective().clone();
            state.sync_effective_event_groups(&effective).unwrap();
            ctx.endpoints().prepare(&effective).unwrap();

            let domain = &effective.domains["receiver-capacity"];
            let routes: BTreeMap<_,_> = effective.remote_services.iter().map(|(key,remote)|(key.clone(),Route::from_config(remote).unwrap())).collect();
            let (tx,mut rx) = someipx_runtime::runtime_channel(1024);
            let owner=state.attach("capacity".into(),tx).unwrap();
            let mut handles=Vec::new();
            for (index,key) in routes.keys().enumerate() {
                let someipx_ipc::Reply::Handle{handle}=command(&state, &owner,&mut rx,1+index as u64,someipx_ipc::Command::Subscribe{service:api(key),events:vec![32769]}) else {panic!()};
                handles.push(handle);
            }
            let mut bridge=Bridge::new(ctx.clone());
            bridge.reconcile(domain,&effective,&routes,&state,None);
            assert_eq!(bridge.lanes[0].receivers.len(),EVENT_RECEIVERS);
            let rejected: Vec<_> = std::iter::from_fn(||rx.try_recv().ok()).filter_map(|message|match message {
                someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription{handle,state:SubscriptionState::Rejected})=>Some(handle),_=>None}).collect();
            assert_eq!(rejected,vec![handles[EVENT_RECEIVERS]]);
            command(&state, &owner,&mut rx,200,someipx_ipc::Command::Release{handle:handles[0]});
            tokio::time::timeout(std::time::Duration::from_secs(5),async {
                let mut retry = tokio::time::interval(std::time::Duration::from_millis(10));
                loop {
                    bridge.reconcile(domain,&effective,&routes,&state,None);
                    if bridge.lanes[0].receivers.len()==EVENT_RECEIVERS && bridge.lanes[0].receivers.contains_key(routes.keys().last().unwrap()) {break;}
                    retry.tick().await;
                }
            }).await.unwrap_or_else(|error|panic!("{error}; receivers={}; local_errors={:?}; snapshot={}",bridge.lanes[0].receivers.len(),bridge.lanes[0].receivers.values().filter_map(|receiver|receiver.udp.local_addr().err()).take(5).collect::<Vec<_>>(),state.connections().snapshot()));
            tokio::time::timeout(std::time::Duration::from_secs(2),async {
                while bridge.lanes[0].receivers[routes.keys().last().unwrap()].udp.local_addr().is_err() {tokio::task::yield_now().await;}
            }).await.unwrap();
            assert_eq!(bridge.lanes[0].receivers.len(),EVENT_RECEIVERS);
            assert!(bridge.lanes[0].receivers.contains_key(routes.keys().last().unwrap()));
            assert!(!bridge.lanes[0].receivers.contains_key(routes.keys().next().unwrap()));
            assert!(std::iter::from_fn(||rx.try_recv().ok()).any(|message|matches!(message,
                someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription{handle,state:SubscriptionState::Active}) if handle==handles[EVENT_RECEIVERS])));
            state.disconnect(&owner);
            bridge.reconcile(domain,&effective,&routes,&state,None);
            assert!(bridge.lanes[0].receivers.is_empty());
            assert!(bridge.lanes[0].reconnect_after.is_empty());
            ctx.endpoints().prepare(&someipx_config::EffectiveConfig::default()).unwrap();

        }).await;
}

#[tokio::test(flavor = "current_thread")]
async fn exhausted_client_prefix_rejects_a_new_notification_interest() {
    tokio::task::LocalSet::new().run_until(async {
            let state=std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx=WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();
            let text=format!("schema_version=1\n[[domains]]\nname='prefix-exhaustion'\ninterface='{}'\naddress='127.0.0.1'\nclient_id_prefix={{value=27428,bits=15}}\n[[remote_services]]\naddress='127.0.0.1'\ndomain='prefix-exhaustion'\nservice_id=61003\ninstance_id=1\nmajor=1\nudp_port=30503\ngroups=[1]\n[[remote_services.events]]\nid=32769\ntransport='udp'\ngroups=[1]\n",if cfg!(target_os="macos") {"lo0"} else {"lo"});
            let document=someipx_config::ConfigDocument::parse("prefix-exhaustion",&text).unwrap();
            let domain=&document.domains[0];
            let remote=&document.remote_services[0];
            let mut held=Vec::new();
            for service_id in [61001,61002] {
                let mut interface=remote.contract.clone();interface.service_id=service_id;
                let route=Route { static_subscription: None,interface,udp:Some(SocketAddr::from(([127,0,0,1],service_id-30000))),tcp:None};
                held.push(crate::outbound::Notifications::connect(ctx.clone(),domain,&route,None,Transport::Udp,Rc::new(tokio::sync::Notify::new())).unwrap());
            }
            let mut store=someipx_config::ConfigStore::new();store.attach("client",vec![document.clone()]).unwrap();
            let(tx,mut rx)=someipx_runtime::runtime_channel(32);
            let session=state.attach_configured("client".into(),tx,&document).unwrap();
            let declaration=someipx_config::ConfigDocument {schema_version:1,logging:None,runtime:None,domains:document.domains.clone(),services:vec![remote.contract.clone().into()],remote_services:vec![],security_profiles:vec![],source:"proxy".into()};
            let(tx,_proxy_rx)=someipx_runtime::runtime_channel(32);
            let service=api(&remote.contract.key());
            state.handle(&session,someipx_ipc::Request {id:1,session:Some(*session),command:someipx_ipc::Command::Use {service:service.clone()}});
            let period=current_interest_period(&state,&remote.contract.key()).unwrap().raw();
            let proxy=state.attach_remote_proxy("proxy".into(),tx,&declaration,period).unwrap();
            state.set_domain_online(&domain.name,true);
            state.discovery_status(service.clone(),true);
            for (owner,id,command) in [(&proxy,1,someipx_ipc::Command::Provide {service:service.clone()}),(&session,1,someipx_ipc::Command::Use {service:service.clone()}),(&session,2,someipx_ipc::Command::Subscribe {service:service.clone(),events:vec![32769]})] {
                state.handle(owner,someipx_ipc::Request {id,session:Some(**owner),command});
            }
            let routes=BTreeMap::from([(remote.contract.key(),Route::from_config(remote).unwrap())]);
            let mut bridge=Bridge::new(ctx.clone());
            bridge.reconcile(domain,store.effective(),&routes,&state,None);
            let mut rejected=false;
            while let Ok(message)=rx.try_recv() {
                rejected |= matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription {state:SubscriptionState::Rejected,..}));
            }
            assert!(rejected,"namespace exhaustion must explicitly reject the subscription");
            assert!(crate::outbound::Notifications::connect(ctx.clone(),domain,&Route::from_config(remote).unwrap(),None,Transport::Udp,Rc::new(tokio::sync::Notify::new())).is_err());
            drop(held);
        }).await;
}
#[test]
fn ack_multicast_requires_real_plain_udp() {
    use someipx_protocol::sd::{
        DecodedSdMessage, FixedDelaySampler, SubscriptionRejection, TransmitOutcome,
    };
    use someipx_protocol::time::MonoTime;
    use someipx_wire::sd::{Entry, Packet, entry_type};

    let run = |allow_multicast: bool, ack_options: Vec<OptionValue>| -> WireState {
        let mut machine = SdMachine::new(
            "127.0.0.1:30490".parse().unwrap(),
            "239.255.42.90:30490".parse().unwrap(),
            0,
            16,
        )
        .unwrap();
        let mut sampler = FixedDelaySampler::min();
        let peer: SocketAddr = "127.0.0.2:30490".parse().unwrap();
        let svc = WireService {
            service: 0x1234,
            instance: 1,
            major: 1,
        };
        machine
            .find(
                MonoTime::ZERO,
                svc.service,
                svc.instance,
                svc.major,
                0,
                &mut sampler,
            )
            .unwrap();
        let mut offer = Entry::service(
            entry_type::OFFER_SERVICE,
            svc.service,
            svc.instance,
            svc.major,
            0,
            10,
        );
        offer.first_count = 1;
        machine
            .apply_message(
                MonoTime::ZERO,
                DecodedSdMessage::from_packet(
                    Packet {
                        reboot: true,
                        unicast: true,
                        entries: vec![offer],
                        options: vec![OptionValue::ipv4([127, 0, 0, 2], 30500, false, false)],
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
                svc,
                1,
                0,
                10,
                vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
                allow_multicast,
                &mut sampler,
            )
            .unwrap();
        if let Some(attempt) = machine.prepare_transmit(MonoTime::ZERO).unwrap() {
            machine
                .complete_transmit(attempt.id, TransmitOutcome::Sent, MonoTime::ZERO)
                .unwrap();
        }
        while machine.next_event().is_some() {}
        let mut ack = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP_ACK,
            svc.service,
            svc.instance,
            svc.major,
            1,
            0,
            10,
        )
        .unwrap();
        ack.first_count = ack_options.len() as u8;
        machine
            .apply_message(
                MonoTime::ZERO,
                DecodedSdMessage::from_packet(
                    Packet {
                        reboot: true,
                        unicast: true,
                        entries: vec![ack],
                        options: ack_options,
                    },
                    peer,
                    2,
                    false,
                ),
                &mut sampler,
            )
            .unwrap();
        std::iter::from_fn(|| machine.next_event())
            .find_map(|ev| match ev {
                SdEvent::Subscription { state, .. } => Some(state),
                _ => None,
            })
            .unwrap()
    };

    let multicast = vec![OptionValue::ipv4([239, 255, 42, 1], 30500, false, true)];
    // TLS/DTLS cannot become a multicast subscriber merely because DTLS
    // uses an underlying UDP endpoint. Their ordinary unicast ACK is valid.
    assert_eq!(run(false, vec![]), WireState::Active);
    assert_eq!(
        run(false, multicast.clone()),
        WireState::Rejected(SubscriptionRejection::InvalidAck)
    );
    // A mixed UDP+TCP/TLS group can multicast its plain UDP events while
    // retaining its established stream association for stream events.
    assert_eq!(run(true, vec![]), WireState::Active);
    assert_eq!(run(true, multicast), WireState::Active);
    let changed = vec![OptionValue::ipv4([239, 255, 42, 2], 30501, false, true)];
    assert_eq!(run(true, changed), WireState::Active);
}
#[test]
fn selecting_one_transport_preserves_all_endpoints_of_the_shared_group() {
    let members = [
        someipx_config::Event {
            e2e: None,
            id: 0x8001,
            groups: vec![1],
            transport: Transport::Udp,
            tp_separation_time_us: None,
        },
        someipx_config::Event {
            e2e: None,
            id: 0x8002,
            groups: vec![1],
            transport: Transport::Tcp,
            tp_separation_time_us: None,
        },
        someipx_config::Event {
            e2e: None,
            id: 0x8003,
            groups: vec![2],
            transport: Transport::Udp,
            tp_separation_time_us: None,
        },
    ];
    // Releasing the UDP event consumer must not release its endpoint:
    // the remaining TCP consumer still holds the same network eventgroup.
    let specs: Vec<EventMemberSpec> = members
        .iter()
        .map(|e| EventMemberSpec {
            id: e.id,
            transport: proto_transport(&e.transport),
            groups: e.groups.iter().copied().collect(),
            is_field_notifier: false,
        })
        .collect();
    for transport in [Transport::Udp, Transport::Tcp] {
        let (supported, groups) = select_transport_events(
            &specs,
            &BTreeSet::from([0x8002]),
            proto_transport(&transport),
        );
        assert_eq!(groups, BTreeSet::from([1]));
        assert_eq!(
            supported,
            BTreeSet::from([if transport == Transport::Udp {
                0x8001
            } else {
                0x8002
            }])
        );
        assert!(
            select_transport_events(&specs, &BTreeSet::new(), proto_transport(&transport))
                .0
                .is_empty()
        );
    }
}
#[test]
fn overlapping_events_do_not_expand_network_groups() {
    let event = |id, groups: Vec<u16>| EventMemberSpec {
        id,
        groups: groups.into_iter().collect(),
        transport: ProviderTransport::Udp,
        is_field_notifier: false,
    };
    let specs = vec![
        event(0x8001, vec![1]),
        event(0x8002, vec![1, 2]),
        event(0x8003, vec![2]),
    ];
    let (supported, groups) =
        select_transport_events(&specs, &BTreeSet::from([0x8001]), ProviderTransport::Udp);
    assert_eq!(groups, BTreeSet::from([1]));
    assert_eq!(supported, BTreeSet::from([0x8001, 0x8002]));
    let (_, groups) =
        select_transport_events(&specs, &BTreeSet::from([0x8002]), ProviderTransport::Udp);
    assert_eq!(groups, BTreeSet::from([1, 2]));
}
