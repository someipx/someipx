use super::*;
fn command(
    state: &std::sync::Arc<someipx_runtime::Runtime>,
    session: &someipx_runtime::SessionHandle,
    rx: &mut someipx_runtime::RuntimeReceiver,
    id: u64,
    command: someipx_ipc::Command,
) -> someipx_ipc::Reply {
    state.handle(
        session,
        someipx_ipc::Request {
            id,
            session: Some(**session),
            command,
        },
    );
    loop {
        match rx.try_recv().unwrap() {
            someipx_ipc::ServerMessage::Result { id: actual, result } if actual == id => {
                return result.unwrap();
            }
            _ => {}
        }
    }
}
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

#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_eventgroup_association_loss_cancels_queued_sibling_notifications_before_sd_poll()
 {
    use someipx_protocol::id::{AssociationGeneration, AssociationKey, ProviderTransport};
    use someipx_protocol::sd::{OfferConfig, OfferTiming, OfferedGroupSpec};
    use someipx_wire::protocol::message_type;
    use someipx_wire::sd::{Entry, Packet, entry_type};
    use std::collections::BTreeSet;
    use std::net::UdpSocket;
    use std::time::Duration;

    tokio::task::LocalSet::new()
        .run_until(async {
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();

            let iface = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
            let text = format!(
                "schema_version = 1\n\
                 [[domains]]\n\
                 name = 'mixed-eg'\n\
                 interface = '{iface}'\n\
                 address = '127.0.0.1'\n\
                 [domains.discovery]\n\
                 target = '239.255.42.99:30490'\n\
                 local_port = 30490\n\
                 [[services]]\n\
                 domain = 'mixed-eg'\n\
                 service_id = 0x1234\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30510\n\
                 tcp_port = 30511\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n"
            );
            let document = someipx_config::ConfigDocument::parse("mixed-eg", &text).unwrap();
            let domain = document.domains[0].clone();
            let mut store = someipx_config::ConfigStore::new();
            store.attach("provider", vec![document.clone()]).unwrap();
            let effective = store.effective().clone();
            let svc_key = document.services[0].contract.key();
            let provided_cfg = effective.services[&svc_key].clone();
            let api_key = api(&svc_key);
            let wire_key = wire(&svc_key);

            // Real provider/consumer UDP and TCP sockets + GatewayRegistry entries.
            let udp_rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            udp_rx_sock
                .set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            let udp_target = udp_rx_sock.local_addr().unwrap();

            let tcp_peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
            let (udp_writer, mut udp_queue) = crate::async_gateway::Writer::channel_for_test();
            let (tcp_writer, mut tcp_queue) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                SocketAddr::from(([127, 0, 0, 1], 30510)),
                &Transport::Udp,
                &udp_writer,
                1,
            );
            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer,
                10,
            );

            // Real DiscoveryDriver with mixed-transport Eventgroup [Udp, Tcp] spec.
            let sd_peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sd_peer_sock
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut driver = DiscoveryDriver::bind(
                "127.0.0.1:0".parse().unwrap(),
                "239.255.42.99:30490".parse().unwrap(),
                16,
            )
            .unwrap();
            driver.set_offered_group_specs(
                wire_key,
                BTreeMap::from([(
                    1,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: false,
                    },
                )]),
            );
            driver
                .provide(
                    wire_key,
                    0,
                    10,
                    vec![
                        OptionValue::ipv4([127, 0, 0, 1], 30510, false, false),
                        OptionValue::ipv4([127, 0, 0, 1], 30511, true, false),
                    ],
                    vec![1],
                    OfferConfig {
                        schedule: OfferTiming {
                            initial_ms: 60_000,
                            repetition_base_ms: 100,
                            repetitions: 0,
                            cyclic_ms: 10_000,
                        },
                        response_min_ms: 0,
                        response_max_ms: 0,
                    },
                )
                .unwrap();
            driver.set_service_udp_ready(wire_key, true);
            driver.sync_provider_associations(
                ctx.gateway().active_associations_for_domain(&domain.name),
            );
            assert_eq!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .get(&AssociationKey {
                        service: wire_key,
                        peer: tcp_peer,
                        transport: ProviderTransport::Tcp,
                    }),
                Some(&AssociationGeneration(10))
            );

            // Peer subscribes to mixed Eventgroup 1 with both UDP and TCP endpoints.
            let mut sub_entry = Entry::eventgroup(
                entry_type::SUBSCRIBE_EVENTGROUP,
                0x1234,
                1,
                1,
                1,
                0,
                10,
            )
            .unwrap();
            sub_entry.first_count = 2;
            let sub_pkt = Packet {
                reboot: true,
                unicast: true,
                entries: vec![sub_entry],
                options: vec![
                    OptionValue::ipv4([127, 0, 0, 1], udp_target.port(), false, false),
                    OptionValue::ipv4([127, 0, 0, 1], tcp_peer.port(), true, false),
                ],
            };
            sd_peer_sock
                .send_to(
                    &sub_pkt.encode(1).unwrap().encode().unwrap(),
                    driver.local_addr(),
                )
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let mut ack_buf = [0u8; 1500];
            let (ack_len, _) = sd_peer_sock.recv_from(&mut ack_buf).unwrap();
            let ack_msg =
                someipx_wire::Message::decode(&ack_buf[..ack_len], 1500, Default::default())
                    .unwrap();
            let ack_pkt = Packet::decode(&ack_msg, 16, 16).unwrap();
            assert_eq!(ack_pkt.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
            assert_eq!(ack_pkt.entries[0].ttl, 10);

            // Capture participant failure via exact production helper used by both
            // queued events and Field initial values.
            let subs = driver.subscribers(wire_key, 1);
            assert_eq!(subs.len(), 1);
            let reg = subs[0].0;
            let failure = notification_failure(ctx.gateway(), &domain.name, &api_key, reg, &driver)
                .expect("live mixed-transport registration must produce failure handle");
            assert!((failure.valid)());

            // 1. Enqueue a UDP notification while the mixed-transport subscription is live.
            let (prov_tx, mut prov_rx) = someipx_runtime::runtime_channel(32);
            let prov_session = state
                .attach_configured("mixed-provider".into(), prov_tx, &document)
                .unwrap();
            state.set_domain_online(&domain.name, true);
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 1,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::RegisterEvent {
                        service: api_key.clone(),
                        event: 0x8001,
                    },
                },
            );
            let event_handle = match prov_rx.try_recv().unwrap() {
                someipx_ipc::ServerMessage::Result {
                    result: Ok(someipx_ipc::Reply::Handle { handle }),
                    ..
                } => handle,
                other => panic!("expected event handle result, got {other:?}"),
            };
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 2,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::RegisterEvent {
                        service: api_key.clone(),
                        event: 0x8002,
                    },
                },
            );
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 3,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::Provide {
                        service: api_key.clone(),
                    },
                },
            );
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 4,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::Publish {
                        handle: event_handle,
                        payload: someipx_ipc::Payload::from(vec![0xAA; 16]),
                        wire_prefix: None,
                    },
                },
            );
            let pubs = state.take_network_publications(&domain.name, 8, usize::MAX)
                .0;
            let validity = pubs
                .into_iter()
                .next()
                .expect("published event must emit NetworkPublication")
                .validity;
            let udp_msg = someipx_wire::Message {
                service_id: 0x1234,
                method_id: 0x8001,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: 0,
                payload: bytes::Bytes::from(vec![0xAA; 16]),
            };
            ctx.gateway()
                .send_udp_notification(
                    &api_key,
                    &udp_msg,
                    false,
                    &[NotificationTarget {
                        address: udp_target,
                        failures: vec![failure.clone()],
                    }],
                    &validity,
                )
                .unwrap();
            let queued_udp = udp_queue.try_recv().expect("UDP notification queued");
            assert!(queued_udp.scope_valid_for_test());

            // 2. TCP association drops synchronously (AssociationGuard clears writer.active)
            // BEFORE DiscoveryDriver polls or calls sync_provider_associations!
            tcp_writer.mark_inactive_for_test();
            // Even if a replacement TCP connection at the same peer address registers
            // with a new generation (11), the already-queued UDP notification MUST see
            // invalidation immediately and NEVER transmit!
            let (replacement_tcp, mut replacement_queue) =
                crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                tcp_peer,
                &Transport::Tcp,
                &replacement_tcp,
                11,
            );
            assert!(
                !queued_udp.scope_valid_for_test(),
                "queued UDP notification must become invalid immediately on sibling TCP association loss before SD poll"
            );
            assert!(
                !(failure.valid)(),
                "cached target validity must immediately report false on sibling TCP association loss"
            );
            assert!(
                notification_failure(ctx.gateway(), &domain.name, &api_key, reg, &driver).is_none(),
                "new target resolution must reject generation-mismatched replacement TCP association before SD poll"
            );

            // 3. Reverse direction: fresh subscription on generation 11, queue a TCP
            // notification, then drop UDP readiness BEFORE SD poll -> queued TCP
            // notification must immediately become invalid!
            driver.sync_provider_associations(
                ctx.gateway().active_associations_for_domain(&domain.name),
            );
            sd_peer_sock
                .send_to(
                    &sub_pkt.encode(2).unwrap().encode().unwrap(),
                    driver.local_addr(),
                )
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();
            let subs2 = driver.subscribers(wire_key, 1);
            assert_eq!(subs2.len(), 1);
            let reg2 = subs2[0].0;
            let failure2 =
                notification_failure(ctx.gateway(), &domain.name, &api_key, reg2, &driver)
                    .expect("replacement generation 11 registration must resolve");
            let tcp_msg = someipx_wire::Message {
                service_id: 0x1234,
                method_id: 0x8002,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: 0,
                payload: bytes::Bytes::from(vec![0xBB; 16]),
            };
            ctx.gateway()
                .send_tcp_notification(
                    &api_key,
                    &tcp_msg,
                    false,
                    &[NotificationTarget {
                        address: tcp_peer,
                        failures: vec![failure2.clone()],
                    }],
                    &validity,
                )
                .unwrap();
            let queued_tcp = tcp_queue
                .try_recv()
                .or_else(|_| replacement_queue.try_recv())
                .expect("TCP notification queued on active generation 11 writer");
            assert!(queued_tcp.scope_valid_for_test());

            // Drop UDP endpoint readiness before SD poll -> queued TCP notification immediately invalid!
            udp_writer.mark_inactive_for_test();
            assert!(
                !queued_tcp.scope_valid_for_test(),
                "queued TCP notification must become invalid immediately on sibling UDP endpoint loss before SD poll"
            );
            assert!(!(failure2.valid)());
        })
        .await;
}

async fn run_mixed_transport_tcp_replacement_order(retire_first: bool) {
    use someipx_protocol::id::ProviderTransport;
    use someipx_protocol::sd::{OfferConfig, OfferTiming, OfferedGroupSpec};
    use someipx_wire::protocol::message_type;
    use someipx_wire::sd::{Entry, Packet, entry_type};
    use std::collections::BTreeSet;
    use std::net::UdpSocket;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
    let ctx = WorkerContext::for_test(state.clone());
    ctx.host().sample_interfaces().unwrap();

    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let text = format!(
        "schema_version = 1\n\
         [[domains]]\n\
         name = 'mixed-order'\n\
         interface = '{iface}'\n\
         address = '127.0.0.1'\n\
         [domains.discovery]\n\
         target = '239.255.42.99:30490'\n\
         local_port = 30490\n\
         [[services]]\n\
         domain = 'mixed-order'\n\
         service_id = 0x1234\n\
         instance_id = 1\n\
         major = 1\n\
         minor = 0\n\
         ttl_seconds = 10\n\
         udp_port = 30510\n\
         tcp_port = 30511\n\
         groups = [1]\n\
         [[services.events]]\n\
         id = 0x8001\n\
         transport = 'udp'\n\
         groups = [1]\n\
         [[services.events]]\n\
         id = 0x8002\n\
         transport = 'tcp'\n\
         groups = [1]\n"
    );
    let document = someipx_config::ConfigDocument::parse("mixed-order", &text).unwrap();
    let domain = document.domains[0].clone();
    let mut store = someipx_config::ConfigStore::new();
    store.attach("provider", vec![document.clone()]).unwrap();
    let effective = store.effective().clone();
    let svc_key = document.services[0].contract.key();
    let provided_cfg = effective.services[&svc_key].clone();
    let api_key = api(&svc_key);
    let wire_key = wire(&svc_key);

    let udp_rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_rx_sock
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    let udp_target = udp_rx_sock.local_addr().unwrap();

    let tcp_peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
    let (udp_writer, mut udp_queue) = crate::async_gateway::Writer::channel_for_test();
    let (tcp_writer_10, _tcp_queue_10) = crate::async_gateway::Writer::channel_for_test();
    ctx.gateway().register_for_test(
        std::slice::from_ref(&provided_cfg),
        SocketAddr::from(([127, 0, 0, 1], 30510)),
        &Transport::Udp,
        &udp_writer,
        1,
    );
    ctx.gateway().register_for_test(
        std::slice::from_ref(&provided_cfg),
        tcp_peer,
        &Transport::Tcp,
        &tcp_writer_10,
        10,
    );

    let sd_peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sd_peer_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut driver = DiscoveryDriver::bind(
        "127.0.0.1:0".parse().unwrap(),
        "239.255.42.99:30490".parse().unwrap(),
        16,
    )
    .unwrap();
    driver.set_offered_group_specs(
        wire_key,
        BTreeMap::from([(
            1,
            OfferedGroupSpec {
                transports: BTreeSet::from([ProviderTransport::Udp, ProviderTransport::Tcp]),
                has_udp_field: false,
            },
        )]),
    );
    driver
        .provide(
            wire_key,
            0,
            10,
            vec![
                OptionValue::ipv4([127, 0, 0, 1], 30510, false, false),
                OptionValue::ipv4([127, 0, 0, 1], 30511, true, false),
            ],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 60_000,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 10_000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    driver.set_service_udp_ready(wire_key, true);
    driver.sync_provider_associations(ctx.gateway().active_associations_for_domain(&domain.name));

    let mut sub_entry =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 0, 10).unwrap();
    sub_entry.first_count = 2;
    let sub_pkt = Packet {
        reboot: true,
        unicast: true,
        entries: vec![sub_entry],
        options: vec![
            OptionValue::ipv4([127, 0, 0, 1], udp_target.port(), false, false),
            OptionValue::ipv4([127, 0, 0, 1], tcp_peer.port(), true, false),
        ],
    };
    sd_peer_sock
        .send_to(
            &sub_pkt.encode(1).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_millis(500)).unwrap();
    let mut ack_buf = [0u8; 1500];
    let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

    let (prov_tx, mut prov_rx) = someipx_runtime::runtime_channel(32);
    let prov_session = state
        .attach_configured("mixed-order-provider".into(), prov_tx, &document)
        .unwrap();
    state.set_domain_online(&domain.name, true);
    state.handle(
        &prov_session,
        someipx_ipc::Request {
            id: 1,
            session: Some(*prov_session),
            command: someipx_ipc::Command::RegisterEvent {
                service: api_key.clone(),
                event: 0x8001,
            },
        },
    );
    let event_handle = match prov_rx.try_recv().unwrap() {
        someipx_ipc::ServerMessage::Result {
            result: Ok(someipx_ipc::Reply::Handle { handle }),
            ..
        } => handle,
        other => panic!("expected event handle result, got {other:?}"),
    };
    state.handle(
        &prov_session,
        someipx_ipc::Request {
            id: 2,
            session: Some(*prov_session),
            command: someipx_ipc::Command::RegisterEvent {
                service: api_key.clone(),
                event: 0x8002,
            },
        },
    );
    state.handle(
        &prov_session,
        someipx_ipc::Request {
            id: 3,
            session: Some(*prov_session),
            command: someipx_ipc::Command::Provide {
                service: api_key.clone(),
            },
        },
    );
    state.handle(
        &prov_session,
        someipx_ipc::Request {
            id: 4,
            session: Some(*prov_session),
            command: someipx_ipc::Command::Publish {
                handle: event_handle,
                payload: someipx_ipc::Payload::from(vec![0xAA; 16]),
                wire_prefix: None,
            },
        },
    );
    let validity = state
        .take_network_publications(&domain.name, 8, usize::MAX)
        .0
        .into_iter()
        .next()
        .unwrap()
        .validity;

    let reg10 = driver.subscribers(wire_key, 1)[0].0;
    let failure10 = notification_failure(ctx.gateway(), &domain.name, &api_key, reg10, &driver)
        .expect("live gen-10 registration must resolve");
    let stale_udp_msg = someipx_wire::Message {
        service_id: 0x1234,
        method_id: 0x8001,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: 0,
        payload: bytes::Bytes::from(vec![0xAA; 16]),
    };
    ctx.gateway()
        .send_udp_notification(
            &api_key,
            &stale_udp_msg,
            false,
            &[NotificationTarget {
                address: udp_target,
                failures: vec![failure10.clone()],
            }],
            &validity,
        )
        .unwrap();
    let queued_udp = udp_queue.try_recv().expect("UDP notification queued");
    assert!(queued_udp.scope_valid_for_test());

    if retire_first {
        tcp_writer_10.mark_inactive_for_test();
    }
    let (tcp_writer_11, mut tcp_queue_11) = crate::async_gateway::Writer::channel_for_test();
    ctx.gateway().register_for_test(
        std::slice::from_ref(&provided_cfg),
        tcp_peer,
        &Transport::Tcp,
        &tcp_writer_11,
        11,
    );
    assert!(
        notification_failure(ctx.gateway(), &domain.name, &api_key, reg10, &driver).is_none(),
        "new lookups must reject superseded gen-10 registration (retire_first={retire_first})"
    );
    assert!(
        !queued_udp.scope_valid_for_test(),
        "queued UDP job must be invalid immediately before SD sync (retire_first={retire_first})"
    );
    assert!(
        !(failure10.valid)(),
        "cached failure handle must be invalid immediately before SD sync (retire_first={retire_first})"
    );

    crate::async_gateway::flush_datagram_job_for_test(queued_udp)
        .await
        .unwrap();
    let mut recv_buf = [0u8; 128];
    let recv = udp_rx_sock.recv_from(&mut recv_buf);
    assert!(
        matches!(
            recv.as_ref().map_err(std::io::Error::kind),
            Err(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ),
        "stale UDP notification must not arrive on wire (retire_first={retire_first}): {recv:?}"
    );
    tcp_writer_10.mark_inactive_for_test();

    // After SD syncs gen 11 and peer re-subscribes, both UDP and TCP notifications deliver normally.
    driver.sync_provider_associations(ctx.gateway().active_associations_for_domain(&domain.name));
    sd_peer_sock
        .send_to(
            &sub_pkt.encode(2).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_millis(500)).unwrap();
    let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

    let reg11 = driver.subscribers(wire_key, 1)[0].0;
    assert_ne!(reg10, reg11);
    let failure11 = notification_failure(ctx.gateway(), &domain.name, &api_key, reg11, &driver)
        .expect("re-subscribed gen-11 registration must resolve");
    assert!((failure11.valid)());

    let fresh_udp_msg = someipx_wire::Message {
        service_id: 0x1234,
        method_id: 0x8001,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: 0,
        payload: bytes::Bytes::from(vec![0xCC; 16]),
    };
    ctx.gateway()
        .send_udp_notification(
            &api_key,
            &fresh_udp_msg,
            false,
            &[NotificationTarget {
                address: udp_target,
                failures: vec![failure11.clone()],
            }],
            &validity,
        )
        .unwrap();
    let fresh_udp_job = udp_queue.try_recv().unwrap();
    assert!(fresh_udp_job.scope_valid_for_test());
    crate::async_gateway::flush_datagram_job_for_test(fresh_udp_job)
        .await
        .unwrap();
    let (n, _) = udp_rx_sock.recv_from(&mut recv_buf).unwrap();
    assert_eq!(n, 32);
    assert_eq!(&recv_buf[..4], &[0x12, 0x34, 0x80, 0x01]);
    assert_eq!(&recv_buf[16..n], &[0xCC; 16]);

    let fresh_tcp_msg = someipx_wire::Message {
        service_id: 0x1234,
        method_id: 0x8002,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: 0,
        payload: bytes::Bytes::from(vec![0xDD; 16]),
    };
    ctx.gateway()
        .send_tcp_notification(
            &api_key,
            &fresh_tcp_msg,
            false,
            &[NotificationTarget {
                address: tcp_peer,
                failures: vec![failure11],
            }],
            &validity,
        )
        .unwrap();
    let fresh_tcp_job = tcp_queue_11.try_recv().unwrap();
    let (mut client_stream, mut server_stream) = tokio::io::duplex(256);
    crate::async_gateway::flush_stream_job_for_test(&mut server_stream, fresh_tcp_job)
        .await
        .unwrap();
    let mut tcp_buf = [0u8; 32];
    client_stream.read_exact(&mut tcp_buf).await.unwrap();
    assert_eq!(&tcp_buf[..4], &[0x12, 0x34, 0x80, 0x02]);
    assert_eq!(&tcp_buf[16..32], &[0xDD; 16]);
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_eventgroup_retire_then_replace_blocks_actual_udp_delivery() {
    tokio::task::LocalSet::new()
        .run_until(run_mixed_transport_tcp_replacement_order(true))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_eventgroup_replace_before_old_exit_blocks_actual_udp_delivery() {
    tokio::task::LocalSet::new()
        .run_until(run_mixed_transport_tcp_replacement_order(false))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_eventgroup_reverse_udp_loss_and_unregister_block_actual_tcp_delivery() {
    use someipx_protocol::id::ProviderTransport;
    use someipx_protocol::sd::{OfferConfig, OfferTiming, OfferedGroupSpec};
    use someipx_wire::protocol::message_type;
    use someipx_wire::sd::{Entry, Packet, entry_type};
    use std::collections::BTreeSet;
    use std::net::UdpSocket;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    tokio::task::LocalSet::new()
        .run_until(async {
            for mode in ["udp_writer_inactive", "udp_unregistered", "udp_replaced"] {
                let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
                let ctx = WorkerContext::for_test(state.clone());
                ctx.host().sample_interfaces().unwrap();

                let iface = if cfg!(target_os = "macos") {
                    "lo0"
                } else {
                    "lo"
                };
                let text = format!(
                    "schema_version = 1\n\
                     [[domains]]\n\
                     name = 'mixed-rev'\n\
                     interface = '{iface}'\n\
                     address = '127.0.0.1'\n\
                     [domains.discovery]\n\
                     target = '239.255.42.99:30490'\n\
                     local_port = 30490\n\
                     [[services]]\n\
                     domain = 'mixed-rev'\n\
                     service_id = 0x1234\n\
                     instance_id = 1\n\
                     major = 1\n\
                     minor = 0\n\
                     ttl_seconds = 10\n\
                     udp_port = 30510\n\
                     tcp_port = 30511\n\
                     groups = [1]\n\
                     [[services.events]]\n\
                     id = 0x8001\n\
                     transport = 'udp'\n\
                     groups = [1]\n\
                     [[services.events]]\n\
                     id = 0x8002\n\
                     transport = 'tcp'\n\
                     groups = [1]\n"
                );
                let document = someipx_config::ConfigDocument::parse("mixed-rev", &text).unwrap();
                let domain = document.domains[0].clone();
                let mut store = someipx_config::ConfigStore::new();
                store.attach("provider", vec![document.clone()]).unwrap();
                let effective = store.effective().clone();
                let svc_key = document.services[0].contract.key();
                let provided_cfg = effective.services[&svc_key].clone();
                let api_key = api(&svc_key);
                let wire_key = wire(&svc_key);

                let tcp_peer: SocketAddr = "127.0.0.1:41235".parse().unwrap();
                let (udp_writer, _udp_queue) = crate::async_gateway::Writer::channel_for_test();
                let (tcp_writer, mut tcp_queue) = crate::async_gateway::Writer::channel_for_test();
                ctx.gateway().register_for_test(
                    std::slice::from_ref(&provided_cfg),
                    SocketAddr::from(([127, 0, 0, 1], 30510)),
                    &Transport::Udp,
                    &udp_writer,
                    1,
                );
                ctx.gateway().register_for_test(
                    std::slice::from_ref(&provided_cfg),
                    tcp_peer,
                    &Transport::Tcp,
                    &tcp_writer,
                    10,
                );

                let sd_peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
                sd_peer_sock
                    .set_read_timeout(Some(Duration::from_millis(500)))
                    .unwrap();
                let mut driver = DiscoveryDriver::bind(
                    "127.0.0.1:0".parse().unwrap(),
                    "239.255.42.99:30490".parse().unwrap(),
                    16,
                )
                .unwrap();
                driver.set_offered_group_specs(
                    wire_key,
                    BTreeMap::from([(
                        1,
                        OfferedGroupSpec {
                            transports: BTreeSet::from([
                                ProviderTransport::Udp,
                                ProviderTransport::Tcp,
                            ]),
                            has_udp_field: false,
                        },
                    )]),
                );
                driver
                    .provide(
                        wire_key,
                        0,
                        10,
                        vec![
                            OptionValue::ipv4([127, 0, 0, 1], 30510, false, false),
                            OptionValue::ipv4([127, 0, 0, 1], 30511, true, false),
                        ],
                        vec![1],
                        OfferConfig {
                            schedule: OfferTiming {
                                initial_ms: 60_000,
                                repetition_base_ms: 100,
                                repetitions: 0,
                                cyclic_ms: 10_000,
                            },
                            response_min_ms: 0,
                            response_max_ms: 0,
                        },
                    )
                    .unwrap();
                driver.set_service_udp_ready(wire_key, true);
                driver.sync_provider_associations(
                    ctx.gateway().active_associations_for_domain(&domain.name),
                );

                let mut sub_entry =
                    Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 0, 10)
                        .unwrap();
                sub_entry.first_count = 2;
                let sub_pkt = Packet {
                    reboot: true,
                    unicast: true,
                    entries: vec![sub_entry],
                    options: vec![
                        OptionValue::ipv4([127, 0, 0, 1], 39991, false, false),
                        OptionValue::ipv4([127, 0, 0, 1], tcp_peer.port(), true, false),
                    ],
                };
                sd_peer_sock
                    .send_to(
                        &sub_pkt.encode(1).unwrap().encode().unwrap(),
                        driver.local_addr(),
                    )
                    .unwrap();
                driver.poll(Duration::from_millis(500)).unwrap();
                let mut ack_buf = [0u8; 1500];
                let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

                let (prov_tx, mut prov_rx) = someipx_runtime::runtime_channel(32);
                let prov_session = state
                    .attach_configured("mixed-rev-provider".into(), prov_tx, &document)
                    .unwrap();
                state.set_domain_online(&domain.name, true);
                state.handle(
                    &prov_session,
                    someipx_ipc::Request {
                        id: 1,
                        session: Some(*prov_session),
                        command: someipx_ipc::Command::RegisterEvent {
                            service: api_key.clone(),
                            event: 0x8002,
                        },
                    },
                );
                let event_handle = match prov_rx.try_recv().unwrap() {
                    someipx_ipc::ServerMessage::Result {
                        result: Ok(someipx_ipc::Reply::Handle { handle }),
                        ..
                    } => handle,
                    other => panic!("expected handle, got {other:?}"),
                };
                state.handle(
                    &prov_session,
                    someipx_ipc::Request {
                        id: 2,
                        session: Some(*prov_session),
                        command: someipx_ipc::Command::RegisterEvent {
                            service: api_key.clone(),
                            event: 0x8001,
                        },
                    },
                );
                state.handle(
                    &prov_session,
                    someipx_ipc::Request {
                        id: 3,
                        session: Some(*prov_session),
                        command: someipx_ipc::Command::Provide {
                            service: api_key.clone(),
                        },
                    },
                );
                state.handle(
                    &prov_session,
                    someipx_ipc::Request {
                        id: 4,
                        session: Some(*prov_session),
                        command: someipx_ipc::Command::Publish {
                            handle: event_handle,
                            payload: someipx_ipc::Payload::from(vec![0xBB; 16]),
                            wire_prefix: None,
                        },
                    },
                );
                let validity = state
                    .take_network_publications(&domain.name, 8, usize::MAX)
                    .0
                    .into_iter()
                    .next()
                    .unwrap()
                    .validity;

                let reg = driver.subscribers(wire_key, 1)[0].0;
                let failure =
                    notification_failure(ctx.gateway(), &domain.name, &api_key, reg, &driver)
                        .unwrap();
                let tcp_msg = someipx_wire::Message {
                    service_id: 0x1234,
                    method_id: 0x8002,
                    client_id: 0,
                    session_id: 1,
                    interface_version: 1,
                    message_type: message_type::NOTIFICATION,
                    return_code: 0,
                    payload: bytes::Bytes::from(vec![0xBB; 16]),
                };
                ctx.gateway()
                    .send_tcp_notification(
                        &api_key,
                        &tcp_msg,
                        false,
                        &[NotificationTarget {
                            address: tcp_peer,
                            failures: vec![failure.clone()],
                        }],
                        &validity,
                    )
                    .unwrap();
                let queued_tcp = tcp_queue.try_recv().unwrap();
                assert!(queued_tcp.scope_valid_for_test());

                match mode {
                    "udp_writer_inactive" => udp_writer.mark_inactive_for_test(),
                    "udp_unregistered" => ctx.gateway().unregister_for_test(1),
                    "udp_replaced" => {
                        let (udp_writer_2, _udp_queue_2) =
                            crate::async_gateway::Writer::channel_for_test();
                        ctx.gateway().register_for_test(
                            std::slice::from_ref(&provided_cfg),
                            SocketAddr::from(([127, 0, 0, 1], 30510)),
                            &Transport::Udp,
                            &udp_writer_2,
                            2,
                        );
                    }
                    _ => unreachable!(),
                }

                assert!(
                    !queued_tcp.scope_valid_for_test(),
                    "queued TCP job must become invalid on {mode} before SD poll"
                );
                assert!(!(failure.valid)());
                let (mut client_stream, mut server_stream) = tokio::io::duplex(256);
                crate::async_gateway::flush_stream_job_for_test(&mut server_stream, queued_tcp)
                    .await
                    .unwrap();
                drop(server_stream);
                let mut received = Vec::new();
                client_stream.read_to_end(&mut received).await.unwrap();
                assert!(
                    received.is_empty(),
                    "stale TCP notification must write zero bytes on {mode}, got {} bytes",
                    received.len()
                );
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_same_generation_refresh_and_shared_writer_unrelated_service_isolation() {
    use someipx_protocol::id::ProviderTransport;
    use someipx_protocol::sd::{OfferConfig, OfferTiming, OfferedGroupSpec};
    use someipx_wire::protocol::message_type;
    use someipx_wire::sd::{Entry, Packet, entry_type};
    use std::collections::BTreeSet;
    use std::net::UdpSocket;
    use std::time::Duration;

    tokio::task::LocalSet::new()
        .run_until(async {
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();

            let iface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let text = format!(
                "schema_version = 1\n\
                 [[domains]]\n\
                 name = 'shared-eg'\n\
                 interface = '{iface}'\n\
                 address = '127.0.0.1'\n\
                 [domains.discovery]\n\
                 target = '239.255.42.99:30490'\n\
                 local_port = 30490\n\
                 [[services]]\n\
                 domain = 'shared-eg'\n\
                 service_id = 0x1234\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30520\n\
                 tcp_port = 30521\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n\
                 [[services]]\n\
                 domain = 'shared-eg'\n\
                 service_id = 0x5678\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30520\n\
                 tcp_port = 30521\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n"
            );
            let document = someipx_config::ConfigDocument::parse("shared-eg", &text).unwrap();
            let domain = document.domains[0].clone();
            let mut store = someipx_config::ConfigStore::new();
            store.attach("provider", vec![document.clone()]).unwrap();
            let effective = store.effective().clone();
            let key_a = document.services[0].contract.key();
            let key_b = document.services[1].contract.key();
            let cfg_a = effective.services[&key_a].clone();
            let cfg_b = effective.services[&key_b].clone();
            let api_a = api(&key_a);
            let api_b = api(&key_b);
            let wire_a = wire(&key_a);
            let wire_b = wire(&key_b);

            let rx_a = UdpSocket::bind("127.0.0.1:0").unwrap();
            rx_a.set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            let target_a = rx_a.local_addr().unwrap();
            let rx_b = UdpSocket::bind("127.0.0.1:0").unwrap();
            rx_b.set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            let target_b = rx_b.local_addr().unwrap();

            let tcp_peer: SocketAddr = "127.0.0.1:41240".parse().unwrap();
            let (shared_udp_writer, mut shared_udp_queue) =
                crate::async_gateway::Writer::channel_for_test();
            let (shared_tcp_writer, _shared_tcp_queue) =
                crate::async_gateway::Writer::channel_for_test();
            let both = [cfg_a.clone(), cfg_b.clone()];
            ctx.gateway().register_for_test(
                &both,
                SocketAddr::from(([127, 0, 0, 1], 30520)),
                &Transport::Udp,
                &shared_udp_writer,
                1,
            );
            ctx.gateway().register_for_test(
                &both,
                tcp_peer,
                &Transport::Tcp,
                &shared_tcp_writer,
                10,
            );

            let sd_peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sd_peer_sock
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut driver = DiscoveryDriver::bind(
                "127.0.0.1:0".parse().unwrap(),
                "239.255.42.99:30490".parse().unwrap(),
                16,
            )
            .unwrap();
            for wk in [wire_a, wire_b] {
                driver.set_offered_group_specs(
                    wk,
                    BTreeMap::from([(
                        1,
                        OfferedGroupSpec {
                            transports: BTreeSet::from([
                                ProviderTransport::Udp,
                                ProviderTransport::Tcp,
                            ]),
                            has_udp_field: false,
                        },
                    )]),
                );
                driver
                    .provide(
                        wk,
                        0,
                        10,
                        vec![
                            OptionValue::ipv4([127, 0, 0, 1], 30520, false, false),
                            OptionValue::ipv4([127, 0, 0, 1], 30521, true, false),
                        ],
                        vec![1],
                        OfferConfig {
                            schedule: OfferTiming {
                                initial_ms: 60_000,
                                repetition_base_ms: 100,
                                repetitions: 0,
                                cyclic_ms: 10_000,
                            },
                            response_min_ms: 0,
                            response_max_ms: 0,
                        },
                    )
                    .unwrap();
                driver.set_service_udp_ready(wk, true);
            }
            driver.sync_provider_associations(
                ctx.gateway().active_associations_for_domain(&domain.name),
            );

            for (idx, (svc_id, target)) in [(0x1234u16, target_a), (0x5678u16, target_b)]
                .into_iter()
                .enumerate()
            {
                let mut sub =
                    Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, svc_id, 1, 1, 1, 0, 10)
                        .unwrap();
                sub.first_count = 2;
                let pkt = Packet {
                    reboot: true,
                    unicast: true,
                    entries: vec![sub],
                    options: vec![
                        OptionValue::ipv4([127, 0, 0, 1], target.port(), false, false),
                        OptionValue::ipv4([127, 0, 0, 1], tcp_peer.port(), true, false),
                    ],
                };
                sd_peer_sock
                    .send_to(
                        &pkt.encode((idx + 1) as u16).unwrap().encode().unwrap(),
                        driver.local_addr(),
                    )
                    .unwrap();
                driver.poll(Duration::from_millis(500)).unwrap();
                let mut ack_buf = [0u8; 1500];
                let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();
            }

            let (prov_tx, mut prov_rx) = someipx_runtime::runtime_channel(64);
            let prov_session = state
                .attach_configured("shared-provider".into(), prov_tx, &document)
                .unwrap();
            state.set_domain_online(&domain.name, true);
            let mut next_id = 1u64;
            let mut reg_event = |service: &someipx_ipc::ServiceKey, event: u16| -> u64 {
                let id = next_id;
                next_id += 1;
                state.handle(
                    &prov_session,
                    someipx_ipc::Request {
                        id,
                        session: Some(*prov_session),
                        command: someipx_ipc::Command::RegisterEvent {
                            service: service.clone(),
                            event,
                        },
                    },
                );
                match prov_rx.try_recv().unwrap() {
                    someipx_ipc::ServerMessage::Result {
                        result: Ok(someipx_ipc::Reply::Handle { handle }),
                        ..
                    } => handle,
                    other => panic!("expected handle, got {other:?}"),
                }
            };
            let handle_a = reg_event(&api_a, 0x8001);
            let _ = reg_event(&api_a, 0x8002);
            let handle_b = reg_event(&api_b, 0x8001);
            let _ = reg_event(&api_b, 0x8002);
            for svc in [&api_a, &api_b] {
                let id = next_id;
                next_id += 1;
                state.handle(
                    &prov_session,
                    someipx_ipc::Request {
                        id,
                        session: Some(*prov_session),
                        command: someipx_ipc::Command::Provide {
                            service: svc.clone(),
                        },
                    },
                );
                let _ = prov_rx.try_recv();
            }
            let take_validity = |handle: u64, req_id: u64| {
                state.handle(
                    &prov_session,
                    someipx_ipc::Request {
                        id: req_id,
                        session: Some(*prov_session),
                        command: someipx_ipc::Command::Publish {
                            handle,
                            payload: someipx_ipc::Payload::from(vec![1]),
                            wire_prefix: None,
                        },
                    },
                );
                state
                    .take_network_publications(&domain.name, 8, usize::MAX)
                    .0
                    .into_iter()
                    .next()
                    .unwrap()
                    .validity
            };
            let val_a = take_validity(handle_a, next_id);
            let val_b = take_validity(handle_b, next_id + 1);

            let reg_a = driver.subscribers(wire_a, 1)[0].0;
            let reg_b = driver.subscribers(wire_b, 1)[0].0;
            let fail_a =
                notification_failure(ctx.gateway(), &domain.name, &api_a, reg_a, &driver).unwrap();
            let fail_b =
                notification_failure(ctx.gateway(), &domain.name, &api_b, reg_b, &driver).unwrap();

            let msg_for = |svc_id: u16, fill: u8| someipx_wire::Message {
                service_id: svc_id,
                method_id: 0x8001,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: 0,
                payload: bytes::Bytes::from(vec![fill; 16]),
            };

            // 1. Same-generation refresh on both UDP (gen 1) and TCP (gen 10) must preserve
            // credentials and deliver queued notifications cleanly.
            ctx.gateway()
                .send_udp_notification(
                    &api_a,
                    &msg_for(0x1234, 0x11),
                    false,
                    &[NotificationTarget {
                        address: target_a,
                        failures: vec![fail_a.clone()],
                    }],
                    &val_a,
                )
                .unwrap();
            let job_a_refresh = shared_udp_queue.try_recv().unwrap();
            ctx.gateway().register_for_test(
                &both,
                SocketAddr::from(([127, 0, 0, 1], 30520)),
                &Transport::Udp,
                &shared_udp_writer,
                1,
            );
            ctx.gateway().register_for_test(
                &both,
                tcp_peer,
                &Transport::Tcp,
                &shared_tcp_writer,
                10,
            );
            assert!((fail_a.valid)());
            assert!((fail_b.valid)());
            assert!(job_a_refresh.scope_valid_for_test());
            crate::async_gateway::flush_datagram_job_for_test(job_a_refresh)
                .await
                .unwrap();
            let mut buf = [0u8; 128];
            let (n, _) = rx_a.recv_from(&mut buf).unwrap();
            assert_eq!(n, 32);
            assert_eq!(&buf[..4], &[0x12, 0x34, 0x80, 0x01]);
            assert_eq!(&buf[16..n], &[0x11; 16]);

            // 2. Filtering Service A out of shared TCP Writer (keeping Service B) must revoke
            // ONLY Service A's queued notification without harming unrelated Service B!
            ctx.gateway()
                .send_udp_notification(
                    &api_a,
                    &msg_for(0x1234, 0x22),
                    false,
                    &[NotificationTarget {
                        address: target_a,
                        failures: vec![fail_a.clone()],
                    }],
                    &val_a,
                )
                .unwrap();
            let job_a_filtered = shared_udp_queue.try_recv().unwrap();
            ctx.gateway()
                .send_udp_notification(
                    &api_b,
                    &msg_for(0x5678, 0x55),
                    false,
                    &[NotificationTarget {
                        address: target_b,
                        failures: vec![fail_b.clone()],
                    }],
                    &val_b,
                )
                .unwrap();
            let job_b_kept = shared_udp_queue.try_recv().unwrap();

            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_b),
                tcp_peer,
                &Transport::Tcp,
                &shared_tcp_writer,
                10,
            );
            assert!(!(fail_a.valid)());
            assert!(!job_a_filtered.scope_valid_for_test());
            assert!((fail_b.valid)());
            assert!(job_b_kept.scope_valid_for_test());

            crate::async_gateway::flush_datagram_job_for_test(job_a_filtered)
                .await
                .unwrap();
            assert!(matches!(
                rx_a.recv_from(&mut buf).map_err(|e| e.kind()),
                Err(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
            crate::async_gateway::flush_datagram_job_for_test(job_b_kept)
                .await
                .unwrap();
            let (n_b, _) = rx_b.recv_from(&mut buf).unwrap();
            assert_eq!(n_b, 32);
            assert_eq!(&buf[..4], &[0x56, 0x78, 0x80, 0x01]);
            assert_eq!(&buf[16..n_b], &[0x55; 16]);

            // 3. Replacing ONLY Service A with TCP gen 11 (while shared gen-10 TCP writer is still
            // alive for Service B) must revoke ONLY Service A, keeping Service B delivering!
            ctx.gateway().register_for_test(
                &both,
                tcp_peer,
                &Transport::Tcp,
                &shared_tcp_writer,
                10,
            );
            let fail_a2 =
                notification_failure(ctx.gateway(), &domain.name, &api_a, reg_a, &driver).unwrap();
            ctx.gateway()
                .send_udp_notification(
                    &api_a,
                    &msg_for(0x1234, 0x33),
                    false,
                    &[NotificationTarget {
                        address: target_a,
                        failures: vec![fail_a2.clone()],
                    }],
                    &val_a,
                )
                .unwrap();
            let job_a_replaced = shared_udp_queue.try_recv().unwrap();
            ctx.gateway()
                .send_udp_notification(
                    &api_b,
                    &msg_for(0x5678, 0x66),
                    false,
                    &[NotificationTarget {
                        address: target_b,
                        failures: vec![fail_b.clone()],
                    }],
                    &val_b,
                )
                .unwrap();
            let job_b_isolated = shared_udp_queue.try_recv().unwrap();

            let (tcp_writer_11, _tcp_queue_11) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_a),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_11,
                11,
            );
            assert!(!(fail_a2.valid)());
            assert!(!job_a_replaced.scope_valid_for_test());
            assert!((fail_b.valid)());
            assert!(job_b_isolated.scope_valid_for_test());

            crate::async_gateway::flush_datagram_job_for_test(job_a_replaced)
                .await
                .unwrap();
            assert!(matches!(
                rx_a.recv_from(&mut buf).map_err(|e| e.kind()),
                Err(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
            crate::async_gateway::flush_datagram_job_for_test(job_b_isolated)
                .await
                .unwrap();
            let (n_b2, _) = rx_b.recv_from(&mut buf).unwrap();
            assert_eq!(n_b2, 32);
            assert_eq!(&buf[..4], &[0x56, 0x78, 0x80, 0x01]);
            assert_eq!(&buf[16..n_b2], &[0x66; 16]);
        })
        .await;
}

/// Deterministic regression helper: parks an async UDP datagram write in
/// `Pending` via [`crate::async_gateway::GatedDatagramSocket`], then replaces
/// the sibling TCP association in either order (`retire_first=true` or `false`).
/// Verifies immediate wakeup without releasing the gate, zero stale bytes on
/// wire, zero Session ID consumption, queue byte release, no false peer
/// failure, and normal delivery after resubscription.
async fn assert_mixed_transport_pending_udp_write_cancels(retire_first: bool) {
    use someipx_config::Transport;
    use someipx_protocol::id::ProviderTransport;
    use someipx_protocol::sd::{OfferConfig, OfferTiming, OfferedGroupSpec};
    use someipx_wire::protocol::message_type;
    use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};
    use std::net::UdpSocket;
    use std::time::Duration;

    let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
    let ctx = WorkerContext::for_test(state.clone());
    ctx.host().sample_interfaces().unwrap();

    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let text = format!(
        "schema_version = 1\n\
         [[domains]]\n\
         name = 'mixed-pending'\n\
         interface = '{iface}'\n\
         address = '127.0.0.1'\n\
         [domains.discovery]\n\
         target = '239.255.42.99:30490'\n\
         local_port = 30490\n\
         [[services]]\n\
         domain = 'mixed-pending'\n\
         service_id = 0x1234\n\
         instance_id = 1\n\
         major = 1\n\
         minor = 0\n\
         ttl_seconds = 10\n\
         udp_port = 30510\n\
         tcp_port = 30511\n\
         groups = [1]\n\
         [[services.events]]\n\
         id = 0x8001\n\
         transport = 'udp'\n\
         groups = [1]\n\
         [[services.events]]\n\
         id = 0x8002\n\
         transport = 'tcp'\n\
         groups = [1]\n"
    );
    let document = someipx_config::ConfigDocument::parse("mixed-pending", &text).unwrap();
    let domain = document.domains[0].clone();
    let mut store = someipx_config::ConfigStore::new();
    store.attach("provider", vec![document.clone()]).unwrap();
    let effective = store.effective().clone();
    let svc_key = document.services[0].contract.key();
    let provided_cfg = effective.services[&svc_key].clone();
    let api_key = api(&svc_key);
    let wire_key = wire(&svc_key);

    let udp_rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_rx_sock
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    let udp_target = udp_rx_sock.local_addr().unwrap();
    let tcp_peer: SocketAddr = "127.0.0.1:41244".parse().unwrap();

    let (udp_writer, mut udp_queue) = crate::async_gateway::Writer::channel_for_test();
    let (tcp_writer_10, _tcp_queue_10) = crate::async_gateway::Writer::channel_for_test();
    ctx.gateway().register_for_test(
        std::slice::from_ref(&provided_cfg),
        SocketAddr::from(([127, 0, 0, 1], 30510)),
        &Transport::Udp,
        &udp_writer,
        1,
    );
    ctx.gateway().register_for_test(
        std::slice::from_ref(&provided_cfg),
        tcp_peer,
        &Transport::Tcp,
        &tcp_writer_10,
        10,
    );

    let sd_peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sd_peer_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut driver = DiscoveryDriver::bind(
        "127.0.0.1:0".parse().unwrap(),
        "239.255.42.99:30490".parse().unwrap(),
        16,
    )
    .unwrap();
    driver.set_offered_group_specs(
        wire_key,
        BTreeMap::from([(
            1,
            OfferedGroupSpec {
                transports: BTreeSet::from([ProviderTransport::Udp, ProviderTransport::Tcp]),
                has_udp_field: false,
            },
        )]),
    );
    driver
        .provide(
            wire_key,
            0,
            10,
            vec![
                OptionValue::ipv4([127, 0, 0, 1], 30510, false, false),
                OptionValue::ipv4([127, 0, 0, 1], 30511, true, false),
            ],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 60_000,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 10_000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    driver.set_service_udp_ready(wire_key, true);
    driver.sync_provider_associations(ctx.gateway().active_associations_for_domain(&domain.name));

    let mut sub_entry =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 0, 10).unwrap();
    sub_entry.first_count = 2;
    let sub_pkt = Packet {
        reboot: true,
        unicast: true,
        entries: vec![sub_entry],
        options: vec![
            OptionValue::ipv4([127, 0, 0, 1], udp_target.port(), false, false),
            OptionValue::ipv4([127, 0, 0, 1], tcp_peer.port(), true, false),
        ],
    };
    sd_peer_sock
        .send_to(
            &sub_pkt.encode(1).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_millis(500)).unwrap();
    let mut ack_buf = [0u8; 1500];
    let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

    let (prov_tx, mut prov_rx) = someipx_runtime::runtime_channel(32);
    let prov_session = state
        .attach_configured("mixed-pending-provider".into(), prov_tx, &document)
        .unwrap();
    state.set_domain_online(&domain.name, true);
    state.handle(
        &prov_session,
        someipx_ipc::Request {
            id: 1,
            session: Some(*prov_session),
            command: someipx_ipc::Command::RegisterEvent {
                service: api_key.clone(),
                event: 0x8001,
            },
        },
    );
    let event_handle = match prov_rx.try_recv().unwrap() {
        someipx_ipc::ServerMessage::Result {
            result: Ok(someipx_ipc::Reply::Handle { handle }),
            ..
        } => handle,
        other => panic!("expected event handle result, got {other:?}"),
    };
    state.handle(
        &prov_session,
        someipx_ipc::Request {
            id: 2,
            session: Some(*prov_session),
            command: someipx_ipc::Command::RegisterEvent {
                service: api_key.clone(),
                event: 0x8002,
            },
        },
    );
    state.handle(
        &prov_session,
        someipx_ipc::Request {
            id: 3,
            session: Some(*prov_session),
            command: someipx_ipc::Command::Provide {
                service: api_key.clone(),
            },
        },
    );
    state.handle(
        &prov_session,
        someipx_ipc::Request {
            id: 4,
            session: Some(*prov_session),
            command: someipx_ipc::Command::Publish {
                handle: event_handle,
                payload: someipx_ipc::Payload::from(vec![0xAA; 16]),
                wire_prefix: None,
            },
        },
    );
    let validity = state
        .take_network_publications(&domain.name, 8, usize::MAX)
        .0
        .into_iter()
        .next()
        .unwrap()
        .validity;

    let reg10 = driver.subscribers(wire_key, 1)[0].0;
    let failure10 = notification_failure(ctx.gateway(), &domain.name, &api_key, reg10, &driver)
        .expect("live gen-10 registration must resolve");
    let stale_udp_msg = someipx_wire::Message {
        service_id: 0x1234,
        method_id: 0x8001,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: 0,
        payload: bytes::Bytes::from(vec![0xAA; 16]),
    };
    ctx.gateway()
        .send_udp_notification(
            &api_key,
            &stale_udp_msg,
            false,
            &[NotificationTarget {
                address: udp_target,
                failures: vec![failure10.clone()],
            }],
            &validity,
        )
        .unwrap();
    let queued_udp = udp_queue.try_recv().expect("UDP notification queued");
    assert_eq!(udp_writer.notification_session_for_test(), 1);
    assert!(udp_writer.queued_bytes_for_test() > 0);

    // Park the async UDP write in Pending before replacing TCP association.
    let gate = crate::async_gateway::GatedDatagramSocket::bind_gated(0, false)
        .await
        .unwrap();
    let gate_task = gate.clone();
    let send_task = tokio::task::spawn_local(async move {
        crate::async_gateway::flush_datagram_job_with_gate_for_test(queued_udp, &gate_task).await
    });
    tokio::task::yield_now().await;
    assert_eq!(
        gate.entered_send(),
        1,
        "datagram write must be parked in async send before revocation"
    );
    assert!(
        !send_task.is_finished(),
        "datagram write must still be Pending while gated"
    );

    if retire_first {
        tcp_writer_10.mark_inactive_for_test();
    }
    let (tcp_writer_11, _tcp_queue_11) = crate::async_gateway::Writer::channel_for_test();
    ctx.gateway().register_for_test(
        std::slice::from_ref(&provided_cfg),
        tcp_peer,
        &Transport::Tcp,
        &tcp_writer_11,
        11,
    );

    // Must cancel immediately on revocation without ever releasing the socket gate.
    let outcome = tokio::time::timeout(Duration::from_millis(200), send_task)
        .await
        .expect("pending datagram write must wake immediately on revocation")
        .unwrap();
    outcome.expect("plain UDP cancellation returns Ok(())");

    gate.release();
    let mut recv_buf = [0u8; 128];
    let recv = udp_rx_sock.recv_from(&mut recv_buf);
    assert!(
        matches!(
            recv.as_ref().map_err(std::io::Error::kind),
            Err(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ),
        "stale pending UDP packet must not reach wire (retire_first={retire_first}): {recv:?}"
    );
    assert_eq!(
        udp_writer.notification_session_for_test(),
        1,
        "cancelled pending notification must not consume a Session ID"
    );
    assert_eq!(
        udp_writer.queued_bytes_for_test(),
        0,
        "cancelled pending notification must release writer byte reservation"
    );
    assert!(
        driver.provider_subscription_active(reg10),
        "cancellation must not falsely invoke peer-unreachable failure before SD sync"
    );
    tcp_writer_10.mark_inactive_for_test();

    // After SD sync and peer resubscription on gen 11, a gated UDP write delivers normally once released.
    driver.sync_provider_associations(ctx.gateway().active_associations_for_domain(&domain.name));
    sd_peer_sock
        .send_to(
            &sub_pkt.encode(2).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_millis(500)).unwrap();
    let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

    let reg11 = driver.subscribers(wire_key, 1)[0].0;
    let failure11 = notification_failure(ctx.gateway(), &domain.name, &api_key, reg11, &driver)
        .expect("re-subscribed gen-11 registration must resolve");
    let fresh_udp_msg = someipx_wire::Message {
        service_id: 0x1234,
        method_id: 0x8001,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: 0,
        payload: bytes::Bytes::from(vec![0xBB; 16]),
    };
    ctx.gateway()
        .send_udp_notification(
            &api_key,
            &fresh_udp_msg,
            false,
            &[NotificationTarget {
                address: udp_target,
                failures: vec![failure11],
            }],
            &validity,
        )
        .unwrap();
    let fresh_job = udp_queue.try_recv().expect("fresh UDP notification queued");
    let fresh_gate = crate::async_gateway::GatedDatagramSocket::bind_gated(0, false)
        .await
        .unwrap();
    let fresh_gate_task = fresh_gate.clone();
    let fresh_task = tokio::task::spawn_local(async move {
        crate::async_gateway::flush_datagram_job_with_gate_for_test(fresh_job, &fresh_gate_task)
            .await
    });
    tokio::task::yield_now().await;
    assert_eq!(fresh_gate.entered_send(), 1);
    fresh_gate.release();
    fresh_task.await.unwrap().unwrap();

    let (udp_len, _) = udp_rx_sock
        .recv_from(&mut recv_buf)
        .expect("valid gen-11 pending UDP write must deliver once released");
    assert_eq!(udp_len, 32);
    assert_eq!(&recv_buf[..4], &[0x12, 0x34, 0x80, 0x01]);
    assert_eq!(u16::from_be_bytes([recv_buf[10], recv_buf[11]]), 1);
    assert_eq!(&recv_buf[16..udp_len], &[0xBB; 16]);
    assert_eq!(udp_writer.notification_session_for_test(), 2);
    assert_eq!(udp_writer.queued_bytes_for_test(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_pending_udp_write_retire_then_replace_cancels_before_wire() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(assert_mixed_transport_pending_udp_write_cancels(true))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_pending_udp_write_replace_before_old_exit_cancels_before_wire() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(assert_mixed_transport_pending_udp_write_cancels(false))
        .await;
}

/// Regression test: a superseded old TCP connection task performing a late
/// service-table refresh must neither roll back a newer generation's ownership
/// (11 -> 10) nor resurrect its superseded registration after gen 11 exits, and
/// its eventual `unregister(10)` must leave gen 11 untouched.
#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_late_refresh_cannot_rollback_or_resurrect_generation() {
    use someipx_config::Transport;
    use someipx_protocol::id::{AssociationGeneration, AssociationKey, ProviderTransport};
    use someipx_protocol::sd::{OfferConfig, OfferTiming, OfferedGroupSpec};
    use someipx_wire::protocol::message_type;
    use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};
    use std::net::UdpSocket;
    use std::time::Duration;

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();

            let iface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let text = format!(
                "schema_version = 1\n\
                 [[domains]]\n\
                 name = 'mixed-late'\n\
                 interface = '{iface}'\n\
                 address = '127.0.0.1'\n\
                 [domains.discovery]\n\
                 target = '239.255.42.99:30490'\n\
                 local_port = 30490\n\
                 [[services]]\n\
                 domain = 'mixed-late'\n\
                 service_id = 0x1234\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30510\n\
                 tcp_port = 30511\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n"
            );
            let document = someipx_config::ConfigDocument::parse("mixed-late", &text).unwrap();
            let domain = document.domains[0].clone();
            let mut store = someipx_config::ConfigStore::new();
            store.attach("provider", vec![document.clone()]).unwrap();
            let effective = store.effective().clone();
            let svc_key = document.services[0].contract.key();
            let provided_cfg = effective.services[&svc_key].clone();
            let api_key = api(&svc_key);
            let wire_key = wire(&svc_key);

            let udp_rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            udp_rx_sock
                .set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            let udp_target = udp_rx_sock.local_addr().unwrap();
            let tcp_peer: SocketAddr = "127.0.0.1:41254".parse().unwrap();
            let tcp_assoc_key = AssociationKey {
                service: wire_key,
                peer: tcp_peer,
                transport: ProviderTransport::Tcp,
            };

            let (udp_writer, mut udp_queue) = crate::async_gateway::Writer::channel_for_test();
            let (tcp_writer_10, _tcp_queue_10) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                SocketAddr::from(([127, 0, 0, 1], 30510)),
                &Transport::Udp,
                &udp_writer,
                1,
            );
            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_10,
                10,
            );

            let sd_peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sd_peer_sock
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut driver = DiscoveryDriver::bind(
                "127.0.0.1:0".parse().unwrap(),
                "239.255.42.99:30490".parse().unwrap(),
                16,
            )
            .unwrap();
            driver.set_offered_group_specs(
                wire_key,
                BTreeMap::from([(
                    1,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: false,
                    },
                )]),
            );
            driver
                .provide(
                    wire_key,
                    0,
                    10,
                    vec![
                        OptionValue::ipv4([127, 0, 0, 1], 30510, false, false),
                        OptionValue::ipv4([127, 0, 0, 1], 30511, true, false),
                    ],
                    vec![1],
                    OfferConfig {
                        schedule: OfferTiming {
                            initial_ms: 60_000,
                            repetition_base_ms: 100,
                            repetitions: 0,
                            cyclic_ms: 10_000,
                        },
                        response_min_ms: 0,
                        response_max_ms: 0,
                    },
                )
                .unwrap();
            driver.set_service_udp_ready(wire_key, true);
            driver.sync_provider_associations(
                ctx.gateway().active_associations_for_domain(&domain.name),
            );

            let mut sub_entry =
                Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 0, 10)
                    .unwrap();
            sub_entry.first_count = 2;
            let sub_pkt = Packet {
                reboot: true,
                unicast: true,
                entries: vec![sub_entry],
                options: vec![
                    OptionValue::ipv4([127, 0, 0, 1], udp_target.port(), false, false),
                    OptionValue::ipv4([127, 0, 0, 1], tcp_peer.port(), true, false),
                ],
            };
            sd_peer_sock
                .send_to(
                    &sub_pkt.encode(1).unwrap().encode().unwrap(),
                    driver.local_addr(),
                )
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let mut ack_buf = [0u8; 1500];
            let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

            let (prov_tx, mut prov_rx) = someipx_runtime::runtime_channel(32);
            let prov_session = state
                .attach_configured("mixed-late-provider".into(), prov_tx, &document)
                .unwrap();
            state.set_domain_online(&domain.name, true);
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 1,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::RegisterEvent {
                        service: api_key.clone(),
                        event: 0x8001,
                    },
                },
            );
            let event_handle = match prov_rx.try_recv().unwrap() {
                someipx_ipc::ServerMessage::Result {
                    result: Ok(someipx_ipc::Reply::Handle { handle }),
                    ..
                } => handle,
                other => panic!("expected event handle result, got {other:?}"),
            };
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 2,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::RegisterEvent {
                        service: api_key.clone(),
                        event: 0x8002,
                    },
                },
            );
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 3,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::Provide {
                        service: api_key.clone(),
                    },
                },
            );
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 4,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::Publish {
                        handle: event_handle,
                        payload: someipx_ipc::Payload::from(vec![0xAA; 16]),
                        wire_prefix: None,
                    },
                },
            );
            let validity = state
                .take_network_publications(&domain.name, 8, usize::MAX)
                .0
                .into_iter()
                .next()
                .unwrap()
                .validity;

            let reg10 = driver.subscribers(wire_key, 1)[0].0;

            // Gen 11 registers while old gen 10 task is still alive.
            let (tcp_writer_11, mut tcp_queue_11) =
                crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_11,
                11,
            );
            assert_eq!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .get(&tcp_assoc_key),
                Some(&AssociationGeneration(11))
            );

            // Old gen 10 task late-refreshes its service table: must NOT roll back 11 -> 10.
            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_10,
                10,
            );
            assert_eq!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .get(&tcp_assoc_key),
                Some(&AssociationGeneration(11)),
                "late refresh from superseded gen 10 must never roll back gen 11"
            );
            assert!(
                notification_failure(ctx.gateway(), &domain.name, &api_key, reg10, &driver)
                    .is_none(),
                "superseded gen-10 registration must stay unresolvable after late refresh"
            );

            // Old gen 10 task finally exits and unregisters: must NOT disturb gen 11.
            tcp_writer_10.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(10);
            assert_eq!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .get(&tcp_assoc_key),
                Some(&AssociationGeneration(11)),
                "unregistering old gen 10 must never affect gen 11"
            );

            // Resubscription under gen 11 delivers UDP + TCP notifications normally.
            driver.sync_provider_associations(
                ctx.gateway().active_associations_for_domain(&domain.name),
            );
            sd_peer_sock
                .send_to(
                    &sub_pkt.encode(2).unwrap().encode().unwrap(),
                    driver.local_addr(),
                )
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

            let reg11 = driver.subscribers(wire_key, 1)[0].0;
            let failure11 =
                notification_failure(ctx.gateway(), &domain.name, &api_key, reg11, &driver)
                    .expect("gen-11 registration must resolve");
            let fresh_udp = someipx_wire::Message {
                service_id: 0x1234,
                method_id: 0x8001,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: 0,
                payload: bytes::Bytes::from(vec![0xCC; 16]),
            };
            let fresh_tcp = someipx_wire::Message {
                service_id: 0x1234,
                method_id: 0x8002,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: 0,
                payload: bytes::Bytes::from(vec![0xDD; 16]),
            };
            ctx.gateway()
                .send_udp_notification(
                    &api_key,
                    &fresh_udp,
                    false,
                    &[NotificationTarget {
                        address: udp_target,
                        failures: vec![failure11.clone()],
                    }],
                    &validity,
                )
                .unwrap();
            let udp_job = udp_queue.try_recv().unwrap();
            crate::async_gateway::flush_datagram_job_for_test(udp_job)
                .await
                .unwrap();
            let mut recv_buf = [0u8; 128];
            let (udp_len, _) = udp_rx_sock.recv_from(&mut recv_buf).unwrap();
            assert_eq!(udp_len, 32);
            assert_eq!(&recv_buf[16..udp_len], &[0xCC; 16]);

            ctx.gateway()
                .send_tcp_notification(
                    &api_key,
                    &fresh_tcp,
                    false,
                    &[NotificationTarget {
                        address: tcp_peer,
                        failures: vec![failure11],
                    }],
                    &validity,
                )
                .unwrap();
            let tcp_job = tcp_queue_11.try_recv().unwrap();
            let mut tcp_wire = Vec::new();
            crate::async_gateway::flush_stream_job_for_test(&mut tcp_wire, tcp_job)
                .await
                .unwrap();
            assert_eq!(tcp_wire.len(), 32);
            assert_eq!(&tcp_wire[16..], &[0xDD; 16]);

            // Post-exit resurrection check: gen 20 superseded by gen 21, then gen 21 exits ->
            // a still-alive gen 20 task late-refreshing must NOT resurrect the entry.
            tcp_writer_11.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(11);
            let (tcp_writer_20, _tcp_queue_20) = crate::async_gateway::Writer::channel_for_test();
            let (tcp_writer_21, _tcp_queue_21) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_20,
                20,
            );
            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_21,
                21,
            );
            tcp_writer_21.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(21);
            assert!(
                !ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .contains_key(&tcp_assoc_key)
            );

            ctx.gateway().register_for_test(
                std::slice::from_ref(&provided_cfg),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_20,
                20,
            );
            assert!(
                !ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .contains_key(&tcp_assoc_key),
                "superseded gen 20 must not resurrect after gen 21 exits"
            );
        })
        .await;
}

/// Regression test: when Service A and Service B share a gen-10 TCP `Writer`
/// and gen 11 replaces only Service A, a late refresh of `[A, B]` by gen 10
/// keeps Service A at gen 11 while preserving Service B's live gen-10
/// credential and UDP delivery; gen 10's eventual `unregister(10)` removes only
/// Service B.
#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_late_refresh_on_shared_writer_preserves_unrelated_service() {
    use someipx_config::Transport;
    use someipx_protocol::id::{AssociationGeneration, AssociationKey, ProviderTransport};
    use someipx_protocol::sd::{OfferConfig, OfferTiming, OfferedGroupSpec};
    use someipx_wire::protocol::message_type;
    use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};
    use std::net::UdpSocket;
    use std::time::Duration;

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();

            let iface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let text = format!(
                "schema_version = 1\n\
                 [[domains]]\n\
                 name = 'mixed-late-shared'\n\
                 interface = '{iface}'\n\
                 address = '127.0.0.1'\n\
                 [domains.discovery]\n\
                 target = '239.255.42.99:30490'\n\
                 local_port = 30490\n\
                 [[services]]\n\
                 domain = 'mixed-late-shared'\n\
                 service_id = 0x1234\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30510\n\
                 tcp_port = 30511\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n\
                 [[services]]\n\
                 domain = 'mixed-late-shared'\n\
                 service_id = 0x5678\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30510\n\
                 tcp_port = 30511\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n"
            );
            let document =
                someipx_config::ConfigDocument::parse("mixed-late-shared", &text).unwrap();
            let domain = document.domains[0].clone();
            let mut store = someipx_config::ConfigStore::new();
            store.attach("provider", vec![document.clone()]).unwrap();
            let effective = store.effective().clone();
            let svc_a = document.services[0].contract.key();
            let svc_b = document.services[1].contract.key();
            let cfg_a = effective.services[&svc_a].clone();
            let cfg_b = effective.services[&svc_b].clone();
            let both = vec![cfg_a.clone(), cfg_b.clone()];
            let api_b = api(&svc_b);
            let wire_a = wire(&svc_a);
            let wire_b = wire(&svc_b);

            let rx_b = UdpSocket::bind("127.0.0.1:0").unwrap();
            rx_b.set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            let target_b = rx_b.local_addr().unwrap();
            let tcp_peer: SocketAddr = "127.0.0.1:41264".parse().unwrap();
            let assoc_a = AssociationKey {
                service: wire_a,
                peer: tcp_peer,
                transport: ProviderTransport::Tcp,
            };
            let assoc_b = AssociationKey {
                service: wire_b,
                peer: tcp_peer,
                transport: ProviderTransport::Tcp,
            };

            let (udp_writer, mut udp_queue) = crate::async_gateway::Writer::channel_for_test();
            let (tcp_writer_10, _tcp_queue_10) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                &both,
                SocketAddr::from(([127, 0, 0, 1], 30510)),
                &Transport::Udp,
                &udp_writer,
                1,
            );
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_10, 10);

            let sd_peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sd_peer_sock
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut driver = DiscoveryDriver::bind(
                "127.0.0.1:0".parse().unwrap(),
                "239.255.42.99:30490".parse().unwrap(),
                16,
            )
            .unwrap();
            driver.set_offered_group_specs(
                wire_b,
                BTreeMap::from([(
                    1,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: false,
                    },
                )]),
            );
            driver
                .provide(
                    wire_b,
                    0,
                    10,
                    vec![
                        OptionValue::ipv4([127, 0, 0, 1], 30510, false, false),
                        OptionValue::ipv4([127, 0, 0, 1], 30511, true, false),
                    ],
                    vec![1],
                    OfferConfig {
                        schedule: OfferTiming {
                            initial_ms: 60_000,
                            repetition_base_ms: 100,
                            repetitions: 0,
                            cyclic_ms: 10_000,
                        },
                        response_min_ms: 0,
                        response_max_ms: 0,
                    },
                )
                .unwrap();
            driver.set_service_udp_ready(wire_b, true);
            driver.sync_provider_associations(
                ctx.gateway().active_associations_for_domain(&domain.name),
            );

            let mut sub_b =
                Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x5678, 1, 1, 1, 0, 10)
                    .unwrap();
            sub_b.first_count = 2;
            let pkt_b = Packet {
                reboot: true,
                unicast: true,
                entries: vec![sub_b],
                options: vec![
                    OptionValue::ipv4([127, 0, 0, 1], target_b.port(), false, false),
                    OptionValue::ipv4([127, 0, 0, 1], tcp_peer.port(), true, false),
                ],
            };
            sd_peer_sock
                .send_to(
                    &pkt_b.encode(1).unwrap().encode().unwrap(),
                    driver.local_addr(),
                )
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let mut ack_buf = [0u8; 1500];
            let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

            let (prov_tx, mut prov_rx) = someipx_runtime::runtime_channel(32);
            let prov_session = state
                .attach_configured("shared-late-provider".into(), prov_tx, &document)
                .unwrap();
            state.set_domain_online(&domain.name, true);
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 1,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::RegisterEvent {
                        service: api_b.clone(),
                        event: 0x8001,
                    },
                },
            );
            let ev_b = match prov_rx.try_recv().unwrap() {
                someipx_ipc::ServerMessage::Result {
                    result: Ok(someipx_ipc::Reply::Handle { handle }),
                    ..
                } => handle,
                other => panic!("expected event handle result, got {other:?}"),
            };
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 2,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::RegisterEvent {
                        service: api_b.clone(),
                        event: 0x8002,
                    },
                },
            );
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 3,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::Provide {
                        service: api_b.clone(),
                    },
                },
            );
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 4,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::Publish {
                        handle: ev_b,
                        payload: someipx_ipc::Payload::from(vec![0x77; 16]),
                        wire_prefix: None,
                    },
                },
            );
            let val_b = state
                .take_network_publications(&domain.name, 8, usize::MAX)
                .0
                .into_iter()
                .next()
                .unwrap()
                .validity;
            let reg_b = driver.subscribers(wire_b, 1)[0].0;
            let fail_b = notification_failure(ctx.gateway(), &domain.name, &api_b, reg_b, &driver)
                .expect("Service B gen-10 registration must resolve");

            // Gen 11 replaces ONLY Service A.
            let (tcp_writer_11, _tcp_queue_11) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_a),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_11,
                11,
            );

            // Gen 10 late-refreshes `[A, B]`: A must stay gen 11, B must stay valid gen 10.
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_10, 10);
            let assocs = ctx.gateway().active_associations_for_domain(&domain.name);
            assert_eq!(assocs.get(&assoc_a), Some(&AssociationGeneration(11)));
            assert_eq!(assocs.get(&assoc_b), Some(&AssociationGeneration(10)));
            assert!(
                (fail_b.valid)(),
                "Service B's existing gen-10 credential must stay valid across same-gen refresh"
            );

            let msg_b = someipx_wire::Message {
                service_id: 0x5678,
                method_id: 0x8001,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: 0,
                payload: bytes::Bytes::from(vec![0x77; 16]),
            };
            ctx.gateway()
                .send_udp_notification(
                    &api_b,
                    &msg_b,
                    false,
                    &[NotificationTarget {
                        address: target_b,
                        failures: vec![fail_b.clone()],
                    }],
                    &val_b,
                )
                .unwrap();
            let job_b = udp_queue.try_recv().unwrap();
            crate::async_gateway::flush_datagram_job_for_test(job_b)
                .await
                .unwrap();
            let mut buf = [0u8; 128];
            let (n_b, _) = rx_b.recv_from(&mut buf).unwrap();
            assert_eq!(n_b, 32);
            assert_eq!(&buf[..4], &[0x56, 0x78, 0x80, 0x01]);
            assert_eq!(&buf[16..n_b], &[0x77; 16]);

            // Unregistering gen 10 removes Service B and leaves Service A (gen 11) intact.
            ctx.gateway().unregister_for_test(10);
            let assocs_after = ctx.gateway().active_associations_for_domain(&domain.name);
            assert_eq!(assocs_after.get(&assoc_a), Some(&AssociationGeneration(11)));
            assert!(!assocs_after.contains_key(&assoc_b));
            assert!(!(fail_b.valid)());
        })
        .await;
}

/// Regression test for the shared-connection filter gap:
/// gen 10 registers `[A, B]` then filters out `A` (keeping `B`); gen 11 takes
/// over `[A, B]` and either stays active or exits (`unregister(11)`). A late
/// refresh of `[A, B]` by gen 10 must never restore `A` or `B`—neither before
/// SD sync (blocking stale UDP delivery) nor after SD sync (preventing new SD
/// subscriptions against a resurrected association)—while a legitimate gen-12
/// connection restores SD admission and UDP/TCP delivery, and active task
/// tracking stays bounded to live tasks.
#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_filtered_service_taken_over_then_newer_exits_blocks_late_refresh_before_and_after_sd_sync()
 {
    use someipx_config::Transport;
    use someipx_protocol::id::{AssociationGeneration, AssociationKey, ProviderTransport};
    use someipx_protocol::sd::{OfferConfig, OfferTiming, OfferedGroupSpec};
    use someipx_wire::protocol::message_type;
    use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};
    use std::net::UdpSocket;
    use std::time::Duration;

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();

            let iface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let text = format!(
                "schema_version = 1\n\
                 [[domains]]\n\
                 name = 'mixed-filter-gap'\n\
                 interface = '{iface}'\n\
                 address = '127.0.0.1'\n\
                 [domains.discovery]\n\
                 target = '239.255.42.99:30490'\n\
                 local_port = 30490\n\
                 [[services]]\n\
                 domain = 'mixed-filter-gap'\n\
                 service_id = 0x1234\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30510\n\
                 tcp_port = 30511\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n\
                 [[services]]\n\
                 domain = 'mixed-filter-gap'\n\
                 service_id = 0x5678\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30510\n\
                 tcp_port = 30511\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n"
            );
            let document =
                someipx_config::ConfigDocument::parse("mixed-filter-gap", &text).unwrap();
            let domain = document.domains[0].clone();
            let mut store = someipx_config::ConfigStore::new();
            store.attach("provider", vec![document.clone()]).unwrap();
            let effective = store.effective().clone();
            let svc_a = document.services[0].contract.key();
            let svc_b = document.services[1].contract.key();
            let cfg_a = effective.services[&svc_a].clone();
            let cfg_b = effective.services[&svc_b].clone();
            let both = vec![cfg_a.clone(), cfg_b.clone()];
            let api_a = api(&svc_a);
            let api_b = api(&svc_b);
            let wire_a = wire(&svc_a);
            let wire_b = wire(&svc_b);

            let rx_a = UdpSocket::bind("127.0.0.1:0").unwrap();
            rx_a.set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            let target_a = rx_a.local_addr().unwrap();
            let rx_b = UdpSocket::bind("127.0.0.1:0").unwrap();
            rx_b.set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            let target_b = rx_b.local_addr().unwrap();
            let tcp_peer: SocketAddr = "127.0.0.1:41274".parse().unwrap();
            let assoc_a = AssociationKey {
                service: wire_a,
                peer: tcp_peer,
                transport: ProviderTransport::Tcp,
            };
            let assoc_b = AssociationKey {
                service: wire_b,
                peer: tcp_peer,
                transport: ProviderTransport::Tcp,
            };

            let (udp_writer, mut udp_queue) = crate::async_gateway::Writer::channel_for_test();
            let (tcp_writer_10, _tcp_queue_10) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                &both,
                SocketAddr::from(([127, 0, 0, 1], 30510)),
                &Transport::Udp,
                &udp_writer,
                1,
            );
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_10, 10);

            let sd_peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sd_peer_sock
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut driver = DiscoveryDriver::bind(
                "127.0.0.1:0".parse().unwrap(),
                "239.255.42.99:30490".parse().unwrap(),
                16,
            )
            .unwrap();
            let offer_cfg = OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 60_000,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 10_000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            };
            for wk in [wire_a, wire_b] {
                driver.set_offered_group_specs(
                    wk,
                    BTreeMap::from([(
                        1,
                        OfferedGroupSpec {
                            transports: BTreeSet::from([
                                ProviderTransport::Udp,
                                ProviderTransport::Tcp,
                            ]),
                            has_udp_field: false,
                        },
                    )]),
                );
                driver
                    .provide(
                        wk,
                        0,
                        10,
                        vec![
                            OptionValue::ipv4([127, 0, 0, 1], 30510, false, false),
                            OptionValue::ipv4([127, 0, 0, 1], 30511, true, false),
                        ],
                        vec![1],
                        offer_cfg,
                    )
                    .unwrap();
                driver.set_service_udp_ready(wk, true);
            }
            driver.sync_provider_associations(
                ctx.gateway().active_associations_for_domain(&domain.name),
            );

            let subscribe = |session_id: u16, service_id: u16, udp_port: u16| {
                let mut sub =
                    Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, service_id, 1, 1, 1, 0, 10)
                        .unwrap();
                sub.first_count = 2;
                let pkt = Packet {
                    reboot: true,
                    unicast: true,
                    entries: vec![sub],
                    options: vec![
                        OptionValue::ipv4([127, 0, 0, 1], udp_port, false, false),
                        OptionValue::ipv4([127, 0, 0, 1], tcp_peer.port(), true, false),
                    ],
                };
                pkt.encode(session_id).unwrap().encode().unwrap()
            };
            let mut ack_buf = [0u8; 1500];
            sd_peer_sock
                .send_to(&subscribe(1, 0x1234, target_a.port()), driver.local_addr())
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();
            sd_peer_sock
                .send_to(&subscribe(2, 0x5678, target_b.port()), driver.local_addr())
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

            let (prov_tx, mut prov_rx) = someipx_runtime::runtime_channel(32);
            let prov_session = state
                .attach_configured("filter-gap-provider".into(), prov_tx, &document)
                .unwrap();
            state.set_domain_online(&domain.name, true);
            let mut next_cmd = 1u64;
            let mut make_validity = |svc: &someipx_ipc::ServiceKey| {
                let mut reg = |event: u16| {
                    let id = next_cmd;
                    next_cmd += 1;
                    state.handle(
                        &prov_session,
                        someipx_ipc::Request {
                            id,
                            session: Some(*prov_session),
                            command: someipx_ipc::Command::RegisterEvent {
                                service: svc.clone(),
                                event,
                            },
                        },
                    );
                    loop {
                        match prov_rx.try_recv().unwrap() {
                            someipx_ipc::ServerMessage::Result {
                                id: got,
                                result: Ok(someipx_ipc::Reply::Handle { handle }),
                            } if got == id => break handle,
                            someipx_ipc::ServerMessage::Result { id: got, result } if got == id => {
                                panic!("expected handle for {id}, got {result:?}")
                            }
                            _ => {}
                        }
                    }
                };
                let ev_udp = reg(0x8001);
                let _ = reg(0x8002);
                let id_prov = next_cmd;
                next_cmd += 1;
                state.handle(
                    &prov_session,
                    someipx_ipc::Request {
                        id: id_prov,
                        session: Some(*prov_session),
                        command: someipx_ipc::Command::Provide {
                            service: svc.clone(),
                        },
                    },
                );
                while prov_rx.try_recv().is_ok() {}
                let id_pub = next_cmd;
                next_cmd += 1;
                state.handle(
                    &prov_session,
                    someipx_ipc::Request {
                        id: id_pub,
                        session: Some(*prov_session),
                        command: someipx_ipc::Command::Publish {
                            handle: ev_udp,
                            payload: someipx_ipc::Payload::from(vec![0x11; 16]),
                            wire_prefix: None,
                        },
                    },
                );
                while prov_rx.try_recv().is_ok() {}
                state
                    .take_network_publications(&domain.name, 8, usize::MAX)
                    .0
                    .into_iter()
                    .find(|p| p.service == *svc)
                    .unwrap()
                    .validity
            };
            let val_a = make_validity(&api_a);
            let _val_b = make_validity(&api_b);

            let reg_a = driver.subscribers(wire_a, 1)[0].0;
            let reg_b = driver.subscribers(wire_b, 1)[0].0;
            let fail_a = notification_failure(ctx.gateway(), &domain.name, &api_a, reg_a, &driver)
                .expect("initial A gen-10 registration must resolve");
            let fail_b = notification_failure(ctx.gateway(), &domain.name, &api_b, reg_b, &driver)
                .expect("initial B gen-10 registration must resolve");

            // 1. Gen 10 filters out Service A (keeps only B).
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_b),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_10,
                10,
            );
            assert!(!(fail_a.valid)());
            assert!((fail_b.valid)());

            // 2. Gen 11 takes over both A and B while gen 10 is still active.
            let (tcp_writer_11, _tcp_queue_11) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_11, 11);
            let during = ctx.gateway().active_associations_for_domain(&domain.name);
            assert_eq!(during.get(&assoc_a), Some(&AssociationGeneration(11)));
            assert_eq!(during.get(&assoc_b), Some(&AssociationGeneration(11)));
            assert!(!(fail_b.valid)());

            // 2a. Late refresh while gen 11 is STILL active must keep both at gen 11.
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_10, 10);
            let still_11 = ctx.gateway().active_associations_for_domain(&domain.name);
            assert_eq!(still_11.get(&assoc_a), Some(&AssociationGeneration(11)));
            assert_eq!(still_11.get(&assoc_b), Some(&AssociationGeneration(11)));

            // 3. Gen 11 exits and unregisters -> associations become empty.
            tcp_writer_11.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(11);
            assert!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .is_empty()
            );

            // 4. Before-SD-sync check: gen 10 late-refreshes `[A, B]` after gen 11 exited.
            // Neither A (filtered earlier) nor B may resurrect, and A must not deliver on wire.
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_10, 10);
            assert!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .is_empty(),
                "late refresh after gen 11 exit must not resurrect filtered service A or service B"
            );
            assert!(
                notification_failure(ctx.gateway(), &domain.name, &api_a, reg_a, &driver).is_none(),
                "before SD sync, superseded gen-10 registration for A must not resolve"
            );
            let mut buf = [0u8; 128];
            assert!(matches!(
                rx_a.recv_from(&mut buf).map_err(|e| e.kind()),
                Err(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));

            // 5. After-SD-sync check: SD clears old subscriptions, gen 10 late-refreshes again,
            // SD syncs and receives a new SubscribeEventgroup -> must NACK (0 subscribers).
            driver.sync_provider_associations(
                ctx.gateway().active_associations_for_domain(&domain.name),
            );
            assert!(driver.subscribers(wire_a, 1).is_empty());
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_10, 10);
            let after_sync_assocs = ctx.gateway().active_associations_for_domain(&domain.name);
            assert!(after_sync_assocs.is_empty());
            driver.sync_provider_associations(after_sync_assocs);
            sd_peer_sock
                .send_to(&subscribe(3, 0x1234, target_a.port()), driver.local_addr())
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();
            assert!(
                driver.subscribers(wire_a, 1).is_empty(),
                "SD must reject SubscribeEventgroup when no valid replacement association exists"
            );

            // 6. Legitimate gen 12 connects and registers `[A, B]`; old gen 10 exits cleanly
            // without disturbing gen 12; peer re-subscribes and receives real UDP + TCP notifications.
            let (tcp_writer_12, mut tcp_queue_12) =
                crate::async_gateway::Writer::channel_for_test();
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_12, 12);
            tcp_writer_10.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(10);
            let gen12_assocs = ctx.gateway().active_associations_for_domain(&domain.name);
            assert_eq!(gen12_assocs.get(&assoc_a), Some(&AssociationGeneration(12)));
            assert_eq!(gen12_assocs.get(&assoc_b), Some(&AssociationGeneration(12)));

            driver.sync_provider_associations(gen12_assocs);
            sd_peer_sock
                .send_to(&subscribe(4, 0x1234, target_a.port()), driver.local_addr())
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();
            assert_eq!(driver.subscribers(wire_a, 1).len(), 1);
            let reg_a12 = driver.subscribers(wire_a, 1)[0].0;
            let fail_a12 =
                notification_failure(ctx.gateway(), &domain.name, &api_a, reg_a12, &driver)
                    .expect("legitimate gen-12 subscription must resolve");

            let udp_msg = someipx_wire::Message {
                service_id: 0x1234,
                method_id: 0x8001,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: 0,
                payload: bytes::Bytes::from(vec![0x99; 16]),
            };
            ctx.gateway()
                .send_udp_notification(
                    &api_a,
                    &udp_msg,
                    false,
                    &[NotificationTarget {
                        address: target_a,
                        failures: vec![fail_a12.clone()],
                    }],
                    &val_a,
                )
                .unwrap();
            let udp_job = udp_queue.try_recv().unwrap();
            crate::async_gateway::flush_datagram_job_for_test(udp_job)
                .await
                .unwrap();
            let (n_udp, _) = rx_a.recv_from(&mut buf).unwrap();
            assert_eq!(n_udp, 32);
            assert_eq!(&buf[..4], &[0x12, 0x34, 0x80, 0x01]);
            assert_eq!(&buf[16..n_udp], &[0x99; 16]);

            let tcp_msg = someipx_wire::Message {
                service_id: 0x1234,
                method_id: 0x8002,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: 0,
                payload: bytes::Bytes::from(vec![0x88; 16]),
            };
            ctx.gateway()
                .send_tcp_notification(
                    &api_a,
                    &tcp_msg,
                    false,
                    &[NotificationTarget {
                        address: tcp_peer,
                        failures: vec![fail_a12],
                    }],
                    &val_a,
                )
                .unwrap();
            let tcp_job = tcp_queue_12.try_recv().unwrap();
            let mut tcp_wire = Vec::new();
            crate::async_gateway::flush_stream_job_for_test(&mut tcp_wire, tcp_job)
                .await
                .unwrap();
            assert_eq!(tcp_wire.len(), 32);
            assert_eq!(&tcp_wire[16..], &[0x88; 16]);

            // 7. Boundedness check: once all registrations unregister, active_tasks drops to 0.
            ctx.gateway().unregister_for_test(1);
            ctx.gateway().unregister_for_test(12);
            assert_eq!(ctx.gateway().active_task_count_for_test(), 0);
        })
        .await;
}

/// Regression test:
/// 1. Without any newer generation taking over a filtered service, same-generation
///    config restoration legitimately re-registers Service A while keeping Service B intact.
/// 2. When gen 11 takes over ONLY filtered Service A and exits, a late `[A, B]`
///    refresh by gen 10 stays blocked for A while Service B continues delivering.
#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_shared_writer_partial_takeover_after_filter_and_legitimate_same_gen_restore()
 {
    use someipx_config::Transport;
    use someipx_protocol::id::{AssociationGeneration, AssociationKey, ProviderTransport};
    use someipx_protocol::sd::{OfferConfig, OfferTiming, OfferedGroupSpec};
    use someipx_wire::protocol::message_type;
    use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};
    use std::net::UdpSocket;
    use std::time::Duration;

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();

            let iface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let text = format!(
                "schema_version = 1\n\
                 [[domains]]\n\
                 name = 'mixed-partial-takeover'\n\
                 interface = '{iface}'\n\
                 address = '127.0.0.1'\n\
                 [domains.discovery]\n\
                 target = '239.255.42.99:30490'\n\
                 local_port = 30490\n\
                 [[services]]\n\
                 domain = 'mixed-partial-takeover'\n\
                 service_id = 0x1234\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30510\n\
                 tcp_port = 30511\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n\
                 [[services]]\n\
                 domain = 'mixed-partial-takeover'\n\
                 service_id = 0x5678\n\
                 instance_id = 1\n\
                 major = 1\n\
                 minor = 0\n\
                 ttl_seconds = 10\n\
                 udp_port = 30510\n\
                 tcp_port = 30511\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8001\n\
                 transport = 'udp'\n\
                 groups = [1]\n\
                 [[services.events]]\n\
                 id = 0x8002\n\
                 transport = 'tcp'\n\
                 groups = [1]\n"
            );
            let document =
                someipx_config::ConfigDocument::parse("mixed-partial-takeover", &text).unwrap();
            let domain = document.domains[0].clone();
            let mut store = someipx_config::ConfigStore::new();
            store.attach("provider", vec![document.clone()]).unwrap();
            let effective = store.effective().clone();
            let svc_a = document.services[0].contract.key();
            let svc_b = document.services[1].contract.key();
            let cfg_a = effective.services[&svc_a].clone();
            let cfg_b = effective.services[&svc_b].clone();
            let both = vec![cfg_a.clone(), cfg_b.clone()];
            let api_b = api(&svc_b);
            let wire_a = wire(&svc_a);
            let wire_b = wire(&svc_b);

            let rx_b = UdpSocket::bind("127.0.0.1:0").unwrap();
            rx_b.set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            let target_b = rx_b.local_addr().unwrap();
            let tcp_peer: SocketAddr = "127.0.0.1:41284".parse().unwrap();
            let assoc_a = AssociationKey {
                service: wire_a,
                peer: tcp_peer,
                transport: ProviderTransport::Tcp,
            };
            let assoc_b = AssociationKey {
                service: wire_b,
                peer: tcp_peer,
                transport: ProviderTransport::Tcp,
            };

            let (udp_writer, mut udp_queue) = crate::async_gateway::Writer::channel_for_test();
            let (tcp_writer_10, _tcp_queue_10) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                &both,
                SocketAddr::from(([127, 0, 0, 1], 30510)),
                &Transport::Udp,
                &udp_writer,
                1,
            );
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_10, 10);

            let sd_peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sd_peer_sock
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut driver = DiscoveryDriver::bind(
                "127.0.0.1:0".parse().unwrap(),
                "239.255.42.99:30490".parse().unwrap(),
                16,
            )
            .unwrap();
            driver.set_offered_group_specs(
                wire_b,
                BTreeMap::from([(
                    1,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: false,
                    },
                )]),
            );
            driver
                .provide(
                    wire_b,
                    0,
                    10,
                    vec![
                        OptionValue::ipv4([127, 0, 0, 1], 30510, false, false),
                        OptionValue::ipv4([127, 0, 0, 1], 30511, true, false),
                    ],
                    vec![1],
                    OfferConfig {
                        schedule: OfferTiming {
                            initial_ms: 60_000,
                            repetition_base_ms: 100,
                            repetitions: 0,
                            cyclic_ms: 10_000,
                        },
                        response_min_ms: 0,
                        response_max_ms: 0,
                    },
                )
                .unwrap();
            driver.set_service_udp_ready(wire_b, true);
            driver.sync_provider_associations(
                ctx.gateway().active_associations_for_domain(&domain.name),
            );

            let mut sub_b =
                Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x5678, 1, 1, 1, 0, 10)
                    .unwrap();
            sub_b.first_count = 2;
            let pkt_b = Packet {
                reboot: true,
                unicast: true,
                entries: vec![sub_b],
                options: vec![
                    OptionValue::ipv4([127, 0, 0, 1], target_b.port(), false, false),
                    OptionValue::ipv4([127, 0, 0, 1], tcp_peer.port(), true, false),
                ],
            };
            sd_peer_sock
                .send_to(
                    &pkt_b.encode(1).unwrap().encode().unwrap(),
                    driver.local_addr(),
                )
                .unwrap();
            driver.poll(Duration::from_millis(500)).unwrap();
            let mut ack_buf = [0u8; 1500];
            let _ = sd_peer_sock.recv_from(&mut ack_buf).unwrap();

            let (prov_tx, mut prov_rx) = someipx_runtime::runtime_channel(32);
            let prov_session = state
                .attach_configured("partial-takeover-provider".into(), prov_tx, &document)
                .unwrap();
            state.set_domain_online(&domain.name, true);
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 1,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::RegisterEvent {
                        service: api_b.clone(),
                        event: 0x8001,
                    },
                },
            );
            let ev_b = match prov_rx.try_recv().unwrap() {
                someipx_ipc::ServerMessage::Result {
                    result: Ok(someipx_ipc::Reply::Handle { handle }),
                    ..
                } => handle,
                other => panic!("expected handle, got {other:?}"),
            };
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 2,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::RegisterEvent {
                        service: api_b.clone(),
                        event: 0x8002,
                    },
                },
            );
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 3,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::Provide {
                        service: api_b.clone(),
                    },
                },
            );
            state.handle(
                &prov_session,
                someipx_ipc::Request {
                    id: 4,
                    session: Some(*prov_session),
                    command: someipx_ipc::Command::Publish {
                        handle: ev_b,
                        payload: someipx_ipc::Payload::from(vec![0x66; 16]),
                        wire_prefix: None,
                    },
                },
            );
            let val_b = state
                .take_network_publications(&domain.name, 8, usize::MAX)
                .0
                .into_iter()
                .next()
                .unwrap()
                .validity;
            let reg_b = driver.subscribers(wire_b, 1)[0].0;
            let fail_b = notification_failure(ctx.gateway(), &domain.name, &api_b, reg_b, &driver)
                .expect("Service B gen-10 registration must resolve");

            // 1. Legitimate same-gen config restore without any newer generation takeover:
            // filter A -> restore [A, B] -> both A and B active under gen 10.
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_b),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_10,
                10,
            );
            assert!(
                !ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .contains_key(&assoc_a)
            );
            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_10, 10);
            let restored = ctx.gateway().active_associations_for_domain(&domain.name);
            assert_eq!(restored.get(&assoc_a), Some(&AssociationGeneration(10)));
            assert_eq!(restored.get(&assoc_b), Some(&AssociationGeneration(10)));
            assert!((fail_b.valid)());

            // 2. Now filter A, let gen 11 take over ONLY A and exit -> late refresh `[A, B]`
            // by gen 10 must keep A blocked while B stays active and delivers 32 bytes.
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_b),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_10,
                10,
            );
            let (tcp_writer_11, _tcp_queue_11) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_a),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_11,
                11,
            );
            assert_eq!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .get(&assoc_a),
                Some(&AssociationGeneration(11))
            );
            assert!((fail_b.valid)());
            tcp_writer_11.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(11);

            ctx.gateway()
                .register_for_test(&both, tcp_peer, &Transport::Tcp, &tcp_writer_10, 10);
            let after_partial = ctx.gateway().active_associations_for_domain(&domain.name);
            assert!(
                !after_partial.contains_key(&assoc_a),
                "filtered service A taken over by gen 11 must stay blocked after gen 11 exits"
            );
            assert_eq!(
                after_partial.get(&assoc_b),
                Some(&AssociationGeneration(10)),
                "unrelated service B on shared writer must remain active"
            );
            assert!((fail_b.valid)());

            let msg_b = someipx_wire::Message {
                service_id: 0x5678,
                method_id: 0x8001,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: 0,
                payload: bytes::Bytes::from(vec![0x66; 16]),
            };
            ctx.gateway()
                .send_udp_notification(
                    &api_b,
                    &msg_b,
                    false,
                    &[NotificationTarget {
                        address: target_b,
                        failures: vec![fail_b.clone()],
                    }],
                    &val_b,
                )
                .unwrap();
            let job_b = udp_queue.try_recv().unwrap();
            crate::async_gateway::flush_datagram_job_for_test(job_b)
                .await
                .unwrap();
            let mut buf = [0u8; 128];
            let (n_b, _) = rx_b.recv_from(&mut buf).unwrap();
            assert_eq!(n_b, 32);
            assert_eq!(&buf[..4], &[0x56, 0x78, 0x80, 0x01]);
            assert_eq!(&buf[16..n_b], &[0x66; 16]);

            ctx.gateway().unregister_for_test(1);
            ctx.gateway().unregister_for_test(10);
            assert_eq!(ctx.gateway().active_task_count_for_test(), 0);
        })
        .await;
}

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

#[tokio::test(flavor = "current_thread")]
async fn mixed_transport_three_gen_alternation_and_long_lived_writer_superseded_accounting() {
    use someipx_config::{ConfigStore, Transport};
    use someipx_protocol::id::{AssociationGeneration, AssociationKey, ProviderTransport};
    use someipx_runtime::Runtime;
    use std::sync::Arc;

    tokio::task::LocalSet::new()
        .run_until(async {
            let state = Arc::new(Runtime::new(71));
            let iface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let base_cfg = format!(
                r#"
schema_version = 1
[[domains]]
name = "ecu"
interface = "{iface}"
address = "127.0.0.1"
[[services]]
domain = "ecu"
service_id = 0x1001
instance_id = 1
major = 1
tcp_port = 31001
groups = [1]
[[services.events]]
id = 0x8001
transport = "tcp"
groups = [1]
[[services]]
domain = "ecu"
service_id = 0x1002
instance_id = 1
major = 1
tcp_port = 31001
groups = [1]
[[services.events]]
id = 0x8001
transport = "tcp"
groups = [1]
"#
            );
            let mut store = ConfigStore::new();
            let doc = someipx_config::ConfigDocument::parse("p2-stage2", &base_cfg).unwrap();
            store.attach("p2-stage2", vec![doc]).unwrap();
            let domain = store.effective().domains.get("ecu").unwrap().clone();
            let ctx = crate::context::WorkerContext::for_test(Arc::clone(&state));
            let peer: SocketAddr = "127.0.0.1:41001".parse().unwrap();

            let cfg_a = store
                .effective()
                .services
                .values()
                .find(|s| s.contract.service_id == 0x1001)
                .unwrap()
                .clone();
            let cfg_b = store
                .effective()
                .services
                .values()
                .find(|s| s.contract.service_id == 0x1002)
                .unwrap()
                .clone();
            let both = vec![cfg_a.clone(), cfg_b.clone()];
            let assoc_a = AssociationKey {
                service: someipx_protocol::id::ServiceKey {
                    service: 0x1001,
                    instance: 1,
                    major: 1,
                },
                peer,
                transport: ProviderTransport::Tcp,
            };
            let assoc_b = AssociationKey {
                service: someipx_protocol::id::ServiceKey {
                    service: 0x1002,
                    instance: 1,
                    major: 1,
                },
                peer,
                transport: ProviderTransport::Tcp,
            };

            // Part 1: Three-generation Writer alternation on same (peer, Tcp) with
            // interleaved A/B invalidation, out-of-order refresh, and exit.
            let (w1, _rx1) = crate::async_gateway::Writer::channel_for_test();
            let (w2, _rx2) = crate::async_gateway::Writer::channel_for_test();
            let (w3, _rx3) = crate::async_gateway::Writer::channel_for_test();

            // Gen 1 owns both A and B.
            ctx.gateway()
                .register_for_test(&both, peer, &Transport::Tcp, &w1, 1);
            // Gen 2 takes over A only; B remains with Gen 1.
            ctx.gateway()
                .register_for_test(std::slice::from_ref(&cfg_a), peer, &Transport::Tcp, &w2, 2);
            let active = ctx.gateway().active_associations_for_domain(&domain.name);
            assert_eq!(active.get(&assoc_a), Some(&AssociationGeneration(2)));
            assert_eq!(active.get(&assoc_b), Some(&AssociationGeneration(1)));
            assert_eq!(w1.superseded_len_for_test(), 1);

            // Gen 3 takes over B only; Gen 1 now superseded on both A & B, Gen 2 still owns A.
            ctx.gateway()
                .register_for_test(std::slice::from_ref(&cfg_b), peer, &Transport::Tcp, &w3, 3);
            let active = ctx.gateway().active_associations_for_domain(&domain.name);
            assert_eq!(active.get(&assoc_a), Some(&AssociationGeneration(2)));
            assert_eq!(active.get(&assoc_b), Some(&AssociationGeneration(3)));
            // Gen 3 registers B -> proactively marks every older live task on (peer, Tcp)
            // (both Gen 1 and Gen 2) as superseded for B so neither can later steal B.
            assert_eq!(w1.superseded_len_for_test(), 2);
            assert_eq!(w2.superseded_len_for_test(), 1);

            // Gen 2 exits; out-of-order late refresh by Gen 1 MUST NOT reclaim A or steal B.
            w2.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(2);
            ctx.gateway()
                .register_for_test(&both, peer, &Transport::Tcp, &w1, 1);
            let active = ctx.gateway().active_associations_for_domain(&domain.name);
            assert!(
                !active.contains_key(&assoc_a),
                "superseded gen 1 must not resurrect service A after gen 2 exits"
            );
            assert_eq!(
                active.get(&assoc_b),
                Some(&AssociationGeneration(3)),
                "superseded gen 1 must not disturb sibling service B owned by gen 3"
            );

            // Gen 3 takes over A as well, then exits; late refresh by Gen 2 MUST NOT reclaim A.
            ctx.gateway()
                .register_for_test(&both, peer, &Transport::Tcp, &w3, 3);
            w3.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(3);
            ctx.gateway()
                .register_for_test(std::slice::from_ref(&cfg_a), peer, &Transport::Tcp, &w2, 2);
            assert!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .is_empty()
            );
            w1.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(1);

            // Part 2: Long-lived connection Writer measuring `Writer.superseded`:
            // (a) Repeating the SAME service key 128 times stays strictly at 1 key.
            let (long_same, _rx_same) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway()
                .register_for_test(std::slice::from_ref(&cfg_a), peer, &Transport::Tcp, &long_same, 100);
            for gen_id in 101..229u64 {
                let (ephemeral, _rx_e) = crate::async_gateway::Writer::channel_for_test();
                ctx.gateway().register_for_test(
                    std::slice::from_ref(&cfg_a),
                    peer,
                    &Transport::Tcp,
                    &ephemeral,
                    gen_id,
                );
                ephemeral.mark_inactive_for_test();
                ctx.gateway().unregister_for_test(gen_id);
            }
            assert_eq!(
                long_same.superseded_len_for_test(),
                1,
                "repeating the same service key on a long-lived Writer deduplicates in superseded set"
            );
            long_same.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(100);
            drop(long_same);

            // (b) Rotating 128 DISTINCT service keys on a long-lived Writer records
            // peak = 128 keys (1 per distinct superseded service key) and reclaims
            // completely when the long-lived Writer exits.
            let (long_rot, _rx_rot) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway()
                .register_for_test(std::slice::from_ref(&cfg_b), peer, &Transport::Tcp, &long_rot, 500);
            let mut peak_superseded = 0usize;
            for idx in 0..128u16 {
                let mut distinct_cfg = cfg_a.clone();
                distinct_cfg.contract.service_id = 0x2000 + idx;
                let (ephemeral, _rx_e) = crate::async_gateway::Writer::channel_for_test();
                let gen_id = 501 + u64::from(idx);
                ctx.gateway().register_for_test(
                    std::slice::from_ref(&distinct_cfg),
                    peer,
                    &Transport::Tcp,
                    &ephemeral,
                    gen_id,
                );
                peak_superseded = peak_superseded.max(long_rot.superseded_len_for_test());
                ephemeral.mark_inactive_for_test();
                ctx.gateway().unregister_for_test(gen_id);
            }
            assert_eq!(peak_superseded, 128);
            assert_eq!(long_rot.superseded_len_for_test(), 128);
            long_rot.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(500);
            assert!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .is_empty()
            );
        })
        .await;
}

#[tokio::test]
async fn b2_writer_superseded_long_lived_rotation_restores_only_untaken_services() {
    use crate::async_gateway::MAX_WRITER_SUPERSEDED_KEYS;
    use someipx_config::{ConfigStore, Transport};
    use someipx_protocol::id::{AssociationGeneration, AssociationKey, ProviderTransport};
    use someipx_runtime::Runtime;
    use std::sync::Arc;

    tokio::task::LocalSet::new()
        .run_until(async {
            let state = Arc::new(Runtime::new(72));
            let iface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let base_cfg = format!(
                r#"
schema_version = 1
[[domains]]
name = "ecu"
interface = "{iface}"
address = "127.0.0.1"
[[services]]
domain = "ecu"
service_id = 0x1001
instance_id = 1
major = 1
tcp_port = 31002
groups = [1]
[[services.events]]
id = 0x8001
transport = "tcp"
groups = [1]
[[services]]
domain = "ecu"
service_id = 0x1002
instance_id = 1
major = 1
tcp_port = 31002
groups = [1]
[[services.events]]
id = 0x8001
transport = "tcp"
groups = [1]
"#
            );
            let mut store = ConfigStore::new();
            let doc = someipx_config::ConfigDocument::parse("writer-history", &base_cfg).unwrap();
            store.attach("writer-history", vec![doc]).unwrap();
            let domain = store.effective().domains.get("ecu").unwrap().clone();
            let ctx = crate::context::WorkerContext::for_test(Arc::clone(&state));
            let peer: SocketAddr = "127.0.0.1:41002".parse().unwrap();

            let cfg_a = store
                .effective()
                .services
                .values()
                .find(|s| s.contract.service_id == 0x1001)
                .unwrap()
                .clone();
            let cfg_b = store
                .effective()
                .services
                .values()
                .find(|s| s.contract.service_id == 0x1002)
                .unwrap()
                .clone();
            let assoc_b = AssociationKey {
                service: someipx_protocol::id::ServiceKey {
                    service: 0x1002,
                    instance: 1,
                    major: 1,
                },
                peer,
                transport: ProviderTransport::Tcp,
            };

            let (long_writer, _rx_long) = crate::async_gateway::Writer::channel_for_test();
            let weak_superseded = long_writer.superseded_weak_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_b),
                peer,
                &Transport::Tcp,
                &long_writer,
                1000,
            );
            let both = [cfg_a.clone(), cfg_b.clone()];
            let only_b = std::slice::from_ref(&cfg_b);
            let refresh = |table: &[someipx_config::EffectiveProvidedService]| {
                ctx.gateway()
                    .register_for_test(table, peer, &Transport::Tcp, &long_writer, 1000);
            };
            refresh(&both);
            refresh(only_b);
            for idx in 0..1024u16 {
                let mut distinct = cfg_a.clone();
                distinct.contract.service_id = 0x3000 + idx;
                let (ephemeral, _rx_e) = crate::async_gateway::Writer::channel_for_test();
                let gen_id = 1001 + u64::from(idx);
                ctx.gateway().register_for_test(
                    std::slice::from_ref(&distinct),
                    peer,
                    &Transport::Tcp,
                    &ephemeral,
                    gen_id,
                );
                ephemeral.mark_inactive_for_test();
                ctx.gateway().unregister_for_test(gen_id);
                if matches!(idx, 255 | 256 | 1023) {
                    refresh(&both);
                    let current = ctx.gateway().active_associations_for_domain(&domain.name);
                    assert_eq!(current.len(), 2, "filtered service was never taken over");
                    assert_eq!(current.get(&assoc_b), Some(&AssociationGeneration(1000)));
                    refresh(only_b);
                }
            }
            assert_eq!(long_writer.superseded_len_for_test(), 1024);
            let (capacity, bytes) = long_writer.superseded_storage_for_test();
            assert_eq!(bytes, 1024 * domain.name.len());
            eprintln!("writer history keys=1024 capacity={capacity} domain_bytes={bytes}");
            assert_eq!(ctx.gateway().active_task_count_for_test(), 1);

            let mut probe_table = vec![cfg_b.clone()];
            for sid in [0x3000u16, 0x30ff, 0x3100, 0x33ff] {
                let mut c = cfg_a.clone();
                c.contract.service_id = sid;
                probe_table.push(c);
            }
            ctx.gateway().register_for_test(
                &probe_table,
                peer,
                &Transport::Tcp,
                &long_writer,
                1000,
            );
            let active = ctx.gateway().active_associations_for_domain(&domain.name);
            assert_eq!(
                active.len(),
                1,
                "long-lived writer cannot resurrect a taken-over key"
            );
            assert_eq!(
                active.get(&assoc_b),
                Some(&AssociationGeneration(1000)),
                "healthy sibling must stay registered"
            );

            // A real takeover of B bars even a later same-generation refresh.
            let (takeover_b, _rx_tb) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_b),
                peer,
                &Transport::Tcp,
                &takeover_b,
                3000,
            );
            assert_eq!(long_writer.superseded_len_for_test(), 1025);
            takeover_b.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(3000);

            // Late refresh by long_writer cannot resurrect cfg_b either!
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_b),
                peer,
                &Transport::Tcp,
                &long_writer,
                1000,
            );
            assert!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .is_empty()
            );

            // Exact history is bounded even when every new registration is distinct.
            let (newer, _r) = crate::async_gateway::Writer::channel_for_test();
            let keys: Vec<_> = (1025..MAX_WRITER_SUPERSEDED_KEYS)
                .map(|i| {
                    let mut c = cfg_a.clone();
                    c.contract.service_id = 0x3000 + i as u16;
                    c
                })
                .collect();
            ctx.gateway()
                .register_for_test(&keys, peer, &Transport::Tcp, &newer, 4000);
            assert_eq!(
                long_writer.superseded_len_for_test(),
                MAX_WRITER_SUPERSEDED_KEYS
            );
            refresh(std::slice::from_ref(&cfg_a));
            assert!(long_writer.ready());
            ctx.gateway().register_for_test(
                &[probe_table[1].clone()],
                peer,
                &Transport::Tcp,
                &newer,
                4000,
            );
            assert!(long_writer.ready(), "duplicate at the limit");
            let mut extra = cfg_a.clone();
            extra.contract.service_id = 0x5000;
            ctx.gateway()
                .register_for_test(&[extra], peer, &Transport::Tcp, &newer, 4000);
            assert!(!long_writer.ready());
            ctx.gateway().unregister_for_test(4000);
            refresh(&both);
            assert!(
                ctx.gateway()
                    .active_associations_for_domain(&domain.name)
                    .is_empty()
            );
            // Final teardown releases strong & weak references completely.
            long_writer.mark_inactive_for_test();
            ctx.gateway().unregister_for_test(1000);
            assert_eq!(ctx.gateway().active_task_count_for_test(), 0);
            assert_eq!(weak_superseded.strong_count(), 1);
            drop(long_writer);
            assert_eq!(
                weak_superseded.strong_count(),
                0,
                "dropping last Writer handle must free SupersessionState completely"
            );
        })
        .await;
}
