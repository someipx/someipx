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
            let previous = receiver.period;
            receiver.active.insert(1);
            receiver.static_endpoint = Some(receiver.source);
            receiver.notification(
                &key,
                &remote.contract.events[0],
                true,
                None,
                vec![7].into(),
                &state,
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
            assert_ne!(current_period(&state, &key), Some(previous));
            while rx.try_recv().is_ok() {}
            // No reconcile has run: even the immediately arriving old packet or
            // queued ACK cannot activate/deliver to the replacement subscriber.
            let receiver = bridge.lanes[0].receivers.get_mut(&key).unwrap();
            receiver.notification(
                &key,
                &remote.contract.events[0],
                true,
                None,
                vec![8].into(),
                &state,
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
                vec![OptionValue::ipv4([127, 0, 0, 1], 30522, false, false)],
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
            assert_ne!(receiver.period, previous);
            assert!(receiver.known_fields.is_empty());
            assert!(receiver.pending.is_empty());
            assert!(receiver.active.is_empty());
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
            state.handle(&session,someipx_ipc::Request {id:1,session:Some(*session),command:someipx_ipc::Command::Use {service:api(&interface.key())}});
            let period = current_period(&state,&interface.key()).unwrap();
            let mut receiver = Receiver { period, udp, source, static_endpoint: Some(source), events: BTreeSet::from([32769,32770]), groups: BTreeSet::from([1]), field_subscribers: BTreeMap::new(), initial_consumers: BTreeMap::new(), active: BTreeSet::from([1]), consumers: BTreeSet::new(), known_fields: BTreeMap::new(), uncached_fields: BTreeSet::new(), missing_initials: BTreeMap::new(), field_events: BTreeSet::from([32769,32770]), confirmed_events: BTreeSet::from([32769,32770]), other_missing: BTreeSet::new(), retry_initial_at: BTreeMap::new(), pending: BTreeMap::new(), multicast: BTreeMap::new(), last_multicast_group: 0, failed_multicast: BTreeSet::new() };
            receiver.notification(&interface.key(), &interface.events[0], true, None, vec![1; STATIC_FIELD_CACHE_BYTES - STATIC_FIELD_CACHE_ENTRY_BYTES].into(), &state);
            assert_eq!(receiver.known_fields.len(), 1);
            receiver.notification(&interface.key(), &interface.events[1], true, None, vec![2].into(), &state);
            assert_eq!(receiver.known_fields.len(), 1);
            // Replacing a known value with one that cannot fit must discard
            // the old value; a late consumer must never see the stale sample.
            receiver.notification(&interface.key(), &interface.events[0], true, None, vec![3; STATIC_FIELD_CACHE_BYTES].into(), &state);
            assert!(receiver.known_fields.is_empty());
            receiver.notification(&interface.key(), &interface.events[0], true, None, vec![4].into(), &state);
            receiver.active.clear();
            receiver.retain_current_fields(&interface);
            assert!(receiver.known_fields.is_empty());
            receiver.notification(&interface.key(), &interface.events[0], true, None, vec![5].into(), &state);
            assert!(receiver.known_fields.is_empty(), "unconfirmed relationship cannot seed a replay");
            receiver.active.insert(1);
            receiver.events.insert(32771);
            receiver.retain_current_fields(&interface);
            let someipx_ipc::Reply::Handle {handle:subscription} = command(&state, &session,&mut rx,2,someipx_ipc::Command::Subscribe {service:api(&interface.key()),events:vec![32769,32770,32771]}) else {panic!()};
            receiver.known_fields.clear();
            receiver.uncached_fields = BTreeSet::from([32769,32770]);
            receiver.project_consumers(&interface.key(),&interface,&BTreeMap::from([(subscription,vec![32769,32770,32771])]),&state,true);
            let rejected:Vec<_>=std::iter::from_fn(||rx.try_recv().ok()).collect();
            assert!(rejected.iter().any(|message| matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription{state:SubscriptionState::Rejected,..}))));
            // An oversized first Field cannot be retained while the second is
            // missing. Merely seeing both once is not a complete initial set.
            receiver.notification(&interface.key(),&interface.events[0],true,None,vec![1;STATIC_FIELD_CACHE_BYTES+1].into(),&state);
            receiver.notification(&interface.key(),&interface.events[1],true,None,vec![2].into(),&state);
            assert!(receiver.missing_initials.contains_key(&subscription));
            assert!(rx.try_recv().is_err());
            receiver.notification(&interface.key(),&interface.events[0],true,None,vec![3].into(),&state);
            let messages:Vec<_>=std::iter::from_fn(||rx.try_recv().ok()).collect();
            assert!(messages.iter().any(|message|matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription{state:SubscriptionState::Active,..}))));
            let samples:Vec<_>=messages.iter().filter_map(|message|match message {someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Notification{event,payload,..})=>Some((*event,payload.as_slice())),_=>None}).collect();
            assert_eq!(samples,vec![(32770,&[2][..]),(32769,&[3][..])]);
            state.deliver_network_notification(api(&interface.key()),32771,None,vec![9].into(),None);
            assert!(rx.try_recv().is_err(),"a recovered Field cannot activate another unconfirmed eventgroup");
            // Dynamic recovery follows the actual 8 MiB stream allowance,
            // rather than the optional 2 MiB static replay cache.
            receiver.static_endpoint=None;
            receiver.known_fields.clear();
            receiver.missing_initials.insert(subscription,BTreeSet::from([32769]));
            state.network_subscription_status(&api(&interface.key()),&[32769],SubscriptionState::Rejected,Some(&BTreeSet::from([subscription])));
            while rx.try_recv().is_ok() {}
            receiver.notification(&interface.key(),&interface.events[0],true,None,vec![6;3*1024*1024].into(),&state);
            assert!(!receiver.missing_initials.contains_key(&subscription));
            assert!(std::iter::from_fn(||rx.try_recv().ok()).any(|message|matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Notification{payload,..}) if payload.len()==3*1024*1024)));
            assert!(receiver.known_fields.is_empty(),"recovery-only dynamic samples are released after delivery");
            let mut other_route=route.clone();
            other_route.interface.tcp_port=Some(30502);
            other_route.interface.events[1].transport=Transport::Tcp;
            other_route.tcp=Some("127.0.0.1:30502".parse().unwrap());
            let udp = secure_events::Receiver::unicast(ctx.clone(), domain,&other_route,None,Transport::Tcp,Rc::new(tokio::sync::Notify::new())).unwrap();
            let other = Receiver {period,udp,source,static_endpoint:None,events:BTreeSet::from([32770,32771]),groups:BTreeSet::from([1]),field_subscribers:BTreeMap::new(),initial_consumers:BTreeMap::new(),active:BTreeSet::from([1]),consumers:BTreeSet::new(),known_fields:BTreeMap::from([(32770,(None,vec![8].into()))]),uncached_fields:BTreeSet::new(),missing_initials:BTreeMap::new(),field_events:BTreeSet::from([32769,32770]),confirmed_events:BTreeSet::from([32770,32771]),other_missing:BTreeSet::new(),retry_initial_at:BTreeMap::new(),pending:BTreeMap::new(),multicast:BTreeMap::new(),last_multicast_group:0,failed_multicast:BTreeSet::new()};
            receiver.events=BTreeSet::from([32769]);
            receiver.confirmed_events=BTreeSet::from([32769]);
            receiver.missing_initials.insert(subscription,BTreeSet::from([32769,32770]));
            state.network_subscription_status(&api(&interface.key()),&[32769,32770,32771],SubscriptionState::Rejected,Some(&BTreeSet::from([subscription])));
            while rx.try_recv().is_ok() {}
            let mut bridge=Bridge::new(ctx.clone());
            bridge.lanes[0].receivers.insert(interface.key(),receiver);
            bridge.lanes[1].receivers.insert(interface.key(),other);
            bridge.project_other_initial_failures(1);
            let mut mixed=interface.clone(); mixed.events[2].groups=vec![1];
            bridge.lanes[1].receivers.get_mut(&interface.key()).unwrap().project_consumers(&interface.key(),&mixed,&BTreeMap::from([(subscription,vec![32769,32770,32771])]),&state,false);
            bridge.restore_shared_initials(&state);
            assert!(rx.try_recv().is_err(),"ordinary Events in another transport cannot mask a missing Field initial");
            bridge.lanes[0].receivers.get_mut(&interface.key()).unwrap().notification(&interface.key(),&interface.events[0],true,None,vec![7].into(),&state);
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
            let period=current_period(&state,&remote.contract.key()).unwrap();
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
    let members = vec![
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
    for transport in [Transport::Udp, Transport::Tcp] {
        let (supported, groups) =
            subscription_selection(&members, &BTreeSet::from([0x8002]), &transport);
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
            subscription_selection(&members, &BTreeSet::new(), &transport)
                .0
                .is_empty()
        );
    }
}
#[test]
fn overlapping_events_do_not_expand_network_groups() {
    let event = |id, groups| someipx_config::Event {
        e2e: None,
        id,
        groups,
        transport: Transport::Udp,
        tp_separation_time_us: None,
    };
    let members = vec![
        event(0x8001, vec![1]),
        event(0x8002, vec![1, 2]),
        event(0x8003, vec![2]),
    ];
    let (supported, groups) =
        subscription_selection(&members, &BTreeSet::from([0x8001]), &Transport::Udp);
    assert_eq!(groups, BTreeSet::from([1]));
    assert_eq!(supported, BTreeSet::from([0x8001, 0x8002]));
    let (_, groups) = subscription_selection(&members, &BTreeSet::from([0x8002]), &Transport::Udp);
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
            let pubs = state.take_network_publications(&domain.name, 8);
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
        .take_network_publications(&domain.name, 8)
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
                    .take_network_publications(&domain.name, 8)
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
                    .take_network_publications(&domain.name, 8)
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
        .take_network_publications(&domain.name, 8)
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
                .take_network_publications(&domain.name, 8)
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
                .take_network_publications(&domain.name, 8)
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
                    .take_network_publications(&domain.name, 8)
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
                .take_network_publications(&domain.name, 8)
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
