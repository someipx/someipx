use super::*;
fn command(
    state: &crate::execution::SharedState,
    session: someipx_ipc::Session,
    rx: &mut someipx_runtime::RuntimeReceiver,
    id: u64,
    command: someipx_ipc::Command,
) -> someipx_ipc::Reply {
    state.borrow_mut().handle(
        session.id,
        someipx_ipc::Request {
            id,
            session: Some(session),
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
    let _pool = crate::endpoint_pool::TEST_POOL.lock().await;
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
            crate::host::sample_interfaces().unwrap();
            let domain = &document.domains[0];
            let remote = &document.remote_services[0];
            let key = remote.contract.key();
            let service = api(&key);
            let mut store = someipx_config::ConfigStore::new();
            store.attach("interest", vec![document.clone()]).unwrap();
            let state = crate::execution::SharedState::new(someipx_runtime::Runtime::new(1));
            let (tx, mut rx) = someipx_runtime::runtime_channel(128);
            let session = state
                .borrow_mut()
                .attach_configured("interest".into(), tx, &document)
                .unwrap();
            state.borrow_mut().set_domain_online(&domain.name, true);
            let Reply::Handle { handle: old } = command(
                &state,
                session,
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
            let mut bridge = Bridge::new();
            let mut engine = DiscoveryEngine::bind(
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:9".parse().unwrap(),
                32,
            )
            .unwrap();
            bridge.reconcile(domain, store.effective(), &routes, &state, &mut engine);
            tokio::task::yield_now().await;
            bridge.reconcile(domain, store.effective(), &routes, &state, &mut engine);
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
                session,
                &mut rx,
                2,
                Command::Release { handle: old },
            );
            let Reply::Handle { handle: _ } = command(
                &state,
                session,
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
                &mut engine,
                &Event::Subscription {
                    key: wire(&key),
                    group: 1,
                    state: WireState::Active,
                },
            );
            assert!(rx.try_recv().is_err());
            let validator = bridge.acknowledgement_validator(&domain.name, state.clone());
            assert!(!validator(wire(&key), 1, &[]));
            bridge.reconcile(domain, store.effective(), &routes, &state, &mut engine);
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
    let _pool = crate::endpoint_pool::TEST_POOL.lock().await;
    tokio::task::LocalSet::new().run_until(async {
            crate::host::sample_interfaces().unwrap();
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
            let udp = secure_events::Receiver::unicast(domain, &route, None, Transport::Udp, Rc::new(tokio::sync::Notify::new())).unwrap();
            let state = crate::execution::SharedState::new(someipx_runtime::Runtime::new(1));
            let mut declaration = document.clone();
            declaration.remote_services.push(someipx_config::ConsumedServiceConfig { address: Some("127.0.0.1".parse().unwrap()), contract: interface.clone(), static_subscription: None });
            let (tx, mut rx) = someipx_runtime::runtime_channel(64);
            let session = state.borrow_mut().attach_configured("cache".into(), tx, &declaration).unwrap();
            state.borrow_mut().handle(session.id,someipx_ipc::Request {id:1,session:Some(session),command:someipx_ipc::Command::Use {service:api(&interface.key())}});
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
            let someipx_ipc::Reply::Handle {handle:subscription} = command(&state,session,&mut rx,2,someipx_ipc::Command::Subscribe {service:api(&interface.key()),events:vec![32769,32770,32771]}) else {panic!()};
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
            state.borrow_mut().deliver_network_notification(api(&interface.key()),32771,None,vec![9].into(),None);
            assert!(rx.try_recv().is_err(),"a recovered Field cannot activate another unconfirmed eventgroup");
            // Dynamic recovery follows the actual 8 MiB stream allowance,
            // rather than the optional 2 MiB static replay cache.
            receiver.static_endpoint=None;
            receiver.known_fields.clear();
            receiver.missing_initials.insert(subscription,BTreeSet::from([32769]));
            state.borrow_mut().network_subscription_status(&api(&interface.key()),&[32769],SubscriptionState::Rejected,Some(&BTreeSet::from([subscription])));
            while rx.try_recv().is_ok() {}
            receiver.notification(&interface.key(),&interface.events[0],true,None,vec![6;3*1024*1024].into(),&state);
            assert!(!receiver.missing_initials.contains_key(&subscription));
            assert!(std::iter::from_fn(||rx.try_recv().ok()).any(|message|matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Notification{payload,..}) if payload.len()==3*1024*1024)));
            assert!(receiver.known_fields.is_empty(),"recovery-only dynamic samples are released after delivery");
            let mut other_route=route.clone();
            other_route.interface.tcp_port=Some(30502);
            other_route.interface.events[1].transport=Transport::Tcp;
            other_route.tcp=Some("127.0.0.1:30502".parse().unwrap());
            let udp = secure_events::Receiver::unicast(domain,&other_route,None,Transport::Tcp,Rc::new(tokio::sync::Notify::new())).unwrap();
            let other = Receiver {period,udp,source,static_endpoint:None,events:BTreeSet::from([32770,32771]),groups:BTreeSet::from([1]),field_subscribers:BTreeMap::new(),initial_consumers:BTreeMap::new(),active:BTreeSet::from([1]),consumers:BTreeSet::new(),known_fields:BTreeMap::from([(32770,(None,vec![8].into()))]),uncached_fields:BTreeSet::new(),missing_initials:BTreeMap::new(),field_events:BTreeSet::from([32769,32770]),confirmed_events:BTreeSet::from([32770,32771]),other_missing:BTreeSet::new(),retry_initial_at:BTreeMap::new(),pending:BTreeMap::new(),multicast:BTreeMap::new(),last_multicast_group:0,failed_multicast:BTreeSet::new()};
            receiver.events=BTreeSet::from([32769]);
            receiver.confirmed_events=BTreeSet::from([32769]);
            receiver.missing_initials.insert(subscription,BTreeSet::from([32769,32770]));
            state.borrow_mut().network_subscription_status(&api(&interface.key()),&[32769,32770,32771],SubscriptionState::Rejected,Some(&BTreeSet::from([subscription])));
            while rx.try_recv().is_ok() {}
            let mut bridge=Bridge::new();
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
    let _pool = crate::endpoint_pool::TEST_POOL.lock().await;
    tokio::task::LocalSet::new().run_until(async {
            crate::host::sample_interfaces().unwrap();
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
            crate::endpoint_pool::prepare(&effective).unwrap();

            let domain = &effective.domains["receiver-capacity"];
            let routes: BTreeMap<_,_> = effective.remote_services.iter().map(|(key,remote)|(key.clone(),Route::from_config(remote).unwrap())).collect();
            let state = crate::execution::SharedState::new(someipx_runtime::Runtime::new(1));
            let (tx,mut rx) = someipx_runtime::runtime_channel(1024);
            let owner=state.borrow_mut().attach("capacity".into(),tx).unwrap();
            let mut handles=Vec::new();
            for (index,key) in routes.keys().enumerate() {
                let someipx_ipc::Reply::Handle{handle}=command(&state,owner,&mut rx,1+index as u64,someipx_ipc::Command::Subscribe{service:api(key),events:vec![32769]}) else {panic!()};
                handles.push(handle);
            }
            let mut engine=DiscoveryEngine::bind("127.0.0.1:0".parse().unwrap(),"127.0.0.1:9".parse().unwrap(),1024).unwrap();
            let mut bridge=Bridge::new();
            bridge.reconcile(domain,&effective,&routes,&state,&mut engine);
            assert_eq!(bridge.lanes[0].receivers.len(),EVENT_RECEIVERS);
            let rejected: Vec<_> = std::iter::from_fn(||rx.try_recv().ok()).filter_map(|message|match message {
                someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription{handle,state:SubscriptionState::Rejected})=>Some(handle),_=>None}).collect();
            assert_eq!(rejected,vec![handles[EVENT_RECEIVERS]]);
            command(&state,owner,&mut rx,200,someipx_ipc::Command::Release{handle:handles[0]});
            tokio::time::timeout(std::time::Duration::from_secs(5),async {
                let mut retry = tokio::time::interval(std::time::Duration::from_millis(10));
                loop {
                    bridge.reconcile(domain,&effective,&routes,&state,&mut engine);
                    if bridge.lanes[0].receivers.len()==EVENT_RECEIVERS && bridge.lanes[0].receivers.contains_key(routes.keys().last().unwrap()) {break;}
                    retry.tick().await;
                }
            }).await.unwrap_or_else(|error|panic!("{error}; receivers={}; local_errors={:?}; snapshot={}",bridge.lanes[0].receivers.len(),bridge.lanes[0].receivers.values().filter_map(|receiver|receiver.udp.local_addr().err()).take(5).collect::<Vec<_>>(),state.borrow().connections().snapshot()));
            tokio::time::timeout(std::time::Duration::from_secs(2),async {
                while bridge.lanes[0].receivers[routes.keys().last().unwrap()].udp.local_addr().is_err() {tokio::task::yield_now().await;}
            }).await.unwrap();
            assert_eq!(bridge.lanes[0].receivers.len(),EVENT_RECEIVERS);
            assert!(bridge.lanes[0].receivers.contains_key(routes.keys().last().unwrap()));
            assert!(!bridge.lanes[0].receivers.contains_key(routes.keys().next().unwrap()));
            assert!(std::iter::from_fn(||rx.try_recv().ok()).any(|message|matches!(message,
                someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription{handle,state:SubscriptionState::Active}) if handle==handles[EVENT_RECEIVERS])));
            state.borrow_mut().disconnect(owner.id);
            bridge.reconcile(domain,&effective,&routes,&state,&mut engine);
            assert!(bridge.lanes[0].receivers.is_empty());
            assert!(bridge.lanes[0].reconnect_after.is_empty());
            crate::endpoint_pool::prepare(&someipx_config::EffectiveConfig::default()).unwrap();

        }).await;
}

#[tokio::test(flavor = "current_thread")]
async fn exhausted_client_prefix_rejects_a_new_notification_interest() {
    let _pool = crate::endpoint_pool::TEST_POOL.lock().await;
    tokio::task::LocalSet::new().run_until(async {
            crate::host::sample_interfaces().unwrap();
            let text=format!("schema_version=1\n[[domains]]\nname='prefix-exhaustion'\ninterface='{}'\naddress='127.0.0.1'\nclient_id_prefix={{value=27428,bits=15}}\n[[remote_services]]\naddress='127.0.0.1'\ndomain='prefix-exhaustion'\nservice_id=61003\ninstance_id=1\nmajor=1\nudp_port=30503\ngroups=[1]\n[[remote_services.events]]\nid=32769\ntransport='udp'\ngroups=[1]\n",if cfg!(target_os="macos") {"lo0"} else {"lo"});
            let document=someipx_config::ConfigDocument::parse("prefix-exhaustion",&text).unwrap();
            let domain=&document.domains[0];
            let remote=&document.remote_services[0];
            let mut held=Vec::new();
            for service_id in [61001,61002] {
                let mut interface=remote.contract.clone();interface.service_id=service_id;
                let route=Route { static_subscription: None,interface,udp:Some(SocketAddr::from(([127,0,0,1],service_id-30000))),tcp:None};
                held.push(crate::outbound::Notifications::connect(domain,&route,None,Transport::Udp,Rc::new(tokio::sync::Notify::new())).unwrap());
            }
            let mut store=someipx_config::ConfigStore::new();store.attach("client",vec![document.clone()]).unwrap();
            let state=crate::execution::SharedState::new(someipx_runtime::Runtime::new(1));
            let(tx,mut rx)=someipx_runtime::runtime_channel(32);
            let session=state.borrow_mut().attach_configured("client".into(),tx,&document).unwrap();
            let declaration=someipx_config::ConfigDocument {schema_version:1,domains:document.domains.clone(),services:vec![remote.contract.clone().into()],remote_services:vec![],security_profiles:vec![],source:"proxy".into()};
            let(tx,_proxy_rx)=someipx_runtime::runtime_channel(32);
            let service=api(&remote.contract.key());
            state.borrow_mut().handle(session.id,someipx_ipc::Request {id:1,session:Some(session),command:someipx_ipc::Command::Use {service:service.clone()}});
            let period=current_period(&state,&remote.contract.key()).unwrap();
            let proxy=state.borrow_mut().attach_remote_proxy("proxy".into(),tx,&declaration,period).unwrap();
            state.borrow_mut().set_domain_online(&domain.name,true);
            state.borrow_mut().discovery_status(service.clone(),true);
            for (owner,id,command) in [(proxy,1,someipx_ipc::Command::Provide {service:service.clone()}),(session,1,someipx_ipc::Command::Use {service:service.clone()}),(session,2,someipx_ipc::Command::Subscribe {service:service.clone(),events:vec![32769]})] {
                state.borrow_mut().handle(owner.id,someipx_ipc::Request {id,session:Some(owner),command});
            }
            let routes=BTreeMap::from([(remote.contract.key(),Route::from_config(remote).unwrap())]);
            let mut bridge=Bridge::new();
            let mut engine=DiscoveryEngine::bind("127.0.0.1:0".parse().unwrap(),"127.0.0.1:9".parse().unwrap(),32).unwrap();
            bridge.reconcile(domain,store.effective(),&routes,&state,&mut engine);
            let mut rejected=false;
            while let Ok(message)=rx.try_recv() {
                rejected |= matches!(message,someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Subscription {state:SubscriptionState::Rejected,..}));
            }
            assert!(rejected,"namespace exhaustion must explicitly reject the subscription");
            assert!(crate::outbound::Notifications::connect(domain,&Route::from_config(remote).unwrap(),None,Transport::Udp,Rc::new(tokio::sync::Notify::new())).is_err());
            drop(held);
        }).await;
}
#[test]
fn ack_multicast_requires_real_plain_udp() {
    let multicast = [OptionValue::ipv4([239, 255, 42, 1], 30500, false, true)];
    let mut plan = ReadySubscription {
        endpoints: Vec::new(),
        associations: Vec::new(),
        multicast: false,
    };
    // TLS/DTLS cannot become a multicast subscriber merely because DTLS
    // uses an underlying UDP endpoint. Their ordinary unicast ACK is valid.
    assert!(plan.accepts_ack(&[]));
    assert!(!plan.accepts_ack(&multicast));
    // A mixed UDP+TCP/TLS group can multicast its plain UDP events while
    // retaining its established stream association for stream events.
    plan.multicast = true;
    assert!(plan.accepts_ack(&[]));
    assert!(plan.accepts_ack(&multicast));
    let changed = [OptionValue::ipv4([239, 255, 42, 2], 30501, false, true)];
    assert!(plan.accepts_ack(&changed));
}
#[test]
fn selecting_one_transport_preserves_all_endpoints_of_the_shared_group() {
    let members = vec![
        someipx_config::Event {
            e2e: None,
            id: 0x8001,
            groups: vec![1],
            transport: Transport::Udp,
        },
        someipx_config::Event {
            e2e: None,
            id: 0x8002,
            groups: vec![1],
            transport: Transport::Tcp,
        },
        someipx_config::Event {
            e2e: None,
            id: 0x8003,
            groups: vec![2],
            transport: Transport::Udp,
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
