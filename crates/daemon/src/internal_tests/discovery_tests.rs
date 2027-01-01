use super::*;

fn template(udp: bool, tcp: bool) -> someipx_config::ServiceContract {
    let methods: Vec<_> = [(udp, 1, "udp"), (tcp, 2, "tcp")]
        .into_iter()
        .filter(|(required, _, _)| *required)
        .map(|(_, id, transport)| serde_json::json!({"id": id, "transport":transport}))
        .collect();
    serde_json::from_value(serde_json::json!({
        "methods": methods, "domain": "test", "service_id": 4660, "instance_id": 1, "major": 1,
        "udp_port": udp.then_some(30500),
        "tcp_port": tcp.then_some(30501)
    }))
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn domain_workers_replace_static_and_sd_bridges_after_missed_network_transition() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let actual = someipx_platform::interfaces().unwrap();
            let interface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let free_port = || {
                std::net::UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port()
            };
            for sd in [false, true] {
                let discovery = if sd {
                    let sd_port = free_port();
                    format!(
                        "[domains.discovery]\nlocal_port={}\ntarget='239.255.47.11:{}'\n",
                        sd_port, sd_port
                    )
                } else {
                    String::new()
                };
                let document = someipx_config::ConfigDocument::parse(
                    "network-period",
                    &format!(
                        r#"schema_version=1
[[domains]]
name="network-period"
interface="{interface}"
address="127.0.0.1"
{discovery}
[[remote_services]]
address="127.0.0.1"
domain="network-period"
service_id=4660
instance_id=1
major=1
udp_port={}
groups=[1]
static_subscription={{groups=[1],local_endpoint="239.255.47.12:{}"}}
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
"#,
                        free_port(),
                        free_port()
                    ),
                )
                .unwrap();
                let domain = document.domains[0].clone();
                let mut store = ConfigStore::new();
                store
                    .attach("network-period", vec![document.clone()])
                    .unwrap();
                let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
                let ctx = crate::context::WorkerContext::for_test(state.clone());
                ctx.host().observe_for_test(actual.clone());
                ctx.endpoints().prepare(store.effective()).unwrap();
                let configs = Rc::new(RefCell::new(store));
                let (tx, _rx) = someipx_runtime::runtime_channel(128);
                let session = state
                    .attach_configured("network-period".into(), tx, &document)
                    .unwrap();
                state.set_domain_online(&domain.name, true);
                let service = api(&document.remote_services[0].key());
                state.handle(
                    &session,
                    someipx_ipc::Request {
                        id: 1,
                        session: Some(*session),
                        command: someipx_ipc::Command::Subscribe {
                            service,
                            events: vec![32769],
                        },
                    },
                );
                let (shutdown, stop) = tokio::sync::watch::channel(false);
                let (routes_tx, _) = tokio::sync::watch::channel(0u64);
                let (_cfg_tx, cfg_rx) = tokio::sync::watch::channel(0u64);
                let worker = start(
                    ctx.clone(),
                    configs.clone(),
                    Rc::new(RefCell::new(BTreeMap::new())),
                    routes_tx,
                    cfg_rx,
                    stop,
                );
                let control = if sd { "discovery" } else { "static_control" };
                let ids =
                    |state: &std::sync::Arc<someipx_runtime::Runtime>| -> BTreeMap<String, u64> {
                        state.connections().snapshot()["active"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter(|entry| {
                                entry["domain"] == domain.name
                                    && (entry["role"] == control
                                        || entry["role"] == "event_multicast")
                            })
                            .map(|entry| {
                                (
                                    entry["role"].as_str().unwrap().to_owned(),
                                    entry["id"].as_u64().unwrap(),
                                )
                            })
                            .collect()
                    };
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
                let old = loop {
                    let found = ids(&state);
                    if found.len() == 2 {
                        break found;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "initial bridge: {:?}",
                        state.connections().snapshot()
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                };
                let old_generation = ctx.host().generation(&domain).unwrap();
                // The manager sees only the final identical address list, not
                // the intermediate disappearance already sampled by host.
                let absent = actual
                    .iter()
                    .filter(|a| !(a.interface == interface && a.address == domain.address))
                    .cloned()
                    .collect();
                ctx.host().observe_for_test(absent);
                ctx.host().observe_for_test(actual.clone());
                assert_ne!(ctx.host().generation(&domain), Some(old_generation));
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
                loop {
                    // Pool may need the old Bridge to drop before it can rebind.
                    let _ = ctx.endpoints().refresh(
                        configs.borrow_mut().effective(),
                        &ctx.host().interface_snapshot(),
                    );
                    let new = ids(&state);
                    if new.len() == 2 && new.iter().all(|(role, id)| old.get(role) != Some(id)) {
                        break;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "old={old:?}, current={new:?}"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                shutdown.send(true).unwrap();
                worker.await.unwrap();
                assert!(ids(&state).is_empty());
                configs.borrow_mut().detach("network-period").unwrap();
                ctx.endpoints()
                    .prepare(configs.borrow_mut().effective())
                    .unwrap();
            }
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn rejected_discovery_recovers_from_live_offer_and_routes_only_after_admission() {
    tokio::task::LocalSet::new()
        .run_until(async {
            use someipx_ipc::{Command, Event as ApiEvent, Reply, Request, ServerMessage};
            use someipx_wire::sd::{Entry, Packet, entry_type};
            let actual = someipx_platform::interfaces().unwrap();
            let control = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let sd_port = std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let interface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let document = someipx_config::ConfigDocument::parse(
                "discovery-cache",
                &format!(
                    r#"
schema_version=1
[[domains]]
name="discovery-cache"
interface="{interface}"
address="127.0.0.1"
[domains.discovery]
local_port={sd_port}
target="239.255.47.15:{sd_port}"
[[remote_services]]
address="127.0.0.1"
domain="discovery-cache"
service_id=4660
instance_id=1
major=1
udp_port=30501
[[remote_services.methods]]
id=1
transport="udp"
"#
                ),
            )
            .unwrap();
            let domain = document.domains[0].clone();
            let target = document.remote_services[0].key();
            let mut store = ConfigStore::new();
            store
                .attach("discovery-cache", vec![document.clone()])
                .unwrap();
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = crate::context::WorkerContext::for_test(state.clone());
            ctx.host().observe_for_test(actual);
            ctx.endpoints().prepare(store.effective()).unwrap();
            let configs = Rc::new(RefCell::new(store));
            let (tx, mut rx) = someipx_runtime::runtime_channel(128);
            let session = state
                .attach_configured("discovery-cache".into(), tx, &document)
                .unwrap();
            let filler = ApiService {
                domain: "occupied".into(),
                service_id: 9,
                instance_id: 0,
                major: 1,
            };
            for instance in 0..MAX_DISCOVERED_SERVICES {
                let mut key = filler.clone();
                key.instance_id = instance as u16;
                state.discovered(key, 0, true).unwrap();
            }
            for (id, command) in [
                (
                    1,
                    Command::Use {
                        service: api(&target),
                    },
                ),
                (
                    2,
                    Command::Find {
                        domain: domain.name.clone(),
                        service_id: 4660,
                        instance_id: None,
                        major: None,
                        minor: None,
                    },
                ),
            ] {
                state.handle(
                    &session,
                    Request {
                        id,
                        session: Some(*session),
                        command,
                    },
                );
            }
            while rx.try_recv().is_ok() {}
            let routes = Rc::new(RefCell::new(BTreeMap::new()));
            let (shutdown, stop) = tokio::sync::watch::channel(false);
            let (routes_tx, _) = tokio::sync::watch::channel(0u64);
            let (_cfg_tx, cfg_rx) = tokio::sync::watch::channel(0u64);
            let worker = start(
                ctx.clone(),
                configs.clone(),
                routes.clone(),
                routes_tx,
                cfg_rx,
                stop,
            );
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while !state.connections().snapshot()["active"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["role"] == "discovery" && row["domain"] == domain.name)
            {
                assert!(tokio::time::Instant::now() < deadline);
                tokio::task::yield_now().await;
            }
            let offer = |ttl, session_id| {
                let mut entry = Entry::service(entry_type::OFFER_SERVICE, 4660, 1, 1, 3, ttl);
                entry.first_option = 1;
                entry.first_count = 1;
                let mut sd_endpoint = OptionValue::ip(
                    control.local_addr().unwrap().ip(),
                    control.local_addr().unwrap().port(),
                    false,
                    false,
                );
                sd_endpoint.kind = option_type::IPV4_SD_ENDPOINT;
                let packet = Packet {
                    reboot: true,
                    unicast: true,
                    entries: vec![entry],
                    options: vec![
                        sd_endpoint,
                        OptionValue::ipv4([127, 0, 0, 1], 30501, false, false),
                    ],
                };
                control
                    .send_to(
                        &packet.encode(session_id).unwrap().encode().unwrap(),
                        ("127.0.0.1", sd_port),
                    )
                    .unwrap();
            };
            offer(20, 1);
            // Observe actual input processing, not an arbitrary settling delay.
            let mut operation = 3;
            loop {
                state.handle(
                    &session,
                    Request {
                        id: operation,
                        session: Some(*session),
                        command: Command::Snapshot,
                    },
                );
                operation += 1;
                let mut received = false;
                while let Ok(message) = rx.try_recv() {
                    match message {
                        ServerMessage::Result {
                            result: Ok(Reply::Snapshot { value }),
                            ..
                        } => {
                            received =
                                value["diagnostics"]["sd"][&domain.name]["deferred_instances"] == 1
                        }
                        ServerMessage::Event(ApiEvent::Discovered {
                            available: true, ..
                        }) => panic!("rejected Offer was announced"),
                        _ => {}
                    }
                }
                if received {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(!routes.borrow().contains_key(&target));
            state.discovered(filler, 0, false).unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut announcements = 0;
            loop {
                while let Ok(message) = rx.try_recv() {
                    if matches!(
                        message,
                        ServerMessage::Event(ApiEvent::Discovered {
                            minor: 3,
                            available: true,
                            ..
                        })
                    ) {
                        announcements += 1;
                    }
                }
                if routes.borrow().contains_key(&target) && announcements == 1 {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "live Offer was not retried"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // A subsequent Find replays precisely the version admitted above.
            state.handle(
                &session,
                Request {
                    id: operation,
                    session: Some(*session),
                    command: Command::Find {
                        domain: domain.name.clone(),
                        service_id: 4660,
                        instance_id: None,
                        major: None,
                        minor: None,
                    },
                },
            );
            assert!(matches!(
                rx.try_recv(),
                Ok(ServerMessage::Event(ApiEvent::Discovered {
                    minor: 3,
                    available: true,
                    ..
                }))
            ));
            offer(0, 2);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                if matches!(
                    rx.try_recv(),
                    Ok(ServerMessage::Event(ApiEvent::Discovered {
                        minor: 3,
                        available: false,
                        ..
                    }))
                ) {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "StopOffer did not revoke admission"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(!routes.borrow().contains_key(&target));
            shutdown.send(true).unwrap();
            worker.await.unwrap();
            configs.borrow_mut().detach("discovery-cache").unwrap();
            ctx.endpoints()
                .prepare(configs.borrow_mut().effective())
                .unwrap();
        })
        .await;
}
#[test]
fn final_provider_snapshot_replaces_incarnation_and_definition_without_disturbing_other_services() {
    use someipx_wire::sd::{Entry, Packet, entry_type};
    use std::net::UdpSocket;
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let group = std::net::Ipv4Addr::new(239, 255, 43, 81);
    let multicast = someipx_platform::bind_reusable_udp(
        std::net::SocketAddr::from((group, 0)),
        interface,
        someipx_config::SocketTuning::new(
            someipx_config::SocketBuffers::default().udp(),
            someipx_config::SocketQos::default(),
        ),
    )
    .unwrap();
    multicast
        .join_multicast_v4(&group, &std::net::Ipv4Addr::LOCALHOST)
        .unwrap();
    multicast
        .set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let port = multicast.local_addr().unwrap().port();
    let mut driver = DiscoveryDriver::bind(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        std::net::SocketAddr::from((group, port)),
        32,
    )
    .unwrap();
    let domain: Domain = serde_json::from_value(serde_json::json!({"name":"test",
            "interface":if cfg!(target_os="macos") {"lo0"} else {"lo"},"address":"127.0.0.1"}))
    .unwrap();
    let mut service = someipx_config::EffectiveProvidedService::from(template(true, false));
    service.udp_port = Some(30300);
    service.groups = Some(vec![1]);
    service.events = vec![someipx_config::Event {
        e2e: None,
        id: 32769,
        transport: someipx_config::Transport::Udp,
        groups: vec![1],
        tp_separation_time_us: None,
    }];
    let policy = someipx_config::OfferTiming {
        initial_delay_min_ms: 0,
        initial_delay_max_ms: 0,
        repetitions: 0,
        ..Default::default()
    };
    service.offer_timing = policy;
    let first = service.key();
    let mut second = service.clone();
    second.service_id += 1;
    second.udp_port = Some(30301);
    let second_key = second.key();
    let mut desired = BTreeMap::from([
        (first.clone(), (LocalOfferPeriod(11), service.clone(), true)),
        (second_key.clone(), (LocalOfferPeriod(12), second, true)),
    ]);
    let mut offered = NetworkOfferTracker::new();
    let packets = |peer: &UdpSocket| {
        let mut result = Vec::new();
        let mut bytes = [0; 2048];
        while let Ok((n, _)) = peer.recv_from(&mut bytes) {
            result.push(
                Packet::decode(
                    &someipx_wire::Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
                    64,
                    64,
                )
                .unwrap(),
            );
        }
        result
    };
    reconcile_offers(&domain, true, &desired, &mut offered, &mut driver);
    driver.poll(Duration::from_millis(1)).unwrap();
    packets(&multicast);
    let subscribe = |driver: &mut DiscoveryDriver, key: &ServiceKey, sequence| {
        let mut entry = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP,
            key.service_id,
            key.instance_id,
            key.major,
            1,
            3,
            20,
        )
        .unwrap();
        entry.first_count = 1;
        let request = Packet {
            reboot: true,
            unicast: true,
            entries: vec![entry],
            options: vec![OptionValue::ipv4(
                [127, 0, 0, 1],
                peer.local_addr().unwrap().port(),
                false,
                false,
            )],
        };
        peer.send_to(
            &request.encode(sequence).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
        driver.poll(Duration::from_millis(10)).unwrap();
        packets(&peer);
    };
    subscribe(&mut driver, &first, 1);
    subscribe(&mut driver, &second_key, 2);
    assert_eq!(driver.subscribers(wire(&first), 1).len(), 1);
    assert_eq!(driver.subscribers(wire(&second_key), 1).len(), 1);
    // The worker sees only the final nonempty snapshot, not an intermediate
    // withdraw. An incarnation change still retires the old registration.
    let replacement = desired.get_mut(&first).unwrap();
    replacement.0 = LocalOfferPeriod(22);
    replacement.1.udp_port = Some(30302);
    replacement.1.ttl_seconds = 7;
    replacement.1.offer_timing.cyclic_offer_ms = 200;
    replacement.2 = false;
    reconcile_offers(&domain, true, &desired, &mut offered, &mut driver);
    assert!(
        !offered.is_offered(&wire(&first)),
        "do not announce a replacement before its UDP sender is ready"
    );
    assert!(driver.subscribers(wire(&first), 1).is_empty());
    assert_eq!(driver.subscribers(wire(&second_key), 1).len(), 1);
    let stopped = packets(&multicast);
    assert!(stopped.iter().any(|packet| {
        packet
            .entries
            .iter()
            .any(|entry| entry.service == first.service_id && entry.ttl == 0)
    }));
    assert!(!stopped.iter().any(|packet| {
        packet
            .entries
            .iter()
            .any(|entry| entry.service == second_key.service_id)
    }));
    desired.get_mut(&first).unwrap().2 = true;
    reconcile_offers(&domain, true, &desired, &mut offered, &mut driver);
    driver.poll(Duration::from_millis(1)).unwrap();
    let announcements = packets(&multicast);
    let announced = announcements
        .iter()
        .flat_map(|packet| packet.entries.iter().map(move |entry| (packet, entry)))
        .find(|(_, entry)| {
            entry.kind == entry_type::OFFER_SERVICE
                && entry.service == first.service_id
                && entry.ttl > 0
        })
        .unwrap();
    assert_eq!(announced.1.ttl, 7);
    assert_eq!(
        announced.0.options[announced.1.first_option as usize]
            .endpoint()
            .unwrap()
            .1,
        30302
    );
    assert_eq!(
        offered.offered_period(&wire(&first)),
        Some(LocalOfferPeriod(22))
    );
    // A definition change also matters when the local incarnation remains.
    subscribe(&mut driver, &first, 3);
    desired.get_mut(&first).unwrap().1.udp_port = Some(30303);
    desired
        .get_mut(&first)
        .unwrap()
        .1
        .offer_timing
        .cyclic_offer_ms = 300;
    reconcile_offers(&domain, true, &desired, &mut offered, &mut driver);
    assert!(driver.subscribers(wire(&first), 1).is_empty());
    assert_eq!(driver.subscribers(wire(&second_key), 1).len(), 1);
    driver.poll(Duration::from_millis(1)).unwrap();
    let updated = packets(&multicast);
    assert!(
        updated
            .iter()
            .flat_map(|packet| packet.options.iter())
            .any(|option| option.endpoint().unwrap().1 == 30303)
    );
    assert!(!updated.iter().any(|packet| {
        packet
            .entries
            .iter()
            .any(|entry| entry.service == second_key.service_id)
    }));
    assert_eq!(
        offered
            .offered_spec(&wire(&first))
            .unwrap()
            .offer_timing
            .cyclic_offer_ms,
        300
    );
}
#[test]
fn live_offer_replaces_static_delivery_instead_of_retaining_bypass() {
    let mut static_template = someipx_config::ConsumedServiceConfig {
        contract: template(true, false),
        address: Some("127.0.0.2".parse().unwrap()),
        static_subscription: None,
    };
    static_template.static_subscription = Some(
        serde_json::from_value(serde_json::json!({
            "groups": [1], "local_endpoint": "127.0.0.1:30502"
        }))
        .unwrap(),
    );
    let route = offered_route(
        &static_template,
        "127.0.0.1".parse().unwrap(),
        0,
        &[OptionValue::ipv4([127, 0, 0, 2], 30503, false, false)],
    )
    .unwrap();
    assert_eq!(route.udp, Some("127.0.0.2:30503".parse().unwrap()));
    assert!(route.static_subscription.is_none());
    assert!(static_template.static_subscription.is_some());
}
#[test]
fn all_member_transports_are_required_before_route_is_ready() {
    let udp = OptionValue::ipv4([127, 0, 0, 1], 30502, false, false);
    let tcp = OptionValue::ipv4([127, 0, 0, 1], 30503, true, false);
    let local = "127.0.0.1".parse().unwrap();
    let both = template(true, true);
    assert!(offered_route(&both, local, 9, std::slice::from_ref(&udp)).is_none());
    assert!(offered_route(&both, local, 9, std::slice::from_ref(&tcp)).is_none());
    let route = offered_route(&both, local, 9, &[tcp, udp]).unwrap();
    assert_eq!(route.interface.udp_port, Some(30502));
    assert_eq!(route.interface.tcp_port, Some(30503));
    assert_eq!(route.interface.minor, 9);
}

#[test]
fn known_unused_transport_cannot_select_or_conflict_with_required_address() {
    let options = [
        OptionValue::ipv4([127, 0, 0, 2], 30501, true, false),
        OptionValue::ipv4([127, 0, 0, 1], 30502, false, false),
    ];
    let route = offered_route(
        &template(true, false),
        "127.0.0.1".parse().unwrap(),
        1,
        &options,
    )
    .unwrap();
    assert_eq!(
        route.udp.unwrap().ip(),
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(route.interface.udp_port, Some(30502));
    assert_eq!(route.interface.tcp_port, None);
}

#[test]
fn unsupported_family_does_not_satisfy_required_transport() {
    let options = [
        OptionValue::ip("::1".parse().unwrap(), 30501, true, false),
        OptionValue::ipv4([127, 0, 0, 1], 30502, false, false),
    ];
    assert!(
        offered_route(
            &template(true, true),
            "127.0.0.1".parse().unwrap(),
            1,
            &options
        )
        .is_none()
    );
    assert!(
        offered_route(
            &template(true, false),
            "127.0.0.1".parse().unwrap(),
            1,
            &options
        )
        .is_some()
    );
}

#[test]
fn different_required_business_addresses_keep_both_transport_endpoints() {
    let options = [
        OptionValue::ipv4([127, 0, 0, 2], 30501, true, false),
        OptionValue::ipv4([127, 0, 0, 1], 30502, false, false),
    ];
    let route = offered_route(
        &template(true, true),
        "127.0.0.1".parse().unwrap(),
        1,
        &options,
    )
    .unwrap();
    assert_eq!(route.udp, Some("127.0.0.1:30502".parse().unwrap()));
    assert_eq!(route.tcp, Some("127.0.0.2:30501".parse().unwrap()));
}

#[tokio::test(flavor = "current_thread")]
async fn static_domain_binds_zero_sd_sockets_and_delivers_static_events() {
    tokio::task::LocalSet::new()
        .run_until(async {
            use someipx_ipc::{Command, Event as ApiEvent, Request, ServerMessage};
            use someipx_wire::Message;
            use someipx_wire::protocol::{message_type, return_code};

            let actual = someipx_platform::interfaces().unwrap();
            let interface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let free_port = || {
                std::net::UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port()
            };
            let provider_port = free_port();
            let consumer_port = free_port();
            let document = someipx_config::ConfigDocument::parse(
                "static-zero-sd",
                &format!(
                    r#"schema_version=1
[[domains]]
name="static-zero-sd"
interface="{interface}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="static-zero-sd"
service_id=4660
instance_id=1
major=1
udp_port={provider_port}
groups=[1]
static_subscription={{groups=[1],local_endpoint="127.0.0.1:{consumer_port}"}}
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
"#
                ),
            )
            .unwrap();
            let domain = document.domains[0].clone();
            let mut store = ConfigStore::new();
            store
                .attach("static-zero-sd", vec![document.clone()])
                .unwrap();
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(1));
            let ctx = crate::context::WorkerContext::for_test(state.clone());
            ctx.host().observe_for_test(actual);
            ctx.endpoints().prepare(store.effective()).unwrap();
            assert_eq!(
                ctx.endpoints().discovery_socket_count(),
                0,
                "static-only domain must prepare zero SD sockets"
            );

            let configs = Rc::new(RefCell::new(store));
            let (tx, mut rx) = someipx_runtime::runtime_channel(128);
            let session = state
                .attach_configured("static-zero-sd".into(), tx, &document)
                .unwrap();
            state.set_domain_online(&domain.name, true);
            let service = api(&document.remote_services[0].key());
            state.handle(
                &session,
                Request {
                    id: 1,
                    session: Some(*session),
                    command: Command::Subscribe {
                        service: service.clone(),
                        events: vec![32769],
                    },
                },
            );
            let (shutdown, stop) = tokio::sync::watch::channel(false);
            let (routes_tx, _) = tokio::sync::watch::channel(0u64);
            let (_cfg_tx, cfg_rx) = tokio::sync::watch::channel(0u64);
            let worker = start(
                ctx.clone(),
                configs.clone(),
                Rc::new(RefCell::new(BTreeMap::new())),
                routes_tx,
                cfg_rx,
                stop,
            );

            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                let snap = state.connections().snapshot();
                let active = snap["active"].as_array().unwrap();
                let static_ctrl = active
                    .iter()
                    .find(|row| row["domain"] == domain.name && row["role"] == "static_control");
                let has_discovery = active
                    .iter()
                    .any(|row| row["domain"] == domain.name && row["role"] == "discovery");
                let has_static_rx = active
                    .iter()
                    .any(|row| row["domain"] == domain.name && row["role"] == "outbound");
                assert!(
                    !has_discovery,
                    "static domain must never create a discovery role"
                );
                if let Some(ctrl) = static_ctrl
                    && has_static_rx
                {
                    assert!(
                        ctrl["local"].is_null(),
                        "static_control must not bind a real ephemeral UDP port: {ctrl:?}"
                    );
                    assert_eq!(
                        ctrl["local_bind_address"].as_str(),
                        Some("127.0.0.1"),
                        "static_control should retain its configured domain bind address"
                    );
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(ctx.endpoints().discovery_socket_count(), 0);
            state.handle(
                &session,
                Request {
                    id: 2,
                    session: Some(*session),
                    command: Command::Snapshot,
                },
            );
            let mut saw_snapshot = false;
            while let Ok(msg) = rx.try_recv() {
                if let ServerMessage::Result {
                    id: 2,
                    result: Ok(someipx_ipc::Reply::Snapshot { value }),
                } = msg
                {
                    assert!(
                        value["diagnostics"]["sd"][&domain.name].is_null(),
                        "static-only domain must not publish SD diagnostics"
                    );
                    saw_snapshot = true;
                }
            }
            assert!(saw_snapshot);

            // Send a static SOME/IP UDP event notification directly to the consumer's static endpoint.
            let sender = std::net::UdpSocket::bind(("127.0.0.1", provider_port)).unwrap();
            let frame = Message {
                service_id: 4660,
                method_id: 32769,
                client_id: 0,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::NOTIFICATION,
                return_code: return_code::OK,
                payload: vec![0xca, 0xfe].into(),
            }
            .encode()
            .unwrap();
            sender
                .send_to(&frame, ("127.0.0.1", consumer_port))
                .unwrap();

            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                let mut got_notification = false;
                while let Ok(msg) = rx.try_recv() {
                    if let ServerMessage::Event(ApiEvent::Notification {
                        event: 32769,
                        payload,
                        ..
                    }) = msg
                    {
                        assert_eq!(payload.as_slice(), &[0xca, 0xfe]);
                        got_notification = true;
                    }
                }
                if got_notification {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "static UDP event was not delivered without SD bind"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            shutdown.send(true).unwrap();
            worker.await.unwrap();
            configs.borrow_mut().detach("static-zero-sd").unwrap();
            ctx.endpoints()
                .prepare(configs.borrow_mut().effective())
                .unwrap();
        })
        .await;
}

#[test]
fn network_offer_tracker_reconciles_endpoint_drop_and_domain_pause_without_changing_local_period() {
    let multicast = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    multicast.set_nonblocking(true).unwrap();
    let mport = multicast.local_addr().unwrap().port();
    let mut driver = DiscoveryDriver::bind(
        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        std::net::SocketAddr::from(([239, 255, 43, 99], mport)),
        16,
    )
    .unwrap();
    let domain: Domain = serde_json::from_value(serde_json::json!({
        "name": "test",
        "interface": if cfg!(target_os = "macos") { "lo0" } else { "lo" },
        "address": "127.0.0.1"
    }))
    .unwrap();
    let mut svc = someipx_config::EffectiveProvidedService::from(template(true, false));
    svc.udp_port = Some(30350);
    svc.groups = Some(vec![1]);
    svc.events = vec![someipx_config::Event {
        e2e: None,
        id: 32769,
        transport: someipx_config::Transport::Udp,
        groups: vec![1],
        tp_separation_time_us: None,
    }];
    svc.offer_timing = someipx_config::OfferTiming {
        initial_delay_min_ms: 0,
        initial_delay_max_ms: 0,
        repetitions: 0,
        cyclic_offer_ms: 100,
        ..Default::default()
    };
    let k = svc.key();
    let mut desired = BTreeMap::from([(k.clone(), (LocalOfferPeriod(7), svc, false))]);
    let mut tracker = NetworkOfferTracker::new();

    // Local capability complete (LocalOfferPeriod(7)), UDP endpoint not ready yet -> no network offer.
    reconcile_offers(&domain, true, &desired, &mut tracker, &mut driver);
    assert!(!tracker.is_offered(&wire(&k)));

    // Endpoint becomes ready -> Offer starts with LocalOfferPeriod(7).
    desired.get_mut(&k).unwrap().2 = true;
    reconcile_offers(&domain, true, &desired, &mut tracker, &mut driver);
    assert_eq!(tracker.offered_period(&wire(&k)), Some(LocalOfferPeriod(7)));

    // Domain paused -> withdraws network offer cleanly while desired still keeps LocalOfferPeriod(7).
    reconcile_offers(&domain, false, &desired, &mut tracker, &mut driver);
    assert!(!tracker.is_offered(&wire(&k)));

    // Domain resumes -> re-offers with same LocalOfferPeriod(7).
    reconcile_offers(&domain, true, &desired, &mut tracker, &mut driver);
    assert_eq!(tracker.offered_period(&wire(&k)), Some(LocalOfferPeriod(7)));
}
