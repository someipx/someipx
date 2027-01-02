use super::*;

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
