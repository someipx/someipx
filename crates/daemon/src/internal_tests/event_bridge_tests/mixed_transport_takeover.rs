use super::*;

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
