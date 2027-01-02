use super::*;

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
                driver.sync_offered_group_specs(BTreeMap::from([(
                    (wire_key, 1),
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: false,
                    },
                )]));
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
                driver.sync_service_udp_ready(BTreeMap::from([(wire_key, true)]));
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
                            participants: vec![failure.clone()],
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
                assert!(!failure.is_valid());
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
            let mut group_specs = BTreeMap::new();
            let mut udp_ready = BTreeMap::new();
            for wk in [wire_a, wire_b] {
                group_specs.insert(
                    (wk, 1),
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: false,
                    },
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
                udp_ready.insert(wk, true);
            }
            driver.sync_offered_group_specs(group_specs);
            driver.sync_service_udp_ready(udp_ready);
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
                        participants: vec![fail_a.clone()],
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
            assert!(fail_a.is_valid());
            assert!(fail_b.is_valid());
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
                        participants: vec![fail_a.clone()],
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
                        participants: vec![fail_b.clone()],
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
            assert!(!fail_a.is_valid());
            assert!(!job_a_filtered.scope_valid_for_test());
            assert!(fail_b.is_valid());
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

            // 3. Taking over the TCP peer with a newer connection generation (gen 11)
            // retires the entire gen-10 TCP connection, revoking both Service A and Service B
            // so stale notifications drop without transmitting on the wire.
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
                        participants: vec![fail_a2.clone()],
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
                        participants: vec![fail_b.clone()],
                    }],
                    &val_b,
                )
                .unwrap();
            let job_b_replaced = shared_udp_queue.try_recv().unwrap();

            let (tcp_writer_11, _tcp_queue_11) = crate::async_gateway::Writer::channel_for_test();
            ctx.gateway().register_for_test(
                std::slice::from_ref(&cfg_a),
                tcp_peer,
                &Transport::Tcp,
                &tcp_writer_11,
                11,
            );
            assert!(!fail_a2.is_valid());
            assert!(!job_a_replaced.scope_valid_for_test());
            assert!(!fail_b.is_valid());
            assert!(!job_b_replaced.scope_valid_for_test());

            crate::async_gateway::flush_datagram_job_for_test(job_a_replaced)
                .await
                .unwrap();
            assert!(matches!(
                rx_a.recv_from(&mut buf).map_err(|e| e.kind()),
                Err(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
            crate::async_gateway::flush_datagram_job_for_test(job_b_replaced)
                .await
                .unwrap();
            assert!(matches!(
                rx_b.recv_from(&mut buf).map_err(|e| e.kind()),
                Err(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
            ));
        })
        .await;
}
