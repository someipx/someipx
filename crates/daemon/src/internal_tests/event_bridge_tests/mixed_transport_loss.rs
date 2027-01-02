use super::*;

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
