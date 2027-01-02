use super::*;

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
