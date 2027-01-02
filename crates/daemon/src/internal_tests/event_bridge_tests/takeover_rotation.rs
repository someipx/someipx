use super::*;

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
