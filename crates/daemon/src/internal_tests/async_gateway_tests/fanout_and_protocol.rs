use super::*;

struct LoopbackDatagrams {
    socket: tokio::net::UdpSocket,
    sent: RefCell<Vec<(SocketAddr, Message)>>,
}
impl DatagramWrite for LoopbackDatagrams {
    fn try_send(&self, bytes: &[u8], target: SocketAddr) -> Option<io::Result<usize>> {
        let result = self.socket.try_send_to(bytes, target);
        if result.is_ok() {
            self.sent.borrow_mut().push((
                target,
                Message::decode(bytes, usize::MAX, Default::default()).unwrap(),
            ));
        }
        Some(result)
    }
    async fn send(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
        let sent = self.socket.send_to(bytes, target).await?;
        self.sent.borrow_mut().push((
            target,
            Message::decode(bytes, usize::MAX, Default::default()).unwrap(),
        ));
        Ok(sent)
    }
}
#[tokio::test(flavor = "current_thread")]
async fn publication_wakeup_drains_sixteen_targets_without_overflow_after_a_backlog() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut document = someipx_config::ConfigDocument::parse(
                "fanout",
                r#"schema_version=1
[[domains]]
name="fanout"
interface="lo0"
address="127.0.0.1"
[[services]]
domain="fanout"
service_id=4660
instance_id=1
major=1
udp_port=30500
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
"#,
            )
            .unwrap();
            let mut sinks = Vec::new();
            for _ in 0..16 {
                sinks.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            }
            let destinations: Vec<SocketAddr> = sinks
                .iter()
                .map(|socket| socket.local_addr().unwrap())
                .collect();
            document.services[0].static_subscribers = destinations
                .iter()
                .map(|endpoint| someipx_config::StaticSubscriber {
                    group: 1,
                    endpoint: *endpoint,
                    sd_peer: None,
                })
                .collect();
            let mut store = ConfigStore::new();
            store.attach("fanout", vec![document]).unwrap();
            let effective = store.effective().clone();
            let domain = &effective.domains["fanout"];
            let service = effective.services.values().next().unwrap();
            let api = key(service);
            let runtime = someipx_runtime::Runtime::new(1);
            let (reply_tx, mut reply_rx) = runtime_channel(128);
            let owner = runtime.attach("fanout-owner".into(), reply_tx).unwrap();
            let mut sequence = 0;
            let Reply::Handle { handle: publisher } = command(
                &runtime,
                &owner,
                &mut sequence,
                Command::RegisterEvent {
                    service: api.clone(),
                    event: 32769,
                },
                &mut reply_rx,
            ) else {
                panic!()
            };
            command(
                &runtime,
                &owner,
                &mut sequence,
                Command::Provide {
                    service: api.clone(),
                },
                &mut reply_rx,
            );
            let wake = runtime.network_publication_wakeup("fanout");
            for value in 0..16 {
                runtime.handle(
                    &owner,
                    Request {
                        id: 100 + value,
                        session: Some(*owner),
                        command: Command::Publish {
                            handle: publisher,
                            payload: vec![value as u8; 64].into(),
                            wire_prefix: None,
                        },
                    },
                );
            }
            let state = std::sync::Arc::new(runtime);
            let ctx = WorkerContext::for_test(state.clone());
            let (tx, queue) = Writer::channel(Binding::from_fn(|| true));
            ctx.gateway().register(
                std::slice::from_ref(service),
                destinations[0],
                &Transport::Udp,
                &tx,
                None,
                1416,
                0,
                7711,
            );
            assert_eq!(tx.tx.max_capacity(), NETWORK_WRITER_ITEMS);
            let socket = Rc::new(LoopbackDatagrams {
                socket: tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                sent: RefCell::new(Vec::new()),
            });
            let actor_socket = socket.clone();
            let active = tx.active.clone();
            let writer_task = tokio::task::spawn_local(async move {
                datagram_writer(
                    actor_socket.as_ref(),
                    queue,
                    active,
                    Binding::from_fn(|| true),
                    false,
                )
                .await;
            });
            let control = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let local = control.local_addr().unwrap();
            drop(control);
            let mut engine = someipx_transport::discovery::DiscoveryDriver::bind(
                local,
                SocketAddr::new("239.255.44.9".parse().unwrap(), local.port()),
                1024,
            )
            .unwrap();
            engine.enable_async().unwrap();
            let mut bridge = crate::event_bridge::Bridge::new(ctx.clone());
            tokio::time::timeout(Duration::from_secs(2), async {
                // Sixteen queued publications represent 256 target writes, twice
                // the real queue capacity. Each pass shares execution with its
                // actual writer instead of filling it in one synchronous drain.
                for _ in 0..16 {
                    wake.notified().await;
                    bridge.reconcile(
                        domain,
                        &effective,
                        &BTreeMap::new(),
                        &state,
                        Some(&mut engine),
                    );
                    engine.poll_step().unwrap();
                    tokio::task::yield_now().await;
                }
                let mut cadence = tokio::time::interval(Duration::from_millis(5));
                for value in 16..36 {
                    cadence.tick().await;
                    state.handle(
                        &owner,
                        Request {
                            id: 100 + value,
                            session: Some(*owner),
                            command: Command::Publish {
                                handle: publisher,
                                payload: vec![value as u8; 64].into(),
                                wire_prefix: None,
                            },
                        },
                    );
                    wake.notified().await;
                    bridge.reconcile(
                        domain,
                        &effective,
                        &BTreeMap::new(),
                        &state,
                        Some(&mut engine),
                    );
                    engine.poll_step().unwrap();
                    tokio::task::yield_now().await;
                }
                while socket.sent.borrow().len() < 576 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(tx.bytes.get(), 0);
            assert!(tx.ready());
            {
                let sent = socket.sent.borrow();
                for target in &destinations {
                    let values: Vec<_> = sent
                        .iter()
                        .filter(|(address, _)| address == target)
                        .map(|(_, message)| message.payload[0])
                        .collect();
                    assert_eq!(values, (0..36).collect::<Vec<_>>());
                }
                assert_eq!(
                    sent.iter()
                        .map(|(_, message)| message.session_id)
                        .collect::<Vec<_>>(),
                    (1..=576).collect::<Vec<_>>()
                );
            }
            let source = socket.socket.local_addr().unwrap();
            for sink in sinks {
                for value in 0..36 {
                    let mut bytes = [0u8; 128];
                    let (size, peer) =
                        tokio::time::timeout(Duration::from_secs(1), sink.recv_from(&mut bytes))
                            .await
                            .unwrap()
                            .unwrap();
                    assert_eq!(peer, source);
                    let message =
                        Message::decode(&bytes[..size], usize::MAX, Default::default()).unwrap();
                    assert_eq!(message.payload.as_ref(), &[value; 64]);
                }
            }
            writer_task.abort();
            let _ = writer_task.await;
        })
        .await;
}

#[test]
fn failed_field_initial_retries_only_failed_notifiers_and_stops_on_withdrawal() {
    use someipx_protocol::id::ServiceKey as WireKey;
    use someipx_protocol::sd::{OfferConfig, OfferTiming, SdEvent};
    use someipx_runtime::Runtime;
    use someipx_transport::discovery::DiscoveryDriver;
    use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};
    use std::net::UdpSocket;
    let document = someipx_config::ConfigDocument::parse(
        "initial-test",
        r#"schema_version=1
[[domains]]
name="initial"
interface="lo0"
address="127.0.0.1"
[[services]]
domain="initial"
service_id=4660
instance_id=1
major=1
udp_port=30500
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services.events]]
id=32770
transport="udp"
groups=[1]
[[services.fields]]
name="first"
notifier=32769
[[services.fields]]
name="second"
notifier=32770
"#,
    )
    .unwrap();
    let mut store = ConfigStore::new();
    store.attach("initial-test", vec![document]).unwrap();
    let effective = store.effective().clone();
    let domain = effective.domains["initial"].clone();
    let service = effective.services.values().next().unwrap().clone();
    let api = key(&service);
    let wire = WireKey {
        service: 4660,
        instance: 1,
        major: 1,
    };
    let runtime = Runtime::new(1);
    let (tx, mut results) = runtime_channel(16);
    let session = runtime.attach("provider".into(), tx).unwrap();
    let mut second = 0;
    for (id, event, initial) in [(1, 32769, vec![42]), (2, 32770, vec![7; 256])] {
        runtime.handle(
            &session,
            Request {
                id,
                session: Some(*session),
                command: Command::RegisterField {
                    service: api.clone(),
                    field: id as u16,
                    getter: None,
                    setter: None,
                    notifier: Some(event),
                    initial: Some(initial.into()),
                    initial_wire_prefix: None,
                },
            },
        );
        let ServerMessage::Result {
            result: Ok(Reply::Handle { handle }),
            ..
        } = results.try_recv().unwrap()
        else {
            panic!("field registration")
        };
        if id == 2 {
            second = handle;
        }
    }
    runtime.handle(
        &session,
        Request {
            id: 3,
            session: Some(*session),
            command: Command::Provide {
                service: api.clone(),
            },
        },
    );
    let state = std::sync::Arc::new(runtime);
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = peer.local_addr().unwrap();
    let reservation = UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = reservation.local_addr().unwrap();
    drop(reservation);
    let multicast = std::net::SocketAddr::new("239.255.43.82".parse().unwrap(), local.port());
    let mut engine = DiscoveryDriver::bind(local, multicast, 32).unwrap();
    engine.configure_retry(5, 0).unwrap();
    engine
        .provide(
            wire,
            0,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 1000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    let mut entry =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 4660, 1, 1, 1, 0, 3).unwrap();
    entry.first_count = 1;
    let packet = Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options: vec![OptionValue::ipv4(
            [127, 0, 0, 1],
            target.port(),
            false,
            false,
        )],
    };
    peer.send_to(
        &packet.encode(1).unwrap().encode().unwrap(),
        engine.local_addr(),
    )
    .unwrap();
    engine.poll(Duration::from_millis(50)).unwrap();
    let event = std::iter::from_fn(|| engine.next_event())
        .find(|event| matches!(event, SdEvent::Subscribed { initial: true, .. }))
        .expect("successful subscription ACK must publish its initial request");
    let ctx = WorkerContext::for_test(state.clone());
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    ctx.gateway().register(
        std::slice::from_ref(&service),
        target,
        &Transport::Udp,
        &writer,
        None,
        1416,
        0,
        77,
    );
    // The small first notifier fits; the second cannot reserve its bytes.
    writer.bytes.set(NETWORK_QUEUE_BYTES - 100);
    let mut bridge = crate::event_bridge::Bridge::new(ctx.clone());
    bridge.event(&domain, &effective, &state, &mut engine, &event);
    let queued = queue.try_recv().unwrap();
    let sent = Message::decode(&queued.packet_bytes(0), usize::MAX, Default::default()).unwrap();
    assert_eq!(sent.method_id, 32769);
    assert!(queue.try_recv().is_err());
    drop(queued);
    writer.bytes.set(0);
    // A retry reads the current value rather than retaining stale payloads.
    state.handle(
        &session,
        Request {
            id: 4,
            session: Some(*session),
            command: Command::UpdateField {
                handle: second,
                payload: vec![99].into(),
                notify: false,
                wire_prefix: None,
            },
        },
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    let retry = loop {
        engine.poll(Duration::from_millis(10)).unwrap();
        if let Some(retry) = std::iter::from_fn(|| engine.next_event())
            .find(|event| matches!(event, SdEvent::InitialValueRetry { .. }))
        {
            break retry;
        }
        // The multicast receiver also wakes for this engine's own Offer;
        // a wake is not a promise that the retry deadline has elapsed.
        assert!(
            std::time::Instant::now() < deadline,
            "failed initial must be retried independently of renewal"
        );
    };
    bridge.event(&domain, &effective, &state, &mut engine, &retry);
    let queued = queue.try_recv().unwrap();
    let sent = Message::decode(&queued.packet_bytes(0), usize::MAX, Default::default()).unwrap();
    assert_eq!(sent.method_id, 32770);
    assert_eq!(sent.payload.as_ref(), &[99]);
    assert!(
        queue.try_recv().is_err(),
        "successful notifier must not be replayed"
    );
    drop(queued);
    // A failure from A must not become work for B when the client reuses
    // its SD identity/counter after StopSubscribe, before Bridge reconciles.
    writer.bytes.set(NETWORK_QUEUE_BYTES);
    bridge.event(&domain, &effective, &state, &mut engine, &event);
    let destination_b = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    ctx.gateway().register(
        std::slice::from_ref(&service),
        destination_b,
        &Transport::Udp,
        &writer,
        None,
        1416,
        0,
        78,
    );
    let mut replacement = packet.clone();
    replacement.options = vec![OptionValue::ipv4(
        [127, 0, 0, 1],
        destination_b.port(),
        false,
        false,
    )];
    let mut stop = replacement.entries[0].clone();
    stop.ttl = 0;
    replacement.entries.insert(0, stop);
    peer.send_to(
        &replacement.encode(2).unwrap().encode().unwrap(),
        engine.local_addr(),
    )
    .unwrap();
    engine.poll(Duration::from_millis(50)).unwrap();
    let current = std::iter::from_fn(|| engine.next_event())
        .find(|event| matches!(event, SdEvent::Subscribed { initial: true, .. }))
        .unwrap();
    writer.bytes.set(0);
    bridge.event(&domain, &effective, &state, &mut engine, &event);
    bridge.event(&domain, &effective, &state, &mut engine, &retry);
    assert!(
        queue.try_recv().is_err(),
        "old initial and failed-notifier retry cannot borrow the replacement registration"
    );
    bridge.reconcile(
        &domain,
        &effective,
        &BTreeMap::new(),
        &state,
        Some(&mut engine),
    );
    bridge.event(&domain, &effective, &state, &mut engine, &current);
    let mut initials = Vec::new();
    while let Ok(queued) = queue.try_recv() {
        assert_eq!(queued.target, destination_b);
        let sent =
            Message::decode(&queued.packet_bytes(0), usize::MAX, Default::default()).unwrap();
        initials.push((sent.method_id, sent.payload.to_vec()));
    }
    initials.sort();
    assert_eq!(initials, vec![(32769, vec![42]), (32770, vec![99])]);
    // A failed B initial also ceases to be retryable after withdrawal.
    writer.bytes.set(NETWORK_QUEUE_BYTES);
    bridge.event(&domain, &effective, &state, &mut engine, &current);
    engine.poll(Duration::from_millis(10)).unwrap();
    let current_retry = std::iter::from_fn(|| engine.next_event())
        .find(|event| matches!(event, SdEvent::InitialValueRetry { .. }))
        .unwrap();
    engine.withdraw(wire).unwrap();
    writer.bytes.set(0);
    bridge.reconcile(
        &domain,
        &effective,
        &BTreeMap::new(),
        &state,
        Some(&mut engine),
    );
    bridge.event(&domain, &effective, &state, &mut engine, &current_retry);
    assert!(
        queue.try_recv().is_err(),
        "withdrawn initial must not be retried"
    );
}
#[tokio::test(flavor = "current_thread")]
async fn ordinary_fanout_passes_publisher_session_and_crc_verbatim() {
    let svc: EffectiveProvidedService = serde_json::from_value(serde_json::json!({
        "domain":"protected-fanout","service_id":4660,"instance_id":1,"major":1,
        "events":[{"id":32769,"transport":"udp","groups":[1],"e2e":{
            "profile":"p04","data_id":7,"min_data_length":160,"max_data_length":32768,"max_delta_counter":1}}]
    }))
    .unwrap();
    let service = key(&svc);
    let (_runtime, _, _, _, validity) = publication_fixture(service.clone());
    let targets = [30001, 30002].map(|port| NotificationTarget {
        address: SocketAddr::from(([127, 0, 0, 1], port)),
        participants: vec![],
    });
    let registry = GatewayRegistry::default();
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    registry.register(
        std::slice::from_ref(&svc),
        targets[0].address,
        &Transport::Udp,
        &writer,
        None,
        1416,
        0,
        92,
    );
    let cfg = &svc.member_e2e(32769).unwrap().protection;
    let body = vec![42; 2048];
    let mut sample = notification(body.clone());
    sample.session_id = 42;
    cfg.protect_message(&mut sample, someipx_wire::e2e::Stamp::ordinary(17))
        .unwrap();
    registry
        .notify(
            true,
            &service,
            &sample,
            &targets,
            Some(Transport::Udp),
            &validity,
        )
        .unwrap();
    let mut jobs = Vec::new();
    for target in &targets {
        let mut job = queue.try_recv().unwrap();
        assert_eq!(job.target, target.address);
        jobs.push(job.segments.clone().expect("shared TP segments"));
        let output = RecordedDatagrams {
            messages: Default::default(),
            limit: 4,
        };
        write_datagram_job(&output, &mut job, &mut Vec::new())
            .await
            .unwrap();
        let mut rx = Reassembler::new(65536, 2, 1000);
        let msg = output
            .messages
            .into_inner()
            .into_iter()
            .find_map(|m| rx.push(target.address, m, 0).unwrap())
            .unwrap();
        // Publisher session_id and protected payload are forwarded verbatim to every subscriber.
        assert_eq!(msg.session_id, 42);
        assert_eq!(msg.payload, sample.payload);
        let (decoded, stamp) = cfg.inspect_message(&msg);
        assert_eq!(stamp.unwrap().counter, 17);
        assert_eq!(decoded.as_ref(), body.as_slice());
    }
    // Both fanout jobs share the same Rc<[Segment]> allocation (zero CRC recomputation).
    assert!(Rc::ptr_eq(&jobs[0], &jobs[1]));
}
#[test]
fn udp_fanout_resumes_with_first_rejected_target() {
    let svc: EffectiveProvidedService = serde_json::from_value(serde_json::json!({
        "domain":"bounded-udp","service_id":4660,"instance_id":1,"major":1,
        "events":[{"id":32769,"transport":"udp","groups":[1]}]
    }))
    .unwrap();
    let service = key(&svc);
    let validity = publication_fixture(service.clone()).4;
    let registry = GatewayRegistry::default();
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    let targets = [30001, 30002, 30003].map(|port| NotificationTarget {
        address: SocketAddr::from(([127, 0, 0, 1], port)),
        participants: vec![],
    });
    registry.register(
        &[svc],
        targets[0].address,
        &Transport::Udp,
        &writer,
        None,
        1416,
        0,
        91,
    );
    let payload = notification(vec![42; 65536]);
    let send = || {
        registry.notify(
            false,
            &service,
            &payload,
            &targets,
            Some(Transport::Udp),
            &validity,
        )
    };
    let occupied = NETWORK_QUEUE_BYTES - (65536 + 48 * 20);
    writer.bytes.set(occupied);
    for target in &targets {
        assert_eq!(send().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        let job = queue.try_recv().unwrap();
        assert_eq!(job.target, target.address);
        assert_eq!(writer.bytes.get(), NETWORK_QUEUE_BYTES);
        drop(job);
        assert!(queue.try_recv().is_err());
        assert_eq!(writer.bytes.get(), occupied);
        // An initial value requested by just one consumer is not a fanout round.
        registry
            .notify(
                false,
                &service,
                &payload,
                &targets[..1],
                Some(Transport::Udp),
                &validity,
            )
            .unwrap();
        assert_eq!(queue.try_recv().unwrap().target, targets[0].address);
    }
    writer.bytes.set(0);
    send().unwrap();
    for target in &targets {
        assert_eq!(queue.try_recv().unwrap().target, target.address);
    }
    assert_eq!(writer.bytes.get(), 0);
}
#[test]
fn fanout_keeps_healthy_writer_when_first_queue_is_full() {
    let svc: EffectiveProvidedService = serde_json::from_value(serde_json::json!({
        "domain":"mixed-fanout","service_id":4660,"instance_id":1,"major":1,
        "events":[{"id":32769,"transport":"dtls","groups":[1]}]
    }))
    .unwrap();
    let service = key(&svc);
    let validity = publication_fixture(service.clone()).4;
    let registry = GatewayRegistry::default();
    let (full, mut first) = Writer::channel(Binding::from_fn(|| true));
    let (healthy, mut second) = Writer::channel(Binding::from_fn(|| true));
    let peers = ["127.0.0.1:30001", "127.0.0.1:30002"].map(|s| NotificationTarget {
        address: s.parse().unwrap(),
        participants: Vec::new(),
    });
    for (writer, target) in [(&full, &peers[0]), (&healthy, &peers[1])] {
        registry.register(
            std::slice::from_ref(&svc),
            target.address,
            &Transport::Dtls,
            writer,
            None,
            1416,
            0,
            90,
        );
    }
    let payload = notification(vec![42; 65536]);
    full.bytes.set(NETWORK_QUEUE_BYTES);
    let send = || {
        registry.notify(
            false,
            &service,
            &payload,
            &peers,
            Some(Transport::Dtls),
            &validity,
        )
    };
    assert_eq!(send().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert!(first.try_recv().is_err());
    assert_eq!(second.try_recv().unwrap().packet_count(), 48);
    full.bytes.set(0);
    send().unwrap();
    for queue in [&mut first, &mut second] {
        assert_eq!(queue.try_recv().unwrap().packet_count(), 48);
        assert!(queue.try_recv().is_err());
    }
    assert_eq!((full.bytes.get(), healthy.bytes.get()), (0, 0));
}
#[test]
fn notification_readiness_is_revoked_before_registry_cleanup() {
    for transport in [
        Transport::Tcp,
        Transport::Tls,
        Transport::Dtls,
        Transport::Udp,
    ] {
        let service: EffectiveProvidedService = serde_json::from_value(serde_json::json!({
            "domain": "readiness", "service_id": 4660, "instance_id": 1, "major": 1,
            "events": [{"id": 32769, "transport": transport, "groups": [1]}],
        }))
        .unwrap();
        let service_key = key(&service);
        let peer = "127.0.0.1:30500".parse().unwrap();
        let registry = GatewayRegistry::default();
        let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
        registry.register(
            std::slice::from_ref(&service),
            peer,
            &transport,
            &writer,
            None,
            1416,
            0,
            88,
        );
        let assoc_key = match transport {
            Transport::Udp => None,
            Transport::Tcp => Some(someipx_protocol::id::AssociationKey {
                service: someipx_protocol::id::ServiceKey {
                    service: service_key.service_id,
                    instance: service_key.instance_id,
                    major: service_key.major,
                },
                peer,
                transport: someipx_protocol::id::ProviderTransport::Tcp,
            }),
            Transport::Tls => Some(someipx_protocol::id::AssociationKey {
                service: someipx_protocol::id::ServiceKey {
                    service: service_key.service_id,
                    instance: service_key.instance_id,
                    major: service_key.major,
                },
                peer,
                transport: someipx_protocol::id::ProviderTransport::Tls,
            }),
            Transport::Dtls => Some(someipx_protocol::id::AssociationKey {
                service: someipx_protocol::id::ServiceKey {
                    service: service_key.service_id,
                    instance: service_key.instance_id,
                    major: service_key.major,
                },
                peer,
                transport: someipx_protocol::id::ProviderTransport::Dtls,
            }),
        };
        let lookup = |registry: &GatewayRegistry| {
            assoc_key.and_then(|k| {
                registry
                    .active_associations_for_domain(&service_key.domain)
                    .get(&k)
                    .copied()
            })
        };
        let generation = lookup(&registry);
        assert_eq!(generation.is_some(), transport != Transport::Udp);
        writer.bytes.set(NETWORK_QUEUE_BYTES);
        if let Some(old_gen) = generation {
            assert_eq!(
                lookup(&registry),
                Some(old_gen),
                "queue pressure is not association failure"
            );
        }
        writer.bytes.set(0);
        if transport == Transport::Udp {
            assert!(registry.udp_ready(&service_key));
        }
        let active = AssociationGuard(writer.active.clone());
        drop(active);
        // The reader/writer guards run before the connection actor drains
        // pending output and removes the registry entry. Existence is not readiness.
        assert!(registry.entries.borrow().contains_key(&(
            service_key.clone(),
            peer,
            transport.clone()
        )));
        assert!(lookup(&registry).is_none());
        if transport == Transport::Udp {
            assert!(!registry.udp_ready(&service_key));
        }
        let message = Message {
            service_id: 4660,
            method_id: 32769,
            client_id: 0,
            session_id: 1,
            interface_version: 1,
            message_type: message_type::NOTIFICATION,
            return_code: 0,
            payload: Default::default(),
        };
        assert_eq!(
            registry
                .notify(
                    false,
                    &service_key,
                    &message,
                    &[NotificationTarget {
                        address: peer,
                        participants: Vec::new()
                    }],
                    Some(transport.clone()),
                    &publication_fixture(service_key.clone()).4
                )
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        assert!(queue.try_recv().is_err());
        if transport != Transport::Udp {
            let (replacement, _replacement_queue) = Writer::channel(Binding::from_fn(|| true));
            registry.register(
                std::slice::from_ref(&service),
                peer,
                &transport,
                &replacement,
                None,
                1416,
                0,
                89,
            );
            let new_gen = lookup(&registry).unwrap();
            assert_ne!(
                Some(new_gen),
                generation,
                "a new connection at the same endpoint must carry a distinct association generation"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn fixed_session_e2e_udp_notifications_use_direct_send_and_preserve_session_id() {
    let svc: EffectiveProvidedService = serde_json::from_value(serde_json::json!({
        "domain":"e2e-direct-udp","service_id":4660,"instance_id":1,"major":1,
        "events":[{"id":32769,"transport":"udp","groups":[1]}]
    }))
    .unwrap();
    let service = key(&svc);
    let (_runtime, _, _, _, validity) = publication_fixture(service.clone());
    let sender_sock = Rc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    sender_sock.writable().await.unwrap();
    let rx1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rx2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let targets = [
        NotificationTarget {
            address: rx1.local_addr().unwrap(),
            participants: vec![NotificationParticipant::Static],
        },
        NotificationTarget {
            address: rx2.local_addr().unwrap(),
            participants: vec![NotificationParticipant::Static],
        },
    ];
    let registry = GatewayRegistry::default();
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    registry.register(
        std::slice::from_ref(&svc),
        sender_sock.local_addr().unwrap(),
        &Transport::Udp,
        &writer,
        Some(sender_sock),
        1416,
        0,
        99,
    );
    let mut sample = notification(vec![0xAB; 32]);
    sample.session_id = 0x1337;
    // Single-target fixed-session direct send.
    registry
        .notify(
            true,
            &service,
            &sample,
            &targets[..1],
            Some(Transport::Udp),
            &validity,
        )
        .unwrap();
    assert!(
        queue.try_recv().is_err(),
        "single-target fixed-session E2E UDP must use direct fast path"
    );
    assert_eq!(writer.notification_session.get(), 1);
    let mut buf = [0u8; 128];
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), rx1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let got = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
    assert_eq!(got.session_id, 0x1337);
    assert_eq!(got.payload.as_ref(), &[0xAB; 32]);

    // Multi-target fixed-session direct fan-out (uses sendmmsg on Linux).
    sample.session_id = 0x2468;
    registry
        .notify(
            true,
            &service,
            &sample,
            &targets,
            Some(Transport::Udp),
            &validity,
        )
        .unwrap();
    assert!(
        queue.try_recv().is_err(),
        "multi-target fixed-session E2E UDP must use direct fast path"
    );
    assert_eq!(writer.notification_session.get(), 1);
    for rx in [&rx1, &rx2] {
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), rx.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let got = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
        assert_eq!(got.session_id, 0x2468);
        assert_eq!(got.payload.as_ref(), &[0xAB; 32]);
    }
}
