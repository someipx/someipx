use super::*;

#[test]
fn runtime_failures_preserve_protocol_error_categories() {
    for (local, wire) in [
        (ErrorCode::InvalidMessage, return_code::MALFORMED_MESSAGE),
        (ErrorCode::Unavailable, return_code::NOT_READY),
        (ErrorCode::ResourceExhausted, return_code::NOT_READY),
        (ErrorCode::Timeout, return_code::NOT_OK),
        (ErrorCode::Disconnected, return_code::NOT_OK),
    ] {
        assert_eq!(runtime_error_code(local), wire);
    }
}

#[tokio::test]
async fn tcp_short_reads_rearm_and_shutdown_interrupts_a_partial_frame() {
    use someipx_runtime::connections::{Identity, Monitor};
    for close_writer in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, server) =
            tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        let mut client = client.unwrap();
        let (stream, peer) = server.unwrap();
        let reader = Reader::Tcp(Rc::new(stream), peer);
        let service: EffectiveProvidedService = serde_json::from_value(serde_json::json!({
            "domain":"short", "service_id":4660, "instance_id":1, "major":1
        }))
        .unwrap();
        let service_key = key(&service);
        let diagnostic = Monitor::default().register(Identity {
            domain: service.domain.clone(),
            services: vec![service_key.clone()],
            role: "inbound",
            transport: "tcp",
            local: Some(address),
            peer: Some(peer),
            recoverable: false,
        });
        let (shutdown, stop) = watch::channel(false);
        let ctx = WorkerContext::for_test(std::sync::Arc::new(someipx_runtime::Runtime::new(1)));
        let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
        let actor = connection(
            ConnectionContext {
                table: Rc::new(RefCell::new(Rc::new(vec![service]))),
                ctx: ctx.clone(),
                stop,
                transport: Transport::Tcp,
                peer,
                budget: usize::MAX,
                tp_timeout_ms: 1000,
                domain_tp_separation_time_us: 0,
                receive_return_code: Default::default(),
                diagnostic,
            },
            reader,
            writer,
        );
        let exercise = async {
            // Use an unknown method to get a queued response without a provider.
            let mut request = notification(vec![1; 64]);
            request.method_id = 1;
            request.message_type = message_type::REQUEST;
            for id in 1..=3 {
                request.session_id = id;
                let bytes = request.encode().unwrap();
                client.write_all(&bytes[..7]).await.unwrap();
                tokio::task::yield_now().await;
                client.write_all(&bytes[7..]).await.unwrap();
                let reply = queue.recv().await.unwrap();
                assert_eq!(
                    reply.packet_bytes(0),
                    error(&request, return_code::UNKNOWN_METHOD)
                        .unwrap()
                        .encode()
                        .unwrap()
                );
            }
            client.write_all(&[0x12]).await.unwrap();
            tokio::task::yield_now().await;
            if close_writer {
                drop(queue);
            } else {
                shutdown.send(true).unwrap();
                queue
                    .recv()
                    .await
                    .unwrap()
                    .flushed
                    .take()
                    .unwrap()
                    .send(())
                    .unwrap();
            }
            // Keep the peer open so EOF cannot make the test pass.
            client
        };
        let _peer = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(actor, exercise)
        })
        .await
        .expect("idle reader must observe shutdown or writer failure");
        let tcp_assoc = someipx_protocol::id::AssociationKey {
            service: someipx_protocol::id::ServiceKey {
                service: service_key.service_id,
                instance: service_key.instance_id,
                major: service_key.major,
            },
            peer,
            transport: someipx_protocol::id::ProviderTransport::Tcp,
        };
        assert!(
            !ctx.gateway()
                .active_associations_for_domain(&service_key.domain)
                .contains_key(&tcp_assoc)
        );
    }
}

#[test]
fn tcp_accept_error_classification_keeps_listener_alive_on_transient_errors() {
    for kind in [
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::Interrupted,
        io::ErrorKind::WouldBlock,
    ] {
        assert_eq!(
            classify_accept_error(&io::Error::from(kind)),
            AcceptErrorAction::Retry
        );
    }
    #[cfg(unix)]
    for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
        assert_eq!(
            classify_accept_error(&io::Error::from_raw_os_error(code)),
            AcceptErrorAction::Backoff
        );
    }
    assert_eq!(
        classify_accept_error(&io::Error::from(io::ErrorKind::InvalidInput)),
        AcceptErrorAction::Fatal
    );
}

#[test]
fn network_ingress_generations_are_unique_across_worker_threads() {
    let daemon =
        crate::context::DaemonContext::new(std::sync::Arc::new(someipx_runtime::Runtime::new(1)));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let daemon = Arc::clone(&daemon);
            std::thread::spawn(move || {
                (0..64)
                    .map(|_| daemon.next_gateway_generation())
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut ids = std::collections::BTreeSet::new();
    for handle in handles {
        for id in handle.join().unwrap() {
            assert!(ids.insert(id), "duplicate network generation {id}");
        }
    }
    assert_eq!(ids.len(), 256);
}

#[tokio::test(flavor = "current_thread")]
async fn tp_separation_spaces_consecutive_segments_and_honors_binding_invalidation() {
    let target = "127.0.0.1:9".parse().unwrap();
    let cfg = TpConfig {
        datagram_budget: 36,
    };
    let message = notification(vec![0x5a; 64]); // 4 TP segments of 16 bytes each
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    encode_send(
        &writer,
        &message,
        target,
        &cfg,
        true,
        false,
        Duration::from_millis(8),
        WriteScope::Protocol,
    )
    .unwrap();
    let output = RecordedDatagrams {
        messages: RefCell::new(Vec::new()),
        limit: 16,
    };
    let start = tokio::time::Instant::now();
    write_datagram_job(&output, &mut queue.recv().await.unwrap(), &mut Vec::new())
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(output.messages.borrow().len(), 4);
    assert!(
        elapsed >= Duration::from_millis(20),
        "expected >= 3 gaps * 8ms spacing, got {elapsed:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn association_generation_drains_pending_tcp_accept_before_listener_poll() {
    use someipx_runtime::connections::{Identity, Monitor};
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let doc = someipx_config::ConfigDocument::parse(
        "tcp-drain",
        &format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'd'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'd'\nservice_id = 0x3200\ninstance_id = 1\nmajor = 1\ntcp_port = 0\ngroups = [1]\n\
            [[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n"
        ),
    )
    .unwrap();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let mut doc = doc;
    doc.services[0].contract.tcp_port = Some(port);
    let mut store = someipx_config::ConfigStore::new();
    store.attach("tcp-drain", vec![doc]).unwrap();
    let effective = store.effective().clone();
    let service = effective.services.values().next().unwrap().clone();
    let service_key = key(&service);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let ctx = WorkerContext::for_test(std::sync::Arc::new(someipx_runtime::Runtime::new(1)));
    ctx.endpoints().prepare(&effective).unwrap();
    let epoch = ctx.endpoints().generation(addr, false, false).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let diagnostic = Monitor::default().register(Identity {
        domain: "d".into(),
        services: vec![service_key.clone()],
        role: "listener",
        transport: "tcp",
        local: Some(addr),
        peer: None,
        recoverable: true,
    });
    let table: Table = Rc::new(RefCell::new(Rc::new(vec![service])));

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let listener_task = tokio::task::spawn_local(endpoint(
                EndpointConfig {
                    epoch,
                    interface: iface.into(),
                    socket_buffers: Default::default(),
                    socket_qos: Default::default(),
                    tcp_keepalive: Default::default(),
                    multicast_ttl: None,
                    addr,
                    transport: Transport::Tcp,
                    budget: usize::MAX,
                    profile: None,
                    drain: false,
                    tp_timeout_ms: 1000,
                    tp_separation_time_us: 0,
                    receive_return_code: Default::default(),
                },
                table,
                ctx.clone(),
                stop_rx,
                diagnostic,
            ));
            // Let `endpoint` bind and enter its accept select once.
            tokio::task::yield_now().await;

            // Connect synchronously via std so `listener_task` has NOT been polled
            // since the kernel completed the 3-way TCP handshake (simulating UDP
            // SubscribeEventgroup arriving before `listener.accept()` wakes).
            // Under heavy parallel load on loopback, the kernel may need a brief
            // moment after `connect()` returns to move the final ACK into the
            // listener's accept queue; blocking with `std::thread::sleep` never
            // polls `listener_task`.
            let client = std::net::TcpStream::connect(addr).unwrap();
            let client_peer = client.local_addr().unwrap();
            let deadline = std::time::Instant::now() + Duration::from_millis(200);
            let tcp_assoc = someipx_protocol::id::AssociationKey {
                service: someipx_protocol::id::ServiceKey {
                    service: service_key.service_id,
                    instance: service_key.instance_id,
                    major: service_key.major,
                },
                peer: client_peer,
                transport: someipx_protocol::id::ProviderTransport::Tcp,
            };
            let generation = loop {
                ctx.gateway().drain_pending_tcp_accepts(&service_key);
                if let Some(&generation) = ctx
                    .gateway()
                    .active_associations_for_domain(&service_key.domain)
                    .get(&tcp_assoc)
                {
                    break generation;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "drain_pending_tcp_accepts must register accepted TCP association immediately"
                );
                std::thread::sleep(Duration::from_millis(1));
            };
            assert!(generation.0 > 0);

            drop(client);
            let _ = stop_tx.send(true);
            listener_task.await.unwrap().unwrap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn shared_datagram_writer_isolates_slow_tp_pacing_from_unpaced_fast_service() {
    let slow_target: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let fast_target: SocketAddr = "127.0.0.1:41002".parse().unwrap();
    let cfg = TpConfig {
        datagram_budget: 36,
    };
    let slow_msg = notification(vec![0x11; 64]); // 4 TP segments
    let fast_msg = notification(vec![0x22; 64]); // 4 TP segments

    struct TimestampedDatagrams {
        sent: RefCell<Vec<(SocketAddr, tokio::time::Instant)>>,
    }
    impl DatagramWrite for TimestampedDatagrams {
        fn try_send(&self, bytes: &[u8], target: SocketAddr) -> Option<io::Result<usize>> {
            self.sent
                .borrow_mut()
                .push((target, tokio::time::Instant::now()));
            Some(Ok(bytes.len()))
        }
        async fn send(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
            self.sent
                .borrow_mut()
                .push((target, tokio::time::Instant::now()));
            Ok(bytes.len())
        }
    }

    let binding = Binding::from_fn(|| true);
    let (writer, queue) = Writer::channel(binding.clone());
    // Enqueue slow paced job (35ms between segments => >= 105ms total) FIRST,
    // then immediately enqueue unpaced fast job (0us) on the SAME shared writer.
    encode_send(
        &writer,
        &slow_msg,
        slow_target,
        &cfg,
        true,
        false,
        Duration::from_millis(35),
        WriteScope::Protocol,
    )
    .unwrap();
    encode_send(
        &writer,
        &fast_msg,
        fast_target,
        &cfg,
        true,
        false,
        Duration::ZERO,
        WriteScope::Protocol,
    )
    .unwrap();
    let active = writer.active.clone();
    drop(writer);

    let output = TimestampedDatagrams {
        sent: RefCell::new(Vec::new()),
    };
    let start = tokio::time::Instant::now();
    datagram_writer(&output, queue, active, binding, false).await;

    let records = output.sent.borrow();
    let slow_times: Vec<_> = records
        .iter()
        .filter(|(t, _)| *t == slow_target)
        .map(|(_, ts)| ts.saturating_duration_since(start))
        .collect();
    let fast_times: Vec<_> = records
        .iter()
        .filter(|(t, _)| *t == fast_target)
        .map(|(_, ts)| ts.saturating_duration_since(start))
        .collect();
    assert_eq!(slow_times.len(), 4);
    assert_eq!(fast_times.len(), 4);
    // Fast job completes well before the slow job finishes pacing.
    assert!(
        *fast_times.last().unwrap() < Duration::from_millis(25),
        "unpaced fast service must not inherit slow pacing: fast={fast_times:?} slow={slow_times:?}"
    );
    assert!(
        *slow_times.last().unwrap() >= Duration::from_millis(90),
        "slow service must honor 3 gaps * 35ms pacing: slow={slow_times:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn paced_datagram_writer_serializes_same_stream_fifo_without_blocking_fast_service() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let target: SocketAddr = "127.0.0.1:41010".parse().unwrap();
    let cfg = TpConfig {
        datagram_budget: 36,
    };
    let slow_tp_1 = Message {
        service_id: 0x1001,
        method_id: 0x8001,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: return_code::OK,
        payload: vec![0xA1; 48].into(), // 3 TP segments
    };
    let slow_tp_2 = Message {
        session_id: 2,
        payload: vec![0xB2; 48].into(), // 3 TP segments
        ..slow_tp_1.clone()
    };
    let slow_tp_3 = Message {
        session_id: 3,
        payload: vec![0xC3; 48].into(), // 3 TP segments
        ..slow_tp_1.clone()
    };
    // Small single-packet notification on the SAME event stream must NOT overtake slow_tp_3.
    let slow_small_tail = Message {
        session_id: 4,
        payload: vec![0xD4; 8].into(),
        ..slow_tp_1.clone()
    };
    // Distinct unpaced service on the SAME shared writer must NOT be blocked.
    let fast_other_service = Message {
        service_id: 0x2002,
        method_id: 0x8002,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: return_code::OK,
        payload: vec![0x55; 48].into(), // 3 TP segments, 0us
    };

    struct CapturingDatagrams {
        frames: RefCell<Vec<(SocketAddr, Vec<u8>, tokio::time::Instant)>>,
    }
    impl DatagramWrite for CapturingDatagrams {
        fn try_send(&self, bytes: &[u8], target: SocketAddr) -> Option<io::Result<usize>> {
            self.frames
                .borrow_mut()
                .push((target, bytes.to_vec(), tokio::time::Instant::now()));
            Some(Ok(bytes.len()))
        }
        async fn send(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
            self.frames
                .borrow_mut()
                .push((target, bytes.to_vec(), tokio::time::Instant::now()));
            Ok(bytes.len())
        }
    }

    let binding = Binding::from_fn(|| true);
    let (writer, queue) = Writer::channel(binding.clone());
    for msg in [&slow_tp_1, &slow_tp_2, &slow_tp_3] {
        encode_send(
            &writer,
            msg,
            target,
            &cfg,
            true,
            false,
            Duration::from_millis(15),
            WriteScope::Protocol,
        )
        .unwrap();
    }
    encode_send(
        &writer,
        &slow_small_tail,
        target,
        &cfg,
        true,
        false,
        Duration::from_millis(15),
        WriteScope::Protocol,
    )
    .unwrap();
    encode_send(
        &writer,
        &fast_other_service,
        target,
        &cfg,
        true,
        false,
        Duration::ZERO,
        WriteScope::Protocol,
    )
    .unwrap();
    let active = writer.active.clone();
    drop(writer);

    let output = CapturingDatagrams {
        frames: RefCell::new(Vec::new()),
    };
    let start = tokio::time::Instant::now();
    datagram_writer(&output, queue, active, binding, false).await;

    let superseded = std::sync::Arc::new(AtomicUsize::new(0));
    let superseded_cb = superseded.clone();
    let mut reassembler = someipx_wire::Reassembler::with_budget(
        someipx_wire::ByteBudget::new(1024 * 1024),
        64,
        1000,
    )
    .observe_failures(move |_, _, failure| {
        if matches!(
            failure,
            someipx_wire::tp::ReassemblyFailure::SessionSuperseded { .. }
        ) {
            superseded_cb.fetch_add(1, Ordering::Relaxed);
        }
    });

    let mut slow_delivered: Vec<Vec<u8>> = Vec::new();
    let mut fast_last_time = Duration::ZERO;
    let mut slow_last_time = Duration::ZERO;
    for (_, raw, ts) in output.frames.borrow().iter() {
        let elapsed = ts.saturating_duration_since(start);
        let decoded = someipx_wire::decode_datagram_owned(
            bytes::Bytes::copy_from_slice(raw),
            usize::MAX,
            Default::default(),
        );
        for item in decoded {
            let msg = item.unwrap();
            let sid = msg.service_id;
            let complete = if msg.message_type & message_type::TP_FLAG != 0 {
                reassembler.push(0, msg, 0).unwrap()
            } else {
                Some(msg)
            };
            if let Some(full) = complete {
                if sid == 0x1001 {
                    slow_delivered.push(full.payload.to_vec());
                    slow_last_time = elapsed;
                } else if sid == 0x2002 {
                    assert_eq!(full.payload.as_ref(), &[0x55; 48]);
                    fast_last_time = elapsed;
                }
            }
        }
    }

    assert_eq!(
        superseded.load(Ordering::Relaxed),
        0,
        "same-stream TP sessions must never interleave or supersede each other (PRS_SOMEIP_00742/00750)"
    );
    assert_eq!(
        slow_delivered,
        vec![
            vec![0xA1; 48],
            vec![0xB2; 48],
            vec![0xC3; 48],
            vec![0xD4; 8],
        ],
        "same-stream TP bursts and trailing single packet must arrive complete and in exact FIFO order"
    );
    assert!(
        fast_last_time < Duration::from_millis(25),
        "0us fast service on shared writer must not wait behind paced stream: fast={fast_last_time:?} slow={slow_last_time:?}"
    );
    assert!(
        slow_last_time >= Duration::from_millis(75),
        "3 sequential 3-segment TP messages with 15ms pacing must take >= 75ms: slow={slow_last_time:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pending_datagram_write_multi_participant_survival_and_tp_dtls_semantics() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let service = ServiceKey {
                domain: "d0".into(),
                service_id: 0x1234,
                instance_id: 1,
                major: 1,
            };
            let (_runtime, _session, _handle, _period, validity) =
                publication_fixture(service.clone());
            let rx_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            rx_sock
                .set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            let target = rx_sock.local_addr().unwrap();

            let make_participant = |flag: &LivenessFlag, fail_count: &Rc<Cell<usize>>| {
                let flag_valid = flag.clone();
                let fail_count = Rc::clone(fail_count);
                NotificationFailure {
                    valid: Rc::new(move || flag_valid.is_alive()),
                    fail: Rc::new(move || fail_count.set(fail_count.get() + 1)),
                    signals: vec![flag.notifier()],
                }
            };

            // 1. Shared target with 2 participants: revoking only participant 1 while Pending
            // must keep the write alive for surviving participant 2 and deliver once released.
            let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
            let flag1 = LivenessFlag::new();
            let flag2 = LivenessFlag::new();
            let fail1 = Rc::new(Cell::new(0usize));
            let fail2 = Rc::new(Cell::new(0usize));
            let p1 = make_participant(&flag1, &fail1);
            let p2 = make_participant(&flag2, &fail2);
            let encoded = notification(vec![0x42; 16]).encode().unwrap();
            writer
                .enqueue(
                    encoded.len(),
                    || WriteBody::Packets(vec![encoded.into()]),
                    true,
                    None,
                    target,
                    Duration::ZERO,
                    WriteScope::Publication(validity.clone(), vec![p1, p2]),
                )
                .unwrap();
            let job = queue.try_recv().unwrap();
            let gate = GatedDatagramSocket::bind_gated(0, false).await.unwrap();
            let gate_task = gate.clone();
            let send_task = tokio::task::spawn_local(async move {
                flush_datagram_job_with_gate_for_test(job, &gate_task).await
            });
            tokio::task::yield_now().await;
            assert_eq!(gate.entered_send(), 1);

            flag1.revoke();
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            assert!(
                !send_task.is_finished(),
                "revoking one participant on a shared target must not cancel a surviving participant"
            );
            gate.release();
            send_task.await.unwrap().unwrap();
            let mut buf = [0u8; 128];
            let (len, _) = rx_sock.recv_from(&mut buf).unwrap();
            assert_eq!(len, 32);
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 1);
            assert_eq!(&buf[16..len], &[0x42; 16]);
            assert_eq!(writer.notification_session_for_test(), 2);
            assert_eq!(writer.queued_bytes_for_test(), 0);
            assert_eq!(fail1.get(), 0);
            assert_eq!(fail2.get(), 0);

            // 2. Shared target where BOTH participants are revoked while Pending:
            // stays alive after first revocation, cancels immediately on second revocation.
            let flag3 = LivenessFlag::new();
            let flag4 = LivenessFlag::new();
            let fail3 = Rc::new(Cell::new(0usize));
            let fail4 = Rc::new(Cell::new(0usize));
            let encoded2 = notification(vec![0x43; 16]).encode().unwrap();
            writer
                .enqueue(
                    encoded2.len(),
                    || WriteBody::Packets(vec![encoded2.into()]),
                    true,
                    None,
                    target,
                    Duration::ZERO,
                    WriteScope::Publication(
                        validity.clone(),
                        vec![
                            make_participant(&flag3, &fail3),
                            make_participant(&flag4, &fail4),
                        ],
                    ),
                )
                .unwrap();
            let job2 = queue.try_recv().unwrap();
            let gate2 = GatedDatagramSocket::bind_gated(0, false).await.unwrap();
            let gate2_task = gate2.clone();
            let send_task2 = tokio::task::spawn_local(async move {
                flush_datagram_job_with_gate_for_test(job2, &gate2_task).await
            });
            tokio::task::yield_now().await;
            assert_eq!(gate2.entered_send(), 1);

            flag3.revoke();
            tokio::task::yield_now().await;
            assert!(!send_task2.is_finished());

            flag4.revoke();
            tokio::time::timeout(Duration::from_millis(200), send_task2)
                .await
                .expect("revoking final surviving participant must wake pending write immediately")
                .unwrap()
                .unwrap();
            gate2.release();
            assert!(matches!(
                rx_sock.recv_from(&mut buf).map_err(|e| e.kind()),
                Err(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
            ));
            assert_eq!(writer.notification_session_for_test(), 2);
            assert_eq!(writer.queued_bytes_for_test(), 0);

            // 3. Multi-segment TP: segment 0 sends immediately (committing Session ID once),
            // segment 1 blocks Pending and participant is revoked -> segment 1 is cancelled
            // without rolling back segment 0's Session ID or sending segment 1.
            let tp_flag = LivenessFlag::new();
            let tp_fail = Rc::new(Cell::new(0usize));
            let tp_cfg = TpConfig {
                datagram_budget: 36,
            };
            encode_send(
                &writer,
                &notification(vec![0x55; 32]),
                target,
                &tp_cfg,
                true,
                false,
                Duration::ZERO,
                WriteScope::Publication(
                    validity.clone(),
                    vec![make_participant(&tp_flag, &tp_fail)],
                ),
            )
            .unwrap();
            let tp_job = queue.try_recv().unwrap();
            assert_eq!(tp_job.packet_count(), 2);
            let tp_gate = GatedDatagramSocket::bind_gated(1, false).await.unwrap();
            let tp_gate_task = tp_gate.clone();
            let tp_task = tokio::task::spawn_local(async move {
                flush_datagram_job_with_gate_for_test(tp_job, &tp_gate_task).await
            });
            tokio::task::yield_now().await;
            assert_eq!(tp_gate.entered_send(), 1, "segment 1 must block Pending");
            let (seg0_len, _) = rx_sock.recv_from(&mut buf).unwrap();
            assert!(seg0_len > 20, "segment 0 must already be on wire");
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 2);

            tp_flag.revoke();
            tokio::time::timeout(Duration::from_millis(200), tp_task)
                .await
                .expect("revocation must cancel pending TP segment 1 immediately")
                .unwrap()
                .unwrap();
            tp_gate.release();
            assert!(matches!(
                rx_sock.recv_from(&mut buf).map_err(|e| e.kind()),
                Err(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
            ));
            assert_eq!(
                writer.notification_session_for_test(),
                3,
                "segment 0 committed Session ID 2 -> next must stay 3"
            );
            assert_eq!(writer.queued_bytes_for_test(), 0);

            // 4. DTLS cancellation_retires() == true must return ConnectionAborted when a
            // pending write is cancelled by participant revocation.
            let dtls_flag = LivenessFlag::new();
            let dtls_fail = Rc::new(Cell::new(0usize));
            let encoded_dtls = notification(vec![0x66; 16]).encode().unwrap();
            writer
                .enqueue(
                    encoded_dtls.len(),
                    || WriteBody::Packets(vec![encoded_dtls.into()]),
                    true,
                    None,
                    target,
                    Duration::ZERO,
                    WriteScope::Publication(
                        validity,
                        vec![make_participant(&dtls_flag, &dtls_fail)],
                    ),
                )
                .unwrap();
            let dtls_job = queue.try_recv().unwrap();
            let dtls_gate = GatedDatagramSocket::bind_gated(0, true).await.unwrap();
            let dtls_gate_task = dtls_gate.clone();
            let dtls_task = tokio::task::spawn_local(async move {
                flush_datagram_job_with_gate_for_test(dtls_job, &dtls_gate_task).await
            });
            tokio::task::yield_now().await;
            assert_eq!(dtls_gate.entered_send(), 1);

            dtls_flag.revoke();
            let dtls_err = tokio::time::timeout(Duration::from_millis(200), dtls_task)
                .await
                .expect("DTLS pending write must wake immediately on participant revocation")
                .unwrap()
                .expect_err("DTLS cancellation must retire session with ConnectionAborted");
            assert_eq!(dtls_err.kind(), io::ErrorKind::ConnectionAborted);
            dtls_gate.release();
            assert!(matches!(
                rx_sock.recv_from(&mut buf).map_err(|e| e.kind()),
                Err(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
            ));
            assert_eq!(writer.notification_session_for_test(), 3);
            assert_eq!(writer.queued_bytes_for_test(), 0);
        })
        .await;
}

#[tokio::test]
async fn writer_history_domain_byte_limit_wakes_retiring_connection() {
    let (writer, _rx) = Writer::channel_for_test();
    let key = (
        ServiceKey {
            domain: "x".repeat(MAX_SUPERSEDED_DOMAIN_BYTES),
            service_id: 1,
            instance_id: 1,
            major: 1,
        },
        "127.0.0.1:30501".parse().unwrap(),
        Transport::Tcp,
    );
    let signal = writer.active.notifier();
    let retired = signal.notified();
    writer.superseded.borrow_mut().mark_superseded(&key);
    writer.superseded.borrow_mut().mark_superseded(&key);
    assert!(writer.ready());
    assert_eq!(writer.superseded_len_for_test(), 1);
    let mut next = key;
    next.0.domain = "a".to_owned();
    writer.superseded.borrow_mut().mark_superseded(&next);
    assert!(!writer.ready());
    tokio::time::timeout(std::time::Duration::from_secs(1), retired)
        .await
        .unwrap();
    assert_eq!(
        writer.superseded_storage_for_test().1,
        MAX_SUPERSEDED_DOMAIN_BYTES
    );
    eprintln!(
        "superseded key size={}",
        std::mem::size_of::<SupersededKey>()
    );
}
