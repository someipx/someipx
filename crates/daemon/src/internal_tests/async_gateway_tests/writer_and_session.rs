use super::*;

#[test]
fn idle_reply_never_overtakes_an_inflight_datagram_or_retries_a_sent_packet() {
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    let socket = FastDatagrams {
        messages: RefCell::new(Vec::new()),
        attempts: Cell::new(0),
        block_at: Some(0),
        waits: Cell::new(0),
        resumed: tokio::sync::Notify::new(),
    };
    let mut reply = notification(vec![7; 64]);
    reply.message_type = message_type::RESPONSE;
    let target = "127.0.0.1:9".parse().unwrap();
    let cfg = TpConfig {
        datagram_budget: 1416,
    };
    let attempt = || {
        try_idle_udp_response(
            &socket,
            &writer,
            &reply,
            target,
            &cfg,
            &WriteScope::Protocol,
        )
        .unwrap()
    };
    assert!(!attempt()); // socket not writable
    encode_send(
        &writer,
        &reply,
        target,
        &cfg,
        true,
        false,
        Duration::ZERO,
        WriteScope::Protocol,
    )
    .unwrap();
    assert!(!attempt()); // still queued
    let job = queue.try_recv().unwrap();
    assert!(!attempt()); // dequeued, but not yet sent
    assert_eq!(socket.attempts.get(), 1);
    drop(job);
    assert!(attempt());
    assert_eq!(socket.messages.borrow().len(), 1);
    assert!(
        !try_idle_udp_response(
            &socket,
            &writer,
            &reply,
            target,
            &TpConfig {
                datagram_budget: 64
            },
            &WriteScope::Protocol
        )
        .unwrap()
    );
    writer.active.revoke();
    assert!(!attempt());
    assert_eq!(socket.attempts.get(), 2);
}
#[tokio::test(flavor = "current_thread")]
async fn idle_tcp_reply_preserves_order_and_enqueues_partial_tail() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
    let mut peer = client.unwrap();
    let (stream, peer_addr) = server.unwrap();
    stream.writable().await.unwrap();
    let stream = Rc::new(stream);
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    let reply = |payload: Vec<u8>| Message {
        service_id: 4660,
        method_id: 1,
        client_id: 2,
        session_id: 3,
        interface_version: 1,
        message_type: message_type::RESPONSE,
        return_code: 0,
        payload: payload.into(),
    };
    // Fast path writes small idle response directly without queueing.
    let small = reply(vec![0x5a; 64]);
    assert!(
        try_idle_tcp_response(&stream, &writer, &small, peer_addr, WriteScope::Protocol)
            .unwrap()
            .is_none()
    );
    assert!(queue.try_recv().is_err());
    let mut got = vec![0u8; 80];
    peer.read_exact(&mut got).await.unwrap();
    assert_eq!(&got[..16], &small.encode_header().unwrap());
    assert_eq!(&got[16..], &[0x5a; 64]);
    // Large response exceeding kernel send buffer enqueues its exact tail without losing order.
    let large = reply(vec![0xa5; 4 * 1024 * 1024]);
    let scope =
        try_idle_tcp_response(&stream, &writer, &large, peer_addr, WriteScope::Protocol).unwrap();
    if let Some(scope) = scope {
        encode_send(
            &writer,
            &large,
            peer_addr,
            &TpConfig {
                datagram_budget: usize::MAX,
            },
            false,
            false,
            Duration::ZERO,
            scope,
        )
        .unwrap();
    }
    // A follow-up frame must never bypass the queued tail.
    let follow = reply(vec![0x33; 32]);
    let scope = try_idle_tcp_response(&stream, &writer, &follow, peer_addr, WriteScope::Protocol)
        .unwrap()
        .expect("follow-up must queue behind partial tail");
    encode_send(
        &writer,
        &follow,
        peer_addr,
        &TpConfig {
            datagram_budget: usize::MAX,
        },
        false,
        false,
        Duration::ZERO,
        scope,
    )
    .unwrap();
    let local = tokio::task::LocalSet::new();
    let write_active = writer.active.clone();
    let writer_stream = stream.clone();
    drop(writer);
    local
        .run_until(async move {
            let drain = tokio::task::spawn_local(stream_writer(
                RcTcpStream(writer_stream),
                queue,
                write_active,
                false,
            ));
            let mut total = vec![0u8; 16 + 4 * 1024 * 1024 + 48];
            peer.read_exact(&mut total).await.unwrap();
            drain.await.unwrap();
            assert_eq!(&total[..16], &large.encode_header().unwrap());
            assert!(total[16..16 + 4 * 1024 * 1024].iter().all(|&b| b == 0xa5));
            assert_eq!(
                &total[16 + 4 * 1024 * 1024..32 + 4 * 1024 * 1024],
                &follow.encode_header().unwrap()
            );
            assert_eq!(&total[32 + 4 * 1024 * 1024..], &[0x33; 32]);
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn udp_tp_fast_path_is_bounded_and_blocked_records_resume_or_cancel_without_repetition() {
    let blocked_mid_burst = Some(NETWORK_DATAGRAM_BURST + 4);
    for (block_at, cancel) in [
        (None, false),
        (Some(0), false),
        (Some(0), true),
        (blocked_mid_burst, true),
    ] {
        let (runtime, owner, _, _, validity) = publication_fixture(ServiceKey {
            domain: "fast-tp".into(),
            service_id: 4660,
            instance_id: 1,
            major: 1,
        });
        let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
        encode_send(
            &writer,
            &notification(vec![7; 65536]),
            "127.0.0.1:1".parse().unwrap(),
            &TpConfig {
                datagram_budget: 1416,
            },
            true,
            false,
            Duration::ZERO,
            WriteScope::Publication(validity, Vec::new()),
        )
        .unwrap();
        let mut job = queue.try_recv().unwrap();
        let fragments = job.packet_count();
        let output = FastDatagrams {
            messages: RefCell::new(Vec::new()),
            attempts: Cell::new(0),
            block_at,
            waits: Cell::new(0),
            resumed: tokio::sync::Notify::new(),
        };
        let mut fairness_observed = false;
        let mut scratch = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), async {
            let sent = write_datagram_job(&output, &mut job, &mut scratch);
            let control = async {
                if block_at == Some(0) {
                    assert_eq!(output.messages.borrow().len(), 0);
                } else {
                    assert_eq!(output.messages.borrow().len(), NETWORK_DATAGRAM_BURST);
                    fairness_observed = true;
                }
                if cancel && block_at == blocked_mid_burst {
                    while output.waits.get() == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                if cancel {
                    runtime.disconnect(&owner);
                } else {
                    output.resumed.notify_one();
                }
            };
            let (result, ()) = tokio::join!(sent, control);
            result.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(output.waits.get(), usize::from(block_at.is_some()));
        assert_eq!(
            output.messages.borrow().len(),
            if cancel { block_at.unwrap() } else { fragments }
        );
        assert_eq!(
            writer.notification_session.get(),
            if cancel && block_at == Some(0) { 1 } else { 2 }
        );
        assert_eq!(fairness_observed, block_at != Some(0));
        let parts = output.messages.borrow();
        assert!(parts.iter().all(|message| message.session_id == 1));
        for (index, message) in parts.iter().enumerate() {
            let offset = u32::from_be_bytes(message.payload[..4].try_into().unwrap()) & !0xf;
            assert_eq!(
                offset as usize,
                index * 1392,
                "a resumed record must not replay earlier TP fragments"
            );
        }
        drop(parts);
        drop(job);
        assert_eq!(writer.bytes.get(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn udp_async_send_failures_log_only_metadata_without_readiness_error_storms() {
    struct Capture(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
    impl someipx_observability::Sink for Capture {
        fn write(&mut self, record: &[u8]) -> io::Result<()> {
            self.0
                .lock()
                .unwrap()
                .push(std::str::from_utf8(record).unwrap().to_owned());
            Ok(())
        }
    }
    let records = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let logger = someipx_observability::Logger::new(
        someipx_observability::Config::default(),
        Box::new(Capture(records.clone())),
    )
    .unwrap();
    assert!(someipx_observability::install_global(logger).is_ok());
    let target: SocketAddr = "127.0.0.1:45123".parse().unwrap();
    for kind in [
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::TimedOut,
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
    ] {
        let (writer, queue) = Writer::channel(Binding::from_fn(|| true));
        writer
            .send(
                vec![
                    notification(b"private-payload-must-not-be-logged".to_vec())
                        .encode()
                        .unwrap(),
                ],
                target,
                WriteScope::Protocol,
            )
            .unwrap();
        drop(writer);
        let output = TargetedDatagrams {
            first_error: Cell::new(Some(kind)),
            sent: RefCell::new(Vec::new()),
        };
        datagram_writer(
            &output,
            queue,
            LivenessFlag::new(),
            Binding::from_fn(|| true),
            false,
        )
        .await;
    }
    let live = Rc::new(Cell::new(true));
    let (writer, queue) = Writer::channel(Binding::from_fn({
        let live = live.clone();
        move || live.get()
    }));
    let active = LivenessFlag::new();
    let (done, completed) = tokio::sync::oneshot::channel();
    writer
        .tx
        .try_send(WriteJob {
            binding: writer.binding.clone(),
            scope: WriteScope::Protocol,
            notification: None,
            packets: Vec::new(),
            segments: None,
            stream_header: None,
            target: "127.0.0.1:0".parse().unwrap(),
            tp_separation: Duration::ZERO,
            _reservation: Reservation {
                bytes: writer.bytes.clone(),
                size: 0,
            },
            flushed: Some(done),
        })
        .unwrap();
    live.set(false);
    drop(writer);
    let output = TargetedDatagrams {
        first_error: Cell::new(None),
        sent: RefCell::new(Vec::new()),
    };
    datagram_writer(
        &output,
        queue,
        active.clone(),
        Binding::from_fn(|| true),
        false,
    )
    .await;
    assert!(!active.is_alive());
    assert!(completed.await.is_err());
    assert!(someipx_observability::flush(Duration::from_secs(1)));
    let records = records.lock().unwrap();
    assert!(records.iter().all(|record| !record.contains("127.0.0.1:0")));
    let relevant: Vec<_> = records
        .iter()
        .filter(|record| record.contains("target=127.0.0.1:45123"))
        .collect();
    assert_eq!(relevant.len(), 4);
    for (record, kind) in relevant.iter().zip([
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::TimedOut,
    ]) {
        assert!(record.contains(" WARN "));
        assert_eq!(
            record.trim_end().split_once(" - ").unwrap().1,
            format!("event=udp_send_failed target={target} kind={kind:?}")
        );
    }
    assert!(
        records
            .iter()
            .all(|record| !record.contains("private-payload-must-not-be-logged"))
    );
}
#[tokio::test(flavor = "current_thread")]
async fn udp_send_failure_is_registration_scoped_and_keeps_other_targets_writable() {
    for kind in [
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
        io::ErrorKind::TimedOut,
    ] {
        let (_runtime, _, _, _, validity) = publication_fixture(ServiceKey {
            domain: "udp-send-failure".into(),
            service_id: 4660,
            instance_id: 1,
            major: 1,
        });
        let (writer, queue) = Writer::channel(Binding::from_fn(|| true));
        let bytes = writer.bytes.clone();
        let old = Rc::new(Cell::new(0));
        let multicast_member = Rc::new(Cell::new(0));
        let replacement = Rc::new(Cell::new(0));
        let unrelated = Rc::new(Cell::new(0));
        let same_target = "127.0.0.1:3000".parse().unwrap();
        let other_target = "127.0.0.1:3001".parse().unwrap();
        for (target, failures) in [
            (
                same_target,
                vec![counted_failure(&old), counted_failure(&multicast_member)],
            ),
            (same_target, vec![counted_failure(&old)]),
            (same_target, vec![counted_failure(&replacement)]),
            (other_target, vec![counted_failure(&unrelated)]),
        ] {
            encode_send(
                &writer,
                &notification(vec![7]),
                target,
                &TpConfig {
                    datagram_budget: 1416,
                },
                true,
                false,
                Duration::ZERO,
                WriteScope::Publication(validity.clone(), failures),
            )
            .unwrap();
        }
        let output = TargetedDatagrams {
            first_error: Cell::new(Some(kind)),
            sent: RefCell::new(Vec::new()),
        };
        drop(writer);
        datagram_writer(
            &output,
            queue,
            LivenessFlag::new(),
            Binding::from_fn(|| true),
            false,
        )
        .await;
        let expected = usize::from(matches!(
            kind,
            io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::ConnectionRefused
        ));
        assert_eq!(old.get(), expected, "{kind:?}");
        assert_eq!(
            multicast_member.get(),
            expected,
            "all actual multicast participants fail together"
        );
        assert_eq!(
            replacement.get(),
            0,
            "old job cannot revoke a new period at the same endpoint"
        );
        assert_eq!(unrelated.get(), 0);
        let sent = output.sent.borrow();
        let expected_targets = if expected == 1 {
            vec![same_target, other_target]
        } else if kind == io::ErrorKind::Interrupted {
            vec![same_target, same_target, same_target, other_target]
        } else {
            vec![same_target, same_target, other_target]
        };
        assert_eq!(
            sent.iter().map(|(target, _)| *target).collect::<Vec<_>>(),
            expected_targets
        );
        assert_eq!(
            sent.iter()
                .map(|(_, message)| message.session_id)
                .collect::<Vec<_>>(),
            (1..=sent.len() as u16).collect::<Vec<_>>()
        );
        assert_eq!(bytes.get(), 0);
    }
}
#[tokio::test(flavor = "current_thread")]
async fn multicast_keeps_live_static_participant_after_dynamic_registration_expires() {
    let (_runtime, _, _, _, validity) = publication_fixture(ServiceKey {
        domain: "mixed-multicast-validity".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    });
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    let expired = Rc::new(Cell::new(1));
    encode_send(
        &writer,
        &notification(vec![7]),
        "239.1.2.3:3000".parse().unwrap(),
        &TpConfig {
            datagram_budget: 1416,
        },
        true,
        false,
        Duration::ZERO,
        WriteScope::Publication(
            validity,
            vec![counted_failure(&expired), NotificationParticipant::Static],
        ),
    )
    .unwrap();
    let output = TargetedDatagrams {
        first_error: Cell::new(None),
        sent: RefCell::new(Vec::new()),
    };
    write_datagram_job(&output, &mut queue.recv().await.unwrap(), &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(output.sent.borrow().len(), 1);
    assert_eq!(expired.get(), 1);
}
#[tokio::test(flavor = "current_thread")]
async fn udp_queue_pressure_and_withdrawal_do_not_report_peer_failure() {
    let (runtime, owner, _, _, validity) = publication_fixture(ServiceKey {
        domain: "udp-no-send-failure".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    });
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    let failures = Rc::new(Cell::new(0));
    let target = "127.0.0.1:3000".parse().unwrap();
    let config = TpConfig {
        datagram_budget: 1416,
    };
    let enqueue = || {
        encode_send(
            &writer,
            &notification(vec![7]),
            target,
            &config,
            true,
            false,
            Duration::ZERO,
            WriteScope::Publication(validity.clone(), vec![counted_failure(&failures)]),
        )
    };
    writer.bytes.set(NETWORK_QUEUE_BYTES);
    assert_eq!(enqueue().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    writer.bytes.set(0);
    for _ in 0..NETWORK_WRITER_ITEMS {
        enqueue().unwrap();
    }
    assert_eq!(enqueue().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    runtime.disconnect(&owner);
    let output = TargetedDatagrams {
        first_error: Cell::new(Some(io::ErrorKind::HostUnreachable)),
        sent: RefCell::new(Vec::new()),
    };
    while let Ok(mut job) = queue.try_recv() {
        write_datagram_job(&output, &mut job, &mut Vec::new())
            .await
            .unwrap();
    }
    assert_eq!(failures.get(), 0);
    assert_eq!(
        output.first_error.get(),
        Some(io::ErrorKind::HostUnreachable),
        "withdrawn jobs never call send_to"
    );
    assert_eq!(writer.bytes.get(), 0);
}
#[tokio::test(flavor = "current_thread")]
async fn notification_session_follows_actual_transmissions_including_tp_failure_and_wrap() {
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    let target = "127.0.0.1:1".parse().unwrap();
    let cfg = TpConfig {
        datagram_budget: 1416,
    };
    let message = notification(vec![7; 1401]);
    writer.bytes.set(NETWORK_QUEUE_BYTES);
    assert!(
        encode_send(
            &writer,
            &message,
            target,
            &cfg,
            true,
            false,
            Duration::ZERO,
            WriteScope::Protocol
        )
        .is_err()
    );
    assert_eq!(
        writer.notification_session.get(),
        1,
        "rejected enqueue cannot consume a session"
    );
    writer.bytes.set(0);
    // All three jobs are queued before any writer starts: IDs are assigned
    // in transmission order, not eagerly during message construction.
    for _ in 0..3 {
        encode_send(
            &writer,
            &message,
            target,
            &cfg,
            true,
            false,
            Duration::ZERO,
            WriteScope::Protocol,
        )
        .unwrap();
    }
    let failed = RecordedDatagrams {
        messages: RefCell::new(Vec::new()),
        limit: 0,
    };
    assert!(
        write_datagram_job(&failed, &mut queue.recv().await.unwrap(), &mut Vec::new())
            .await
            .is_err()
    );
    assert_eq!(
        writer.notification_session.get(),
        1,
        "zero-byte failure does not consume"
    );
    let partial = RecordedDatagrams {
        messages: RefCell::new(Vec::new()),
        limit: 1,
    };
    assert!(
        write_datagram_job(&partial, &mut queue.recv().await.unwrap(), &mut Vec::new())
            .await
            .is_err()
    );
    assert_eq!(partial.messages.borrow()[0].session_id, 1);
    assert_eq!(
        writer.notification_session.get(),
        2,
        "partial TP must not reuse its identifier"
    );
    let complete = RecordedDatagrams {
        messages: RefCell::new(Vec::new()),
        limit: usize::MAX,
    };
    write_datagram_job(&complete, &mut queue.recv().await.unwrap(), &mut Vec::new())
        .await
        .unwrap();
    assert!(
        complete
            .messages
            .borrow()
            .iter()
            .all(|m| m.session_id == 2 && m.client_id == 0)
    );
    assert_eq!(
        writer.notification_session.get(),
        3,
        "all TP fragments consume once"
    );
    writer.notification_session.set(u16::MAX);
    encode_send(
        &writer,
        &message,
        target,
        &cfg,
        true,
        false,
        Duration::ZERO,
        WriteScope::Protocol,
    )
    .unwrap();
    let wrap = RecordedDatagrams {
        messages: RefCell::new(Vec::new()),
        limit: usize::MAX,
    };
    write_datagram_job(&wrap, &mut queue.recv().await.unwrap(), &mut Vec::new())
        .await
        .unwrap();
    assert!(
        wrap.messages
            .borrow()
            .iter()
            .all(|m| m.session_id == u16::MAX)
    );
    assert_eq!(writer.notification_session.get(), 1);
    let other_event = Message {
        method_id: 32770,
        payload: vec![8].into(),
        ..message.clone()
    };
    encode_send(
        &writer,
        &other_event,
        "127.0.0.1:2".parse().unwrap(),
        &cfg,
        true,
        false,
        Duration::ZERO,
        WriteScope::Protocol,
    )
    .unwrap();
    let next = RecordedDatagrams {
        messages: RefCell::new(Vec::new()),
        limit: usize::MAX,
    };
    write_datagram_job(&next, &mut queue.recv().await.unwrap(), &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(
        next.messages.borrow()[0].session_id,
        1,
        "same writer counts across events and targets"
    );
    let response = Message {
        message_type: message_type::RESPONSE,
        method_id: 1,
        client_id: 42,
        session_id: 77,
        ..other_event
    };
    encode_send(
        &writer,
        &response,
        target,
        &cfg,
        true,
        false,
        Duration::ZERO,
        WriteScope::Protocol,
    )
    .unwrap();
    let replies = RecordedDatagrams {
        messages: RefCell::new(Vec::new()),
        limit: usize::MAX,
    };
    write_datagram_job(&replies, &mut queue.recv().await.unwrap(), &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(replies.messages.borrow()[0].session_id, 77);
    assert_eq!(replies.messages.borrow()[0].client_id, 42);
    assert_eq!(
        writer.notification_session.get(),
        2,
        "method replies retain the caller's identity"
    );
}
#[tokio::test(flavor = "current_thread")]
async fn stream_notifications_number_at_write_and_leave_response_identity_unchanged() {
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    let target = "127.0.0.1:1".parse().unwrap();
    for id in [32769, 32770] {
        writer
            .send_message(
                &Message {
                    method_id: id,
                    ..notification(vec![7])
                },
                target,
                WriteScope::Protocol,
                false,
            )
            .unwrap();
    }
    let response = Message {
        message_type: message_type::RESPONSE,
        method_id: 1,
        client_id: 42,
        session_id: 77,
        ..notification(vec![8])
    };
    writer
        .send_message(&response, target, WriteScope::Protocol, false)
        .unwrap();
    assert_eq!(writer.notification_session.get(), 1);
    let (mut write, mut read) = tokio::io::duplex(4096);
    for _ in 0..3 {
        write_stream_job(&mut write, &mut queue.recv().await.unwrap(), false)
            .await
            .unwrap();
    }
    let mut bytes = [0; 51];
    read.read_exact(&mut bytes).await.unwrap();
    for (frame, id) in bytes.as_chunks::<17>().0.iter().zip([1, 2, 77]) {
        assert_eq!(
            Message::decode(frame, usize::MAX, Default::default())
                .unwrap()
                .session_id,
            id
        );
    }
    assert_eq!(writer.notification_session.get(), 3);
}
#[tokio::test(flavor = "current_thread")]
async fn withdrawn_notification_before_its_first_datagram_does_not_consume_session() {
    let service = ServiceKey {
        domain: "cancelled-notification".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };
    let (runtime, owner, _, _, validity) = publication_fixture(service);
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    encode_send(
        &writer,
        &notification(vec![7; 1401]),
        "127.0.0.1:1".parse().unwrap(),
        &TpConfig {
            datagram_budget: 1416,
        },
        true,
        false,
        Duration::ZERO,
        WriteScope::Publication(validity, Vec::new()),
    )
    .unwrap();
    runtime.disconnect(&owner);
    let output = RecordedDatagrams {
        messages: RefCell::new(Vec::new()),
        limit: usize::MAX,
    };
    write_datagram_job(&output, &mut queue.recv().await.unwrap(), &mut Vec::new())
        .await
        .unwrap();
    assert!(output.messages.borrow().is_empty());
    assert_eq!(writer.notification_session.get(), 1);
}
#[tokio::test(flavor = "current_thread")]
async fn datagram_bodies_are_allocated_only_after_writer_byte_and_item_reservations() {
    let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
    let target = "127.0.0.1:1".parse().unwrap();
    let allocated = Cell::new(false);
    writer.bytes.set(NETWORK_QUEUE_BYTES);
    assert!(
        writer
            .enqueue(
                1,
                || {
                    allocated.set(true);
                    WriteBody::Packets(vec![vec![1].into()])
                },
                false,
                None,
                target,
                Duration::ZERO,
                WriteScope::Protocol
            )
            .is_err()
    );
    assert!(!allocated.get(), "exhausted bytes must not encode a body");
    writer.bytes.set(0);
    for _ in 0..NETWORK_WRITER_ITEMS {
        writer
            .send(Vec::new(), target, WriteScope::Protocol)
            .unwrap();
    }
    assert!(
        writer
            .enqueue(
                1,
                || {
                    allocated.set(true);
                    WriteBody::Packets(vec![vec![1].into()])
                },
                false,
                None,
                target,
                Duration::ZERO,
                WriteScope::Protocol
            )
            .is_err()
    );
    assert!(!allocated.get(), "exhausted objects must not encode a body");
    assert_eq!(writer.bytes.get(), 0);
    drop(queue.recv().await.unwrap());
    let message = notification(vec![7; 1401]);
    encode_send(
        &writer,
        &message,
        target,
        &TpConfig {
            datagram_budget: 1416,
        },
        true,
        false,
        Duration::ZERO,
        WriteScope::Protocol,
    )
    .unwrap();
    assert_eq!(
        writer.bytes.get(),
        1441,
        "TP overhead is included in the writer reservation"
    );
    drop(queue);
    assert_eq!(writer.bytes.get(), 0);
}
