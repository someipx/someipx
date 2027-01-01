use super::*;
use someipx_ipc::ErrorCode;
fn command(
    runtime: &someipx_runtime::Runtime,
    session: &someipx_runtime::SessionHandle,
    sequence: &mut u64,
    command: Command,
    replies: &mut someipx_runtime::RuntimeReceiver,
) -> Reply {
    *sequence += 1;
    runtime.handle(
        session,
        Request {
            id: *sequence,
            session: Some(**session),
            command,
        },
    );
    loop {
        match replies.try_recv().expect("command result") {
            ServerMessage::Result { id, result } if id == *sequence => return result.unwrap(),
            _ => {}
        }
    }
}
fn notification(payload: Vec<u8>) -> Message {
    Message {
        service_id: 4660,
        method_id: 32769,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: 0,
        payload: payload.into(),
    }
}
fn publication_fixture(
    service: ServiceKey,
) -> (
    someipx_runtime::Runtime,
    someipx_runtime::SessionHandle,
    u64,
    u64,
    someipx_runtime::PublicationValidity,
) {
    let runtime = someipx_runtime::Runtime::new(1);
    let (tx, mut replies) = runtime_channel(64);
    let session = runtime.attach("publication-owner".into(), tx).unwrap();
    let mut sequence = 0;
    let Reply::Handle { handle: publisher } = command(
        &runtime,
        &session,
        &mut sequence,
        Command::RegisterEvent {
            service: service.clone(),
            event: 32769,
        },
        &mut replies,
    ) else {
        panic!()
    };
    let Reply::Handle { handle: offer } = command(
        &runtime,
        &session,
        &mut sequence,
        Command::Provide {
            service: service.clone(),
        },
        &mut replies,
    ) else {
        panic!()
    };
    command(
        &runtime,
        &session,
        &mut sequence,
        Command::Publish {
            handle: publisher,
            payload: vec![7].into(),
            wire_prefix: None,
        },
        &mut replies,
    );
    let publication = runtime
        .take_network_publications(&service.domain, usize::MAX, usize::MAX)
        .0
        .pop()
        .unwrap();
    (runtime, session, publisher, offer, publication.validity)
}
fn enqueue_publication(writer: &Writer, publication: someipx_runtime::NetworkPublication) {
    writer
        .send(
            vec![publication.payload.as_slice().to_vec()],
            "127.0.0.1:1".parse().unwrap(),
            WriteScope::Publication(publication.validity, Vec::new()),
        )
        .unwrap();
}
struct RecordedDatagrams {
    messages: RefCell<Vec<Message>>,
    limit: usize,
}
impl DatagramWrite for RecordedDatagrams {
    async fn send(&self, bytes: &[u8], _: SocketAddr) -> io::Result<usize> {
        if self.messages.borrow().len() >= self.limit {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected send failure",
            ));
        }
        self.messages
            .borrow_mut()
            .push(Message::decode(bytes, usize::MAX, Default::default()).unwrap());
        Ok(bytes.len())
    }
}
struct TargetedDatagrams {
    first_error: Cell<Option<io::ErrorKind>>,
    sent: RefCell<Vec<(SocketAddr, Message)>>,
}
impl DatagramWrite for TargetedDatagrams {
    async fn send(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
        if let Some(kind) = self.first_error.take() {
            return Err(io::Error::new(kind, "injected OS send_to result"));
        }
        self.sent.borrow_mut().push((
            target,
            Message::decode(bytes, usize::MAX, Default::default()).unwrap(),
        ));
        Ok(bytes.len())
    }
}
fn counted_failure(count: &Rc<Cell<usize>>) -> NotificationFailure {
    let live = count.clone();
    let count = count.clone();
    NotificationFailure {
        valid: Rc::new(move || live.get() == 0),
        fail: Rc::new(move || count.set(count.get() + 1)),
        signals: Vec::new(),
    }
}
struct FastDatagrams {
    messages: RefCell<Vec<Message>>,
    attempts: Cell<usize>,
    block_at: Option<usize>,
    waits: Cell<usize>,
    resumed: tokio::sync::Notify,
}
impl DatagramWrite for FastDatagrams {
    fn try_send(&self, bytes: &[u8], _: SocketAddr) -> Option<io::Result<usize>> {
        let attempt = self.attempts.get();
        self.attempts.set(attempt + 1);
        if self.block_at == Some(attempt) {
            return Some(Err(io::ErrorKind::WouldBlock.into()));
        }
        self.messages
            .borrow_mut()
            .push(Message::decode(bytes, usize::MAX, Default::default()).unwrap());
        Some(Ok(bytes.len()))
    }
    async fn send(&self, bytes: &[u8], _: SocketAddr) -> io::Result<usize> {
        self.waits.set(self.waits.get() + 1);
        self.resumed.notified().await;
        self.messages
            .borrow_mut()
            .push(Message::decode(bytes, usize::MAX, Default::default()).unwrap());
        Ok(bytes.len())
    }
}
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
                RcTcpWrite(writer_stream),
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
                vec![b"private-payload-must-not-be-logged".to_vec()],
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
            vec![
                counted_failure(&expired),
                NotificationFailure {
                    valid: Rc::new(|| true),
                    fail: Rc::new(|| {}),
                    signals: Vec::new(),
                },
            ],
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
#[tokio::test(flavor = "current_thread")]
async fn writer_retires_queued_event_and_field_periods_but_keeps_cooperative_and_new_work() {
    let service = ServiceKey {
        domain: "writer".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };
    let runtime = someipx_runtime::Runtime::new(1);
    let (tx, mut replies) = runtime_channel(64);
    let owner = runtime.attach("owner".into(), tx).unwrap();
    let (tx, mut other_replies) = runtime_channel(64);
    let other = runtime.attach("cooperative".into(), tx).unwrap();
    let mut seq = 0;
    let mut other_seq = 0;
    let Reply::Handle { handle: event } = command(
        &runtime,
        &owner,
        &mut seq,
        Command::RegisterEvent {
            service: service.clone(),
            event: 32769,
        },
        &mut replies,
    ) else {
        panic!()
    };
    let field_command = || Command::RegisterField {
        service: service.clone(),
        field: 1,
        getter: None,
        setter: None,
        notifier: Some(32770),
        initial: Some(vec![2].into()),
        initial_wire_prefix: None,
    };
    let Reply::Handle { handle: field } =
        command(&runtime, &owner, &mut seq, field_command(), &mut replies)
    else {
        panic!()
    };
    let Reply::Handle { handle: offer } = command(
        &runtime,
        &owner,
        &mut seq,
        Command::Provide {
            service: service.clone(),
        },
        &mut replies,
    ) else {
        panic!()
    };
    let Reply::Handle {
        handle: other_event,
    } = command(
        &runtime,
        &other,
        &mut other_seq,
        Command::RegisterEvent {
            service: service.clone(),
            event: 32771,
        },
        &mut other_replies,
    )
    else {
        panic!()
    };
    command(
        &runtime,
        &other,
        &mut other_seq,
        Command::Provide {
            service: service.clone(),
        },
        &mut other_replies,
    );
    let (writer, queue) = Writer::channel(Binding::from_fn(|| true));
    writer
        .send(
            vec![vec![99; 2]],
            "127.0.0.1:1".parse().unwrap(),
            WriteScope::Protocol,
        )
        .unwrap();
    command(
        &runtime,
        &owner,
        &mut seq,
        Command::Publish {
            handle: event,
            payload: vec![1].into(),
            wire_prefix: None,
        },
        &mut replies,
    );
    enqueue_publication(
        &writer,
        runtime
            .take_network_publications("writer", usize::MAX, usize::MAX)
            .0
            .pop()
            .unwrap(),
    );
    enqueue_publication(
        &writer,
        runtime
            .field_initial_values(&service, &[32770])
            .pop()
            .unwrap(),
    );
    command(
        &runtime,
        &owner,
        &mut seq,
        Command::UpdateField {
            handle: field,
            payload: vec![3].into(),
            notify: true,
            wire_prefix: None,
        },
        &mut replies,
    );
    enqueue_publication(
        &writer,
        runtime
            .take_network_publications("writer", usize::MAX, usize::MAX)
            .0
            .pop()
            .unwrap(),
    );
    command(
        &runtime,
        &other,
        &mut other_seq,
        Command::Publish {
            handle: other_event,
            payload: vec![4].into(),
            wire_prefix: None,
        },
        &mut other_replies,
    );
    enqueue_publication(
        &writer,
        runtime
            .take_network_publications("writer", usize::MAX, usize::MAX)
            .0
            .pop()
            .unwrap(),
    );
    let (output, mut input) = tokio::io::duplex(1);
    let consumed = stream_writer(output, queue, writer.active.clone(), false);
    let changed = async {
        // First protocol job fills the duplex while the old notifications
        // remain in the real bounded Writer channel.
        tokio::task::yield_now().await;
        assert!(writer.bytes.get() > 2);
        command(
            &runtime,
            &owner,
            &mut seq,
            Command::Release { handle: offer },
            &mut replies,
        );
        command(
            &runtime,
            &owner,
            &mut seq,
            Command::Provide {
                service: service.clone(),
            },
            &mut replies,
        );
        command(
            &runtime,
            &owner,
            &mut seq,
            Command::Publish {
                handle: event,
                payload: vec![5].into(),
                wire_prefix: None,
            },
            &mut replies,
        );
        enqueue_publication(
            &writer,
            runtime
                .take_network_publications("writer", usize::MAX, usize::MAX)
                .0
                .pop()
                .unwrap(),
        );
        // A new-period Field initial is also invalidated independently by
        // unregister/re-register, without stopping the whole service.
        enqueue_publication(
            &writer,
            runtime
                .field_initial_values(&service, &[32770])
                .pop()
                .unwrap(),
        );
        command(
            &runtime,
            &owner,
            &mut seq,
            Command::Release { handle: field },
            &mut replies,
        );
        command(&runtime, &owner, &mut seq, field_command(), &mut replies);
        enqueue_publication(
            &writer,
            runtime
                .field_initial_values(&service, &[32770])
                .pop()
                .unwrap(),
        );
        let bytes = writer.bytes.clone();
        let (done, completed) = tokio::sync::oneshot::channel();
        writer
            .tx
            .try_send(WriteJob {
                binding: writer.binding.clone(),
                scope: WriteScope::Protocol,
                notification: None,
                packets: vec![],
                segments: None,
                stream_header: None,
                target: "127.0.0.1:1".parse().unwrap(),
                tp_separation: Duration::ZERO,
                _reservation: Reservation {
                    bytes: bytes.clone(),
                    size: 0,
                },
                flushed: Some(done),
            })
            .unwrap_or_else(|_| panic!("flush enqueue"));
        drop(writer);
        let mut received = Vec::new();
        input.read_to_end(&mut received).await.unwrap();
        completed.await.unwrap();
        assert_eq!(received, vec![99, 99, 4, 5, 2]);
        assert_eq!(bytes.get(), 0);
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(consumed, changed);
    })
    .await
    .unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn endpoint_generation_retires_pending_protocol_jobs_without_closing_other_networks() {
    use std::future::Future;
    let host = Arc::new(crate::host::HostMonitor::new());
    let endpoints = Arc::new(EndpointPool::new(Arc::clone(&host)));
    let original = someipx_platform::interfaces().unwrap();
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    }
    .to_owned();
    let address = "127.0.0.1".parse().unwrap();
    let stable_address = "127.0.0.2".parse().unwrap();
    let mut observed = original.clone();
    observed.push(someipx_platform::InterfaceAddress {
        interface: "stable-test".into(),
        address: stable_address,
        index: 999,
        up: true,
    });
    host.observe_for_test(observed.clone());
    let generation = host.network_generation(&interface, address).unwrap();
    let stable_generation = host
        .network_generation("stable-test", stable_address)
        .unwrap();
    let writer_binding = Binding::new(Arc::clone(&endpoints), {
        let host = Arc::clone(&host);
        move || host.network_generation(&interface, address) == Some(generation)
    });
    let stable_binding = Binding::new(Arc::clone(&endpoints), {
        let host = Arc::clone(&host);
        move || host.network_generation("stable-test", stable_address) == Some(stable_generation)
    });
    let (writer, queue) = Writer::channel(writer_binding);
    let (stable, stable_queue) = Writer::channel(stable_binding);
    let message = Message {
        service_id: 1,
        method_id: 1,
        client_id: 1,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::RESPONSE,
        return_code: return_code::OK,
        payload: vec![7; 64].into(),
    };
    let target = "127.0.0.1:1".parse().unwrap();
    writer
        .send_message(&message, target, WriteScope::Protocol, false)
        .unwrap();
    writer
        .send_message(&message, target, WriteScope::Protocol, false)
        .unwrap();
    stable
        .send_message(&message, target, WriteScope::Protocol, false)
        .unwrap();
    let bytes = writer.bytes.clone();
    let stable_bytes = stable.bytes.clone();
    let (mut output, mut input) = tokio::io::duplex(1);
    let (mut stable_output, mut stable_input) = tokio::io::duplex(1);
    output.write_all(&[99]).await.unwrap();
    stable_output.write_all(&[88]).await.unwrap();
    let send = stream_writer(output, queue, writer.active.clone(), false);
    let stable_send = stream_writer(stable_output, stable_queue, stable.active.clone(), false);
    tokio::pin!(send, stable_send);
    std::future::poll_fn(|cx| {
        assert!(send.as_mut().poll(cx).is_pending());
        assert!(stable_send.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    observed.retain(|current| current.address != address);
    host.observe_for_test(observed);
    tokio::time::timeout(Duration::from_millis(200), &mut send)
        .await
        .expect("invalid endpoint must wake a Pending protocol write");
    assert_eq!(bytes.get(), 0);
    assert!(!writer.ready());
    let mut old_bytes = Vec::new();
    input.read_to_end(&mut old_bytes).await.unwrap();
    assert_eq!(old_bytes, [99]);
    assert!(stable.ready());
    std::future::poll_fn(|cx| {
        assert!(stable_send.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(stable);
    let receive = async {
        let mut bytes = Vec::new();
        stable_input.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes[0], 88);
        assert_eq!(&bytes[1..], message.encode().unwrap());
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(&mut stable_send, receive);
    })
    .await
    .unwrap();
    assert_eq!(stable_bytes.get(), 0);
}
#[tokio::test(flavor = "current_thread")]
async fn pending_stream_publication_is_woken_on_withdrawal_before_or_after_first_byte() {
    for partial in [false, true] {
        let service = ServiceKey {
            domain: "pending".into(),
            service_id: 4660,
            instance_id: 1,
            major: 1,
        };
        let (runtime, owner, _, _, validity) = publication_fixture(service);
        let (writer, mut queue) = Writer::channel(Binding::from_fn(|| true));
        writer
            .send_message(
                &notification(vec![7; 64]),
                "127.0.0.1:1".parse().unwrap(),
                WriteScope::Publication(validity, Vec::new()),
                false,
            )
            .unwrap();
        let bytes = writer.bytes.clone();
        let mut job = queue.recv().await.unwrap();
        let (mut output, mut input) = tokio::io::duplex(1);
        if !partial {
            output.write_all(&[99]).await.unwrap();
        }
        let send = async {
            let result = write_stream_job(&mut output, &mut job, false).await;
            if partial {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
            } else {
                result.unwrap();
            }
            output.shutdown().await.unwrap();
            drop(job);
        };
        let withdraw = async {
            tokio::task::yield_now().await;
            runtime.disconnect(&owner);
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(send, withdraw);
        })
        .await
        .unwrap();
        let mut received = Vec::new();
        input.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, if partial { vec![0x12] } else { vec![99] });
        assert_eq!(
            writer.notification_session.get(),
            if partial { 2 } else { 1 },
            "stream consumes only at the first accepted byte"
        );
        assert_eq!(bytes.get(), 0);
    }
}
#[tokio::test(flavor = "current_thread")]
async fn tls_pending_write_may_have_ciphertext_and_cannot_be_reused_after_withdrawal() {
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode, SslVersion},
        x509::{X509, X509NameBuilder},
    };
    use std::{
        future::Future,
        io::{Read, Write},
        sync::{Arc, Mutex},
    };
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    acceptor.set_certificate(&cert).unwrap();
    acceptor.set_private_key(&key).unwrap();
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (raw, _) = listener.accept().unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        raw.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut stream = acceptor.accept(raw).unwrap();
        let mut bytes = [0u8; 64];
        match stream.read(&mut bytes) {
            Ok(0) | Err(_) => {}
            Ok(_) => panic!("withdrawn partial TLS record must not deliver application data"),
        }
    });
    #[derive(Debug)]
    struct GateBio {
        raw: std::net::TcpStream,
        allowance: Arc<Mutex<Option<usize>>>,
        ciphertext: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl Read for GateBio {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.raw.read(bytes)
        }
    }
    impl Write for GateBio {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut allowance = self.allowance.lock().unwrap();
            match *allowance {
                Some(0) => Err(io::ErrorKind::WouldBlock.into()),
                Some(left) => {
                    let written = self.raw.write(&bytes[..bytes.len().min(left)])?;
                    *allowance = Some(left - written);
                    self.ciphertext
                        .fetch_add(written, std::sync::atomic::Ordering::SeqCst);
                    Ok(written)
                }
                None => self.raw.write(bytes),
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            self.raw.flush()
        }
    }
    struct TlsIo(
        openssl::ssl::SslStream<GateBio>,
        Arc<std::sync::atomic::AtomicUsize>,
    );
    impl AsyncWrite for TlsIo {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match self.0.write(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => std::task::Poll::Pending,
                result => std::task::Poll::Ready(result),
            }
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(self.0.flush())
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    let allowance = Arc::new(Mutex::new(None));
    let ciphertext = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let raw = std::net::TcpStream::connect(address).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    raw.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    let stream = connector
        .build()
        .connect(
            "localhost",
            GateBio {
                raw,
                allowance: allowance.clone(),
                ciphertext: ciphertext.clone(),
            },
        )
        .unwrap();
    stream.get_ref().raw.set_nonblocking(true).unwrap();
    *allowance.lock().unwrap() = Some(1);
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let output = TlsIo(stream, attempts.clone());
    let service = ServiceKey {
        domain: "pending-tls".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };
    let (runtime, owner, _, _, validity) = publication_fixture(service);
    let (writer, queue) = Writer::channel(Binding::from_fn(|| true));
    writer
        .send_message(
            &notification(vec![7; 64]),
            address,
            WriteScope::Publication(validity, Vec::new()),
            false,
        )
        .unwrap();
    let mut response = notification(vec![9; 32]);
    response.message_type = message_type::RESPONSE;
    writer
        .send_message(&response, address, WriteScope::Protocol, false)
        .unwrap();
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
            target: address,
            tp_separation: Duration::ZERO,
            _reservation: Reservation {
                bytes: writer.bytes.clone(),
                size: 0,
            },
            flushed: Some(done),
        })
        .unwrap_or_else(|_| panic!("flush enqueue"));
    {
        let send = stream_writer(output, queue, writer.active.clone(), true);
        tokio::pin!(send);
        std::future::poll_fn(|cx| {
            assert!(send.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(
            ciphertext.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "SSL_write already sent ciphertext although its plaintext write is Pending"
        );
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        runtime.disconnect(&owner);
        tokio::time::timeout(Duration::from_millis(200), send)
            .await
            .unwrap();
    }
    peer.join().unwrap();
    assert!(!writer.ready());
    assert_eq!(
        attempts.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "no replacement frame may retry the interrupted SSL_write"
    );
    assert_eq!(ciphertext.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(completed.await.is_err());
    assert_eq!(writer.bytes.get(), 0);
}
#[tokio::test(flavor = "current_thread")]
async fn partial_publication_failure_closes_writer_reclaims_queue_and_finishes_waiters() {
    let service = ServiceKey {
        domain: "interrupted".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };
    let (runtime, owner, _, _, validity) = publication_fixture(service);
    let (writer, queue) = Writer::channel(Binding::from_fn(|| true));
    let target = "127.0.0.1:1".parse().unwrap();
    writer
        .send_message(
            &notification(vec![7; 64]),
            target,
            WriteScope::Publication(validity, Vec::new()),
            false,
        )
        .unwrap();
    writer
        .send(vec![vec![8; 64]], target, WriteScope::Protocol)
        .unwrap();
    let (done, completed) = tokio::sync::oneshot::channel();
    writer
        .tx
        .try_send(WriteJob {
            binding: writer.binding.clone(),
            scope: WriteScope::Protocol,
            notification: None,
            packets: vec![],
            segments: None,
            stream_header: None,
            target,
            tp_separation: Duration::ZERO,
            _reservation: Reservation {
                bytes: writer.bytes.clone(),
                size: 0,
            },
            flushed: Some(done),
        })
        .unwrap_or_else(|_| panic!("flush enqueue"));
    let (output, mut input) = tokio::io::duplex(1);
    let send = stream_writer(output, queue, writer.active.clone(), false);
    let withdraw = async {
        tokio::task::yield_now().await;
        runtime.disconnect(&owner);
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(send, withdraw);
    })
    .await
    .unwrap();
    assert!(!writer.ready());
    assert!(writer.tx.is_closed());
    assert_eq!(writer.bytes.get(), 0);
    assert!(completed.await.is_err());
    let mut received = Vec::new();
    input.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, vec![0x12]);
}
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
        failures: vec![],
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
        failures: vec![],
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
        failures: Vec::new(),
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
                        failures: Vec::new()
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
