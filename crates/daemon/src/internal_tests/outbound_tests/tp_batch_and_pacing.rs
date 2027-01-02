use super::*;

#[tokio::test(flavor = "current_thread")]
async fn shared_udp_association_isolates_slow_tp_pacing_from_fast_method() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let iface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer_port = peer.local_addr().unwrap().port();
            let text = format!(
                "schema_version = 1\n\
                [[domains]]\nname='d'\ninterface='{iface}'\naddress='127.0.0.1'\n\
                [[remote_services]]\ndomain='d'\nservice_id=0x1234\ninstance_id=1\nmajor=1\naddress='127.0.0.1'\nudp_port={peer_port}\n\
                [[remote_services.methods]]\nid=1\ntransport='udp'\nfire_and_forget=true\ntp_separation_time_us=35000\n\
                [[remote_services.methods]]\nid=2\ntransport='udp'\nfire_and_forget=true\ntp_separation_time_us=0\n"
            );
            let doc = someipx_config::ConfigDocument::parse("tp-iso.toml", &text).unwrap();
            let mut store = someipx_config::ConfigStore::new();
            store.attach("tp-iso", vec![doc]).unwrap();
            let domain = &store.effective().domains["d"];
            let remote = store.effective().remote_services.values().next().unwrap();
            let route = crate::remote::Route::from_config(remote).unwrap();
            let outbound = Outbound::new(ctx.clone(), route, domain, None);

            // Payload > 1400 bytes produces 4 TP segments at default 1416 UDP budget.
            let payload = vec![0xab; 4500];
            let start = tokio::time::Instant::now();
            let receiver = tokio::task::spawn_local(async move {
                let mut slow_times = Vec::new();
                let mut fast_times = Vec::new();
                let mut buf = [0u8; 2048];
                while slow_times.len() < 4 || fast_times.len() < 4 {
                    let (n, _) = tokio::time::timeout(
                        Duration::from_secs(2),
                        peer.recv_from(&mut buf),
                    )
                    .await
                    .expect("expected TP datagram")
                    .unwrap();
                    assert!(n >= 20);
                    let method_id = u16::from_be_bytes([buf[2], buf[3]]);
                    let elapsed = start.elapsed();
                    if method_id == 1 {
                        slow_times.push(elapsed);
                    } else if method_id == 2 {
                        fast_times.push(elapsed);
                    }
                }
                (slow_times, fast_times)
            });

            let slow_call = outbound.call(
                None,
                1,
                payload.clone(),
                None,
                true,
                Duration::from_secs(2),
            );
            let fast_call = async {
                tokio::time::sleep(Duration::from_millis(2)).await;
                outbound
                    .call(None, 2, payload, None, true, Duration::from_secs(2))
                    .await
            };
            let (slow_res, fast_res) = tokio::join!(slow_call, fast_call);
            slow_res.unwrap();
            fast_res.unwrap();
            let (slow_times, fast_times) = receiver.await.unwrap();
            assert_eq!(slow_times.len(), 4);
            assert_eq!(fast_times.len(), 4);
            assert!(
                *fast_times.last().unwrap() < Duration::from_millis(30),
                "fast method must not wait for slow method pacing: fast={fast_times:?} slow={slow_times:?}"
            );
            assert!(
                *slow_times.last().unwrap() >= Duration::from_millis(90),
                "slow method must honor 35ms inter-segment spacing: slow={slow_times:?}"
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn outbound_udp_paced_same_method_serializes_fifo_and_isolates_single_request_timeout() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let iface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer_port = peer.local_addr().unwrap().port();
            let text = format!(
                "schema_version = 1\n\
                [[domains]]\nname='d'\ninterface='{iface}'\naddress='127.0.0.1'\n\
                [[remote_services]]\ndomain='d'\nservice_id=0x1235\ninstance_id=1\nmajor=1\naddress='127.0.0.1'\nudp_port={peer_port}\n\
                [[remote_services.methods]]\nid=1\ntransport='udp'\nfire_and_forget=true\ntp_separation_time_us=15000\n\
                [[remote_services.methods]]\nid=2\ntransport='udp'\nfire_and_forget=true\ntp_separation_time_us=0\n"
            );
            let doc = someipx_config::ConfigDocument::parse("tp-fifo.toml", &text).unwrap();
            let mut store = someipx_config::ConfigStore::new();
            store.attach("tp-fifo", vec![doc]).unwrap();
            let domain = &store.effective().domains["d"];
            let remote = store.effective().remote_services.values().next().unwrap();
            let route = crate::remote::Route::from_config(remote).unwrap();
            let outbound = Outbound::new(ctx.clone(), route, domain, None);

            // 3 concurrent multi-segment TP calls (each 3 segments at 1416 UDP budget)
            // on the SAME paced method 1, plus 1 fast 0us call on method 2.
            let p1 = vec![0x11; 3200];
            let p2 = vec![0x22; 3200];
            let p3 = vec![0x33; 3200];
            let p_fast = vec![0x77; 3200];

            let start = tokio::time::Instant::now();
            let superseded = std::sync::Arc::new(AtomicUsize::new(0));
            let superseded_cb = superseded.clone();
            let receiver = tokio::task::spawn_local(async move {
                let mut reassembler = someipx_wire::Reassembler::with_budget(
                    someipx_wire::ByteBudget::new(1024 * 1024),
                    64,
                    2000,
                )
                .observe_failures(move |_, _, failure| {
                    if matches!(
                        failure,
                        someipx_wire::tp::ReassemblyFailure::SessionSuperseded { .. }
                    ) {
                        superseded_cb.fetch_add(1, Ordering::Relaxed);
                    }
                });
                let mut slow_msgs: Vec<Vec<u8>> = Vec::new();
                let mut fast_done_at = None;
                let mut buf = [0u8; 2048];
                while slow_msgs.len() < 3 || fast_done_at.is_none() {
                    let (n, _) = tokio::time::timeout(
                        Duration::from_secs(4),
                        peer.recv_from(&mut buf),
                    )
                    .await
                    .expect("expected UDP TP datagram")
                    .unwrap();
                    let decoded = someipx_wire::decode_datagram_owned(
                        bytes::Bytes::copy_from_slice(&buf[..n]),
                        usize::MAX,
                        Default::default(),
                    );
                    for item in decoded {
                        let msg = item.unwrap();
                        let mid = msg.method_id;
                        if let Some(full) = reassembler.push(0, msg, 0).unwrap() {
                            if mid == 1 {
                                slow_msgs.push(full.payload.to_vec());
                            } else if mid == 2 {
                                assert_eq!(full.payload.as_ref(), &[0x77; 3200]);
                                fast_done_at = Some(start.elapsed());
                            }
                        }
                    }
                }
                (peer, slow_msgs, fast_done_at.unwrap())
            });

            // Fire 3 concurrent paced TP calls on method 1 + 1 unpaced fast call on method 2.
            let c1 = outbound.call(None, 1, p1.clone(), None, true, Duration::from_secs(3));
            let c2 = outbound.call(None, 1, p2.clone(), None, true, Duration::from_secs(3));
            let c3 = outbound.call(None, 1, p3.clone(), None, true, Duration::from_secs(3));
            let c_fast = async {
                tokio::time::sleep(Duration::from_millis(2)).await;
                outbound
                    .call(None, 2, p_fast, None, true, Duration::from_secs(3))
                    .await
            };
            let (r1, r2, r3, rf) = tokio::join!(c1, c2, c3, c_fast);
            r1.unwrap();
            r2.unwrap();
            r3.unwrap();
            rf.unwrap();

            let (peer, slow_msgs, fast_done_at) = receiver.await.unwrap();
            assert_eq!(
                superseded.load(Ordering::Relaxed),
                0,
                "concurrent paced calls on same (service, method) must not interleave or supersede TP sessions"
            );
            assert_eq!(slow_msgs, vec![p1, p2, p3]);
            assert!(
                fast_done_at < Duration::from_millis(40),
                "0us fast method on shared UDP association must not wait for slow method FIFO: {fast_done_at:?}"
            );

            // Verify a single request timing out on its own deadline does NOT tear down the shared association.
            let expired = outbound
                .call(None, 1, vec![0x99; 3200], None, true, Duration::from_millis(5))
                .await;
            assert!(
                matches!(expired, Err(ref e) if e.kind() == io::ErrorKind::TimedOut),
                "expected single-request timeout, got {expired:?}"
            );
            // Subsequent call on the same shared association succeeds immediately.
            let recv_after = tokio::task::spawn_local(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    let msg = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
                    if msg.method_id == 2 && msg.payload.as_ref() == b"still-alive" {
                        return;
                    }
                }
            });
            outbound
                .call(
                    None,
                    2,
                    b"still-alive".to_vec(),
                    None,
                    true,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            recv_after.await.unwrap();
        })
        .await;
}

fn tp_notification_fixture() -> (
    Arc<ServiceContract>,
    someipx_runtime::connections::Connection,
    Message,
) {
    let config = someipx_config::ConfigDocument::parse(
        "batch",
        r#"
schema_version=1
[[domains]]
name="d"
interface="test"
address="127.0.0.1"
[[services]]
domain="d"
service_id=4660
instance_id=1
major=1
udp_port=30501
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
"#,
    )
    .unwrap();
    let contract = Arc::new(config.services[0].contract.clone());
    let diagnostic = someipx_runtime::connections::Monitor::default().register(
        someipx_runtime::connections::Identity {
            domain: "d".into(),
            services: vec![],
            role: "outbound",
            transport: "udp",
            local: None,
            peer: None,
            recoverable: true,
        },
    );
    let message = Message {
        service_id: 4660,
        method_id: 32769,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: 0,
        payload: (0..65536)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>()
            .into(),
    };
    (contract, diagnostic, message)
}

#[test]
fn tp_batch_replays_sixteen_connected_receivers() {
    let (contract, diagnostic, message) = tp_notification_fixture();
    let members = parking_lot::RwLock::new(vec![Arc::downgrade(&contract)]);
    let mut packets: Vec<_> = segment_parts(
        &message,
        &TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap()
    .map(|part| part.encode())
    .collect();
    assert_eq!(packets.len(), 48);
    let events = std::env::var("SOMEIPX_TP_EVENTS").map_or(2, |s| s.parse::<u16>().unwrap());
    assert!(events > 0);
    let mut ready = Vec::new();
    for width in [1, UDP_BATCH_SIZE, UDP_BATCH_SIZE, 1] {
        let mut receivers: Vec<_> = (0..16)
            .map(|_| Reassembler::new(TP_RECEIVER_BYTES, TP_RECEIVER_SESSIONS, 1000))
            .collect();
        let start = Instant::now();
        for session in 1..=events {
            for packet in &mut packets {
                packet[10..12].copy_from_slice(&session.to_be_bytes());
            }
            let frames: Vec<_> = packets.iter().map(Vec::as_slice).collect();
            for r in &mut receivers {
                for burst in frames.chunks(NETWORK_DATAGRAM_BURST) {
                    for chunk in burst.chunks(width) {
                        assert!(datagram_batch_events(
                            chunk,
                            Default::default(),
                            &members,
                            r,
                            start,
                            start,
                            &diagnostic,
                            &mut ready
                        ));
                    }
                }
                assert_eq!(ready.len(), 1);
                let Event::Message(m, received_at) = ready.pop().unwrap() else {
                    panic!("expected notification")
                };
                assert_eq!(received_at, start);
                assert_eq!(m.session_id, session);
                assert_eq!(m.message_type, message_type::NOTIFICATION);
                assert_eq!(m.payload, message.payload);
                drop(m);
                assert_eq!(r.usage(), (0, 0));
            }
        }
        eprintln!(
            "width={width} messages={} elapsed_us={}",
            u32::from(events) * 16,
            start.elapsed().as_micros()
        );
    }
}

#[test]
fn tp_batch_respects_header_changes_reordering_and_terminal_frames() {
    let (contract, diagnostic, mut message) = tp_notification_fixture();
    let members = parking_lot::RwLock::new(vec![Arc::downgrade(&contract)]);
    message.payload = message.payload.slice(..96);
    let parts = |id| {
        let m = Message {
            session_id: id,
            ..message.clone()
        };
        segment_parts(
            &m,
            &TpConfig {
                datagram_budget: 36,
            },
        )
        .unwrap()
        .map(|s| s.encode())
        .collect::<Vec<_>>()
    };
    let old = parts(1);
    let current = parts(2);
    let mut unknown = current[2].clone();
    unknown[3] += 1;
    unknown[20] = 255;
    let mut invalid = current[2].clone();
    invalid[12] = 2;
    invalid[20] = 254;
    let mut combined = current[5].clone();
    combined.extend_from_slice(&message.encode().unwrap());
    let frames: [&[u8]; 10] = [
        &old[0],
        &old[1],
        &current[0],
        &current[1],
        &unknown,
        &invalid,
        &current[2],
        &current[4],
        &current[3],
        &combined,
    ];
    let start = Instant::now();
    for width in [1, UDP_BATCH_SIZE] {
        let mut r = Reassembler::new(4096, 2, 100);
        let mut ready = Vec::new();
        for chunk in frames.chunks(width) {
            datagram_batch_events(
                chunk,
                Default::default(),
                &members,
                &mut r,
                start,
                start,
                &diagnostic,
                &mut ready,
            );
        }
        assert_eq!(ready.len(), 2);
        for (event, id) in ready.into_iter().zip([2, 1]) {
            let Event::Message(m, _) = event else {
                panic!("expected notification")
            };
            assert_eq!(
                m,
                Message {
                    session_id: id,
                    ..message.clone()
                }
            );
        }
        assert_eq!(r.usage(), (0, 0));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn tp_batch_connected_udp_receives_full_bursts_and_a_small_tail() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (contract, diagnostic, message) = tp_notification_fixture();
            let members = Arc::new(parking_lot::RwLock::new(vec![Arc::downgrade(&contract)]));
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let raw = someipx_platform::bind_domain_udp(
                "127.0.0.1:0".parse().unwrap(),
                "lo",
                someipx_config::SocketTuning::new(
                    someipx_config::SocketBuffers::default().udp(),
                    Default::default(),
                ),
            )
            .unwrap();
            raw.set_nonblocking(true).unwrap();
            raw.connect(peer.local_addr().unwrap()).unwrap();
            peer.connect(raw.local_addr().unwrap()).unwrap();
            let ctx = test_ctx();
            let mut connection = datagram(
                ctx,
                raw,
                1416,
                members,
                1000,
                Default::default(),
                diagnostic,
                None,
            )
            .await
            .unwrap();
            // Queue the full burst before the single-threaded receiver task can run.
            for part in segment_parts(
                &message,
                &TpConfig {
                    datagram_budget: 1416,
                },
            )
            .unwrap()
            {
                peer.send(&part.encode()).unwrap();
            }
            let tail = Message {
                session_id: 2,
                payload: vec![42].into(),
                ..message.clone()
            };
            peer.send(&tail.encode().unwrap()).unwrap();
            for expected in [message, tail] {
                let event = tokio::time::timeout(Duration::from_secs(2), connection.events.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(event, Event::Message(m,_) if m==expected));
            }
        })
        .await;
}

#[tokio::test]
async fn connected_udp_yields_across_short_batches_before_next_burst() {
    for (tp, limit) in [(false, UDP_BATCH_SIZE), (true, NETWORK_DATAGRAM_BURST)] {
        let mut burst = ReceiveBurst::default();
        // Only the first batch contains TP. Following short reads must
        // neither reset the budget nor shrink it mid-burst.
        burst.account(3, tp).await;
        assert_eq!(burst.capacity(), (limit - 3).min(UDP_BATCH_SIZE));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for _ in 3..limit - 1 {
            let mut step = std::pin::pin!(burst.account(1, false));
            assert!(step.as_mut().poll(&mut cx).is_ready());
        }
        assert_eq!(burst.capacity(), 1);
        {
            let mut step = std::pin::pin!(burst.account(1, false));
            assert!(step.as_mut().poll(&mut cx).is_pending());
            step.await;
        }
        assert_eq!(burst.capacity(), UDP_BATCH_SIZE);
        assert!(!burst.saw_tp);
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn offloaded_udp_receiver_delivers_tp_and_writes_without_domain_pollin() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let runtime = std::sync::Arc::new(someipx_runtime::Runtime::with_shards(1, 2));
            let daemon = crate::context::DaemonContext::new(std::sync::Arc::clone(&runtime));
            let (configuration, config_worker) = crate::Configuration::new(
                someipx_config::ConfigStore::new(),
                std::sync::Arc::clone(&daemon),
            )
            .unwrap();
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let pool = crate::execution::WorkerPool::start(
                std::sync::Arc::clone(&daemon),
                configuration.clone(),
                crate::ipc_session::AdminPolicy::for_current_user(),
                true,
                stop_rx,
            )
            .unwrap();
            let (contract, diagnostic, message) = tp_notification_fixture();
            let members = Arc::new(parking_lot::RwLock::new(vec![Arc::downgrade(&contract)]));
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            raw.set_nonblocking(true).unwrap();
            raw.connect(peer.local_addr().unwrap()).unwrap();
            peer.connect(raw.local_addr().unwrap()).unwrap();
            let ctx = crate::context::WorkerContext::new(0, std::sync::Arc::clone(&daemon));
            let mut connection = datagram(
                ctx,
                raw,
                1416,
                members,
                1000,
                Default::default(),
                diagnostic,
                Some((daemon.as_ref(), 1, Instant::now() + Duration::from_secs(2))),
            )
            .await
            .unwrap();
            assert!(
                connection
                    .udp
                    .as_ref()
                    .is_some_and(|udp| !udp.is_local() && udp.local_socket().is_none()),
                "offloaded socket must keep direct write handle without registering a tokio UdpSocket on the domain reactor"
            );
            for part in segment_parts(
                &message,
                &TpConfig {
                    datagram_budget: 1416,
                },
            )
            .unwrap()
            {
                peer.send(&part.encode()).unwrap();
            }
            let event = tokio::time::timeout(Duration::from_secs(2), connection.events.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(event, Event::Message(m, _) if m == message));

            // Verify outbound sends still work over the offloaded write handle.
            let ping = b"hello-offload";
            let write_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let write_raw_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            write_raw_probe.set_nonblocking(true).unwrap();
            write_raw_probe
                .connect(write_peer.local_addr().unwrap())
                .unwrap();
            let mut write_probe =
                UdpWriteHandle::new(UdpSocketHandle::offloaded(Rc::new(write_raw_probe)));
            assert_eq!(
                write_probe
                    .send(ping, Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap()
                    .1,
                ping.len()
            );
            let mut buf = [0u8; 32];
            write_peer
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let (n, _) = write_peer.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], ping);

            // Dropping the connection closes reader_tx and lets the offloaded task exit cleanly.
            drop(connection);
            let _ = stop_tx.send(true);
            pool.join().unwrap();
            drop(configuration);
            config_worker.join().unwrap();
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn offloaded_udp_rr_send_timestamp_precedes_fast_cross_core_reply() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let runtime = std::sync::Arc::new(someipx_runtime::Runtime::with_shards(1, 2));
            let daemon = crate::context::DaemonContext::new(std::sync::Arc::clone(&runtime));
            let (configuration, config_worker) = crate::Configuration::new(
                someipx_config::ConfigStore::new(),
                std::sync::Arc::clone(&daemon),
            )
            .unwrap();
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let pool = crate::execution::WorkerPool::start(
                std::sync::Arc::clone(&daemon),
                configuration.clone(),
                crate::ipc_session::AdminPolicy::for_current_user(),
                true,
                stop_rx,
            )
            .unwrap();
            let ctx = crate::context::WorkerContext::new(0, std::sync::Arc::clone(&daemon));
            ctx.host().sample_interfaces().unwrap();
            let echo_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let peer_addr = echo_peer.local_addr().unwrap();
            let echo_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let echo_stop_bg = Arc::clone(&echo_stop);
            echo_peer
                .set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
            let echo_thread = std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while !echo_stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                    if let Ok((n, from)) = echo_peer.recv_from(&mut buf)
                        && n >= 16
                    {
                        buf[14] = message_type::RESPONSE;
                        buf[15] = return_code::OK;
                        let _ = echo_peer.send_to(&buf[..n], from);
                    }
                }
            });

            let def = Rc::new(definition(&ctx, peer_addr.port()));
            let contract = Arc::new(def.interface.clone());
            let members = Arc::new(parking_lot::RwLock::new(vec![Arc::downgrade(&contract)]));
            let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            raw.set_nonblocking(true).unwrap();
            raw.connect(peer_addr).unwrap();
            let local_addr = raw.local_addr().ok();
            let diagnostic = ctx.connection(someipx_runtime::connections::Identity {
                domain: "offload-rr".into(),
                services: vec![],
                role: "outbound",
                transport: "udp",
                local: local_addr,
                peer: Some(peer_addr),
                recoverable: true,
            });
            let mut connection = datagram(
                ctx.clone(),
                raw,
                1416,
                members,
                1000,
                Default::default(),
                diagnostic,
                Some((daemon.as_ref(), 1, Instant::now() + Duration::from_secs(2))),
            )
            .await
            .unwrap();

            let origin = Instant::now();
            for session_id in 1..=200u16 {
                let sent = Rc::new(Cell::new(None));
                let request = Message {
                    service_id: def.interface.service_id,
                    method_id: 1,
                    client_id: 1,
                    session_id,
                    interface_version: def.interface.major,
                    message_type: message_type::REQUEST,
                    return_code: return_code::OK,
                    payload: vec![session_id as u8; 8].into(),
                };
                let key = pending_key_of(&request);
                let mut core =
                    OutboundAssociationCore::new(1, OUTBOUND_PENDING_CALLS, UDP_RETIRED_SOCKETS);
                core.insert_pending(
                    key,
                    u64::from(session_id),
                    request.interface_version,
                    false,
                    fine_from_instant(origin, Instant::now() + Duration::from_secs(2)),
                    None,
                );
                connection
                    .writer
                    .send(SendJob {
                        job_id: u64::from(session_id),
                        origin,
                        runtime_call: None,
                        binding: def.clone(),
                        _permit: Rc::new(Reservation {
                            used: Rc::new(Cell::new(8)),
                            bytes: 8,
                        }),
                        cancelled: Rc::new(Cell::new(false)),
                        sent: sent.clone(),
                        message: request,
                        ff: false,
                        stream_offset: 0,
                        cfg: TpConfig {
                            datagram_budget: 1416,
                        },
                        tp_separation: Duration::ZERO,
                        deadline: Instant::now() + Duration::from_secs(2),
                    })
                    .await
                    .unwrap();
                let event = tokio::time::timeout(Duration::from_secs(2), connection.events.recv())
                    .await
                    .unwrap()
                    .unwrap();
                let Event::Message(reply, received_at) = event else {
                    panic!("expected reply message");
                };
                if let Some(written_at) = sent.get() {
                    core.mark_send_completed(key, u64::from(session_id), written_at);
                }
                assert_eq!(
                    core.check_response_match(
                        &wire_header(&reply),
                        fine_from_instant(origin, received_at),
                    ),
                    Ok(()),
                    "fast cross-core reply must not fail before_send_completed"
                );
            }

            echo_stop.store(true, std::sync::atomic::Ordering::Relaxed);
            echo_thread.join().unwrap();
            drop(connection);
            let _ = stop_tx.send(true);
            pool.join().unwrap();
            drop(configuration);
            config_worker.join().unwrap();
        })
        .await;
}

#[cfg(unix)]
#[test]
fn udp_registration_failure_is_visible_and_local_retry_receives() {
    // A closed router rejects the handoff. Enter a stopped I/O driver to
    // fail the subsequent real from_std registration without exhausting FDs.
    let stopped = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap()
        .handle()
        .clone();
    let live = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&live, async {
        let ctx = test_ctx();
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        ctx.daemon().set_routers(Some(vec![tx.clone(), tx]));
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = peer.local_addr().unwrap().port();
        let other = definition(&ctx, if port == 12345 { 12346 } else { 12345 });
        let _first = acquire(other.clone(), Arc::new(other.interface)).unwrap();
        let mut d = definition(&ctx, port);
        d.interface.events.push(
            serde_json::from_value(serde_json::json!({"id":32769,"transport":"udp","groups":[1]}))
                .unwrap(),
        );
        let service = Arc::new(d.interface.clone());
        let association = acquire(d.clone(), service.clone()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let error = {
            let _guard = stopped.enter();
            connect(&d, deadline, &association.shared)
                .await
                .err()
                .expect("registration must fail")
        };
        let failed = ctx.connections().snapshot();
        assert_eq!(failed["active"][0]["state"], "failed");
        assert_eq!(
            failed["active"][0]["error_kind"],
            format!("{:?}", error.kind())
        );
        assert_eq!(failed["health"]["unresolved"], 1);
        assert!(association.shared.readiness.borrow().local_addr().is_none());

        let mut connection = connect(&d, deadline, &association.shared).await.unwrap();
        assert!(
            connection
                .udp
                .as_ref()
                .is_some_and(UdpSocketHandle::is_local)
        );
        let ready = ctx.connections().snapshot();
        assert_eq!(ready["health"]["unresolved"], 0);
        assert_eq!(ready["metrics"]["recoveries"], 1);
        let local = connection.readiness.local_addr().unwrap();
        let response = Message {
            service_id: 4660,
            method_id: 1,
            client_id: 1,
            session_id: 1,
            interface_version: 1,
            message_type: message_type::RESPONSE,
            return_code: 0,
            payload: vec![7].into(),
        };
        peer.send_to(&response.encode().unwrap(), local).unwrap();
        let event = tokio::time::timeout_at(deadline, connection.events.recv())
            .await
            .unwrap();
        assert!(matches!(event,Some(Event::Message(m,_)) if m==response));
    });
}

#[cfg(unix)]
#[tokio::test]
async fn udp_registration_waits_for_worker_and_obeys_connect_deadline() {
    use crate::execution::Incoming;
    let ctx = test_ctx();
    let (tx, mut inbox) = mpsc::channel(1);
    ctx.daemon().set_routers(Some(vec![tx]));
    let open = |deadline| {
        let (_, diagnostic, _) = tp_notification_fixture();
        let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        raw.set_nonblocking(true).unwrap();
        datagram(
            ctx.clone(),
            raw,
            1416,
            Default::default(),
            1000,
            Default::default(),
            diagnostic,
            Some((ctx.daemon(), 0, deadline)),
        )
    };
    for rejected in [true, false] {
        let mut pending = std::pin::pin!(open(Instant::now() + Duration::from_secs(2)));
        tokio::select! {
            biased;
            _ = &mut pending => panic!("connection completed before worker registration"),
            incoming = inbox.recv() => {
                let Some(Incoming::UdpReceiver(task)) = incoming else { panic!("missing receiver") };
                if rejected {
                    task.registered.send(Err(io::ErrorKind::PermissionDenied.into())).unwrap();
                }
            }
        }
        let error = pending.await.err().expect("reader did not register");
        assert_eq!(
            error.kind(),
            if rejected {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::ConnectionAborted
            }
        );
    }
    let error = open(Instant::now() + Duration::from_millis(10))
        .await
        .err()
        .expect("stalled worker");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let Some(Incoming::UdpReceiver(task)) = inbox.try_recv().ok() else {
        panic!("missing receiver")
    };
    assert!(task.registered.is_closed());
    assert!(task.reader_tx.is_closed());
}
