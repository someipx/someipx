use super::*;

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn offloaded_udp_error_rebuild_and_session_wrap_rotate_cleanly() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let harness = OffloadTestHarness::start(2);
            let dummy_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let first = harness.outbound_for(0x1111, dummy_peer.local_addr().unwrap().port(), 0);
            first
                .call(
                    None,
                    2,
                    b"anchor".to_vec(),
                    None,
                    true,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();

            // Part 1: Fatal direct-send error tears down cleanly and rebuilds on next call.
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = peer.local_addr().unwrap().port();
            let (stop, _count, echo_thread) = spawn_udp_echo_thread(peer);
            let offloaded = harness.outbound_for(0x2222, port, 0);

            let ok1 = offloaded
                .call(
                    None,
                    1,
                    b"before-err".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ok1.payload.as_ref(), b"before-err");
            let old_udp = udp_handle_of(&offloaded);
            assert!(!old_udp.is_local());
            let old_local = offloaded.inner.actors.borrow()[&Transport::Udp]
                .shared
                .readiness
                .borrow()
                .local_addr()
                .unwrap();

            old_udp.faults.borrow_mut().try_send_error = Some(io::ErrorKind::ConnectionRefused);
            let err = offloaded
                .call(
                    None,
                    1,
                    b"fail".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

            let ok2 = offloaded
                .call(
                    None,
                    1,
                    b"rebuilt".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ok2.payload.as_ref(), b"rebuilt");
            let new_udp = udp_handle_of(&offloaded);
            assert!(!new_udp.is_local());
            assert_eq!(new_udp.stats.direct_sends.get(), 1);
            let new_local = offloaded.inner.actors.borrow()[&Transport::Udp]
                .shared
                .readiness
                .borrow()
                .local_addr()
                .unwrap();
            assert_ne!(old_local, new_local);
            drop(offloaded);

            // Part 2: Session ID wrap (65535 -> 1) rotates offloaded ephemeral UDP socket
            // and quarantines the retired socket without reactor registration.
            let wrap_peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let wrap_port = wrap_peer.local_addr().unwrap().port();
            let mut wrap_def = definition(&harness.ctx, wrap_port);
            wrap_def.interface.events.push(
                serde_json::from_value(
                    serde_json::json!({"id":32769,"transport":"udp","groups":[1]}),
                )
                .unwrap(),
            );
            let wrap_client = client(&harness.ctx, wrap_def, 65535);
            harness
                .ctx
                .outbound()
                .associations
                .borrow_mut()
                .push(Rc::downgrade(
                    &wrap_client.inner.actors.borrow()[&Transport::Udp],
                ));
            let wrap_server = tokio::task::spawn_local(async move {
                let mut buf = [0u8; 512];
                let (n1, src1) =
                    tokio::time::timeout(Duration::from_secs(2), wrap_peer.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                let m1 = Message::decode(&buf[..n1], 512, Default::default()).unwrap();
                assert_eq!(m1.session_id, 65535);
                let r1 = Message {
                    message_type: message_type::RESPONSE,
                    ..m1
                };
                wrap_peer
                    .send_to(&r1.encode().unwrap(), src1)
                    .await
                    .unwrap();

                let (n2, src2) =
                    tokio::time::timeout(Duration::from_secs(2), wrap_peer.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_ne!(
                    src1, src2,
                    "session wrap must rotate offloaded ephemeral UDP port"
                );
                let m2 = Message::decode(&buf[..n2], 512, Default::default()).unwrap();
                assert_eq!(m2.session_id, 1);
                let r2 = Message {
                    message_type: message_type::RESPONSE,
                    ..m2
                };
                wrap_peer
                    .send_to(&r2.encode().unwrap(), src2)
                    .await
                    .unwrap();
                src1
            });

            let w1 = wrap_client
                .call(
                    None,
                    1,
                    b"wrap-1".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(w1.payload.as_ref(), b"wrap-1");
            {
                let wrap_udp_1 = udp_handle_of(&wrap_client);
                assert!(!wrap_udp_1.is_local());
                assert_eq!(wrap_udp_1.stats.direct_sends.get(), 1);
            }

            let w2 = wrap_client
                .call(
                    None,
                    1,
                    b"wrap-2".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(w2.payload.as_ref(), b"wrap-2");
            {
                let wrap_udp_2 = udp_handle_of(&wrap_client);
                assert!(!wrap_udp_2.is_local());
                assert_eq!(wrap_udp_2.stats.direct_sends.get(), 1);
            }

            let retired_addr = wrap_server.await.unwrap();
            // Let the offloaded receiver task on the peer worker observe `reader_tx.closed()`
            // and drop its duplicated descriptor so only `ids.retired` holds the old port.
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(
                std::net::UdpSocket::bind(retired_addr).is_err(),
                "retired offloaded ephemeral UDP port must stay quarantined"
            );

            // Pause the domain runtime clock while the association is completely idle and
            // verify the retired port stays quarantined until expiry, then releases automatically
            // without any new call or traffic.
            tokio::time::pause();
            tokio::time::advance(UDP_RETIRED_LIFETIME - Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert!(
                std::net::UdpSocket::bind(retired_addr).is_err(),
                "retired offloaded ephemeral UDP port must stay quarantined until lifetime expires"
            );

            tokio::time::advance(Duration::from_secs(2)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            let rebound = std::net::UdpSocket::bind(retired_addr).expect(
                "retired offloaded ephemeral UDP port must release on timer expiry while idle",
            );
            drop(rebound);
            tokio::time::resume();

            drop((first, wrap_client));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            echo_thread.join().unwrap();
            harness.shutdown();
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn offloaded_udp_expired_request_after_registration_does_not_direct_send() {
    use crate::execution::Incoming;
    tokio::task::LocalSet::new()
        .run_until(async {
            for ff in [false, true] {
                let ctx = test_ctx();
                let (tx, mut inbox) = mpsc::channel(4);
                ctx.daemon().set_routers(Some(vec![tx.clone(), tx]));

                let dummy_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let dummy_def = definition(&ctx, dummy_peer.local_addr().unwrap().port());
                let _first = acquire(dummy_def.clone(), Arc::new(dummy_def.interface)).unwrap();

                let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let peer_port = peer.local_addr().unwrap().port();
                let mut def = definition(&ctx, peer_port);
                def.interface.service_id = if ff { 0x3334 } else { 0x3333 };
                def.interface.methods[0].fire_and_forget = ff;
                def.interface.events.push(
                    serde_json::from_value(
                        serde_json::json!({"id":32769,"transport":"udp","groups":[1]}),
                    )
                    .unwrap(),
                );
                let service = Arc::new(def.interface.clone());
                let association = acquire(def, service).unwrap();

                // Submit a small UDP request directly so `result_rx` stays open even after
                // the deadline passes, exercising `submit()`'s post-connect deadline check.
                let (result_tx, result_rx) = oneshot::channel();
                let deadline = Instant::now() + Duration::from_millis(40);
                association
                    .requests
                    .try_send(Call {
                        runtime_call: None,
                        cancelled: Rc::new(Cell::new(false)),
                        service_id: association.definition.interface.service_id,
                        major: association.definition.interface.major,
                        method: 1,
                        ordinary_e2e: false,
                        wire_prefix: None,
                        payload: b"expired-direct".to_vec().into(),
                        ff,
                        tp_separation: Duration::ZERO,
                        deadline,
                        result: result_tx,
                        permit: Rc::new(Reservation {
                            used: Rc::new(Cell::new(14)),
                            bytes: 14,
                        }),
                    })
                    .unwrap();

                // Receiver worker registers the offloaded socket BEFORE the deadline.
                let Some(Incoming::UdpReceiver(task)) =
                    tokio::time::timeout(Duration::from_secs(1), inbox.recv())
                        .await
                        .unwrap()
                else {
                    panic!("expected offloaded UDP receiver task");
                };
                let UdpReceiverTask {
                    registered,
                    socket: raw_rx,
                    members,
                    tp_timeout_ms,
                    receive_return_code,
                    diagnostic,
                    reader_tx,
                } = *task;
                let rx_socket = tokio::net::UdpSocket::from_std(raw_rx).unwrap();
                registered.send(Ok(())).unwrap();

                // Simulate sender thread preemption past the request deadline before `submit()`
                // resumes from `connect()`.
                std::thread::sleep(Duration::from_millis(60));

                let outcome = tokio::time::timeout(Duration::from_secs(1), result_rx)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    outcome.unwrap_err().kind(),
                    io::ErrorKind::TimedOut,
                    "expired request (ff={ff}) must time out after connect instead of direct sending"
                );

                // Peer must receive zero datagrams for the expired request.
                let mut buf = [0u8; 256];
                assert!(
                    tokio::time::timeout(Duration::from_millis(30), peer.recv_from(&mut buf))
                        .await
                        .is_err(),
                    "peer must not receive an expired request (ff={ff})"
                );

                let udp = association
                    .shared
                    .last_udp
                    .borrow()
                    .clone()
                    .expect("offloaded UDP handle recorded");
                assert!(!udp.is_local() && udp.local_socket().is_none());
                assert_eq!(udp.stats.direct_sends.get(), 0);
                assert_eq!(udp.stats.queued_jobs.get(), 0);

                // Verify the established offloaded association still uses direct send for a
                // subsequent non-expired request.
                let rx_task = tokio::task::spawn_local(async move {
                    let udp_batch = RefCell::new(None);
                    datagram_receive_loop(
                        &rx_socket,
                        &udp_batch,
                        members,
                        tp_timeout_ms,
                        receive_return_code,
                        diagnostic,
                        reader_tx,
                        None,
                    )
                    .await;
                });
                let (fresh_tx, fresh_rx) = oneshot::channel();
                association
                    .requests
                    .try_send(Call {
                        runtime_call: None,
                        cancelled: Rc::new(Cell::new(false)),
                        service_id: association.definition.interface.service_id,
                        major: association.definition.interface.major,
                        method: 1,
                        ordinary_e2e: false,
                        wire_prefix: None,
                        payload: b"fresh-direct".to_vec().into(),
                        ff,
                        tp_separation: Duration::ZERO,
                        deadline: Instant::now() + Duration::from_secs(2),
                        result: fresh_tx,
                        permit: Rc::new(Reservation {
                            used: Rc::new(Cell::new(12)),
                            bytes: 12,
                        }),
                    })
                    .unwrap();

                let (n, src) =
                    tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                let req = Message::decode(&buf[..n], 256, Default::default()).unwrap();
                assert_eq!(req.payload.as_ref(), b"fresh-direct");
                if !ff {
                    let reply = Message {
                        message_type: message_type::RESPONSE,
                        ..req
                    };
                    peer.send_to(&reply.encode().unwrap(), src).await.unwrap();
                }
                let fresh_out = tokio::time::timeout(Duration::from_secs(1), fresh_rx)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                if ff {
                    assert!(fresh_out.is_none());
                } else {
                    assert_eq!(fresh_out.unwrap().payload.as_ref(), b"fresh-direct");
                }
                assert_eq!(udp.stats.direct_sends.get(), 1);
                assert_eq!(udp.stats.queued_jobs.get(), 0);

                drop(association);
                rx_task.await.unwrap();
            }
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn udp_expired_while_waiting_writable_does_not_transmit_and_keeps_connection_alive() {
    tokio::task::LocalSet::new()
        .run_until(async {
            // Part 1: Direct unit check of both Local and Offloaded `UdpWriteHandle::send`
            // branches: expired deadline after `writable().await` must not transmit, and the
            // same handle must continue sending valid subsequent packets.
            for offloaded in [false, true] {
                let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                peer.set_nonblocking(true).unwrap();
                let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                raw.set_nonblocking(true).unwrap();
                raw.connect(peer.local_addr().unwrap()).unwrap();
                let mut write = if offloaded {
                    UdpWriteHandle::new(UdpSocketHandle::offloaded(Rc::new(raw)))
                } else {
                    let tokio_sock = tokio::net::UdpSocket::from_std(raw).unwrap();
                    UdpWriteHandle::new(UdpSocketHandle::local(Rc::new(tokio_sock)))
                };
                let expired = Instant::now() + Duration::from_millis(20);
                std::thread::sleep(Duration::from_millis(35));
                let err = write
                    .send(&[0xEE; 48], expired)
                    .await
                    .expect_err("expired write.send must return TimedOut");
                assert_eq!(err.kind(), io::ErrorKind::TimedOut);
                let mut buf = [0u8; 64];
                assert_eq!(
                    peer.recv_from(&mut buf).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock,
                    "expired write.send (offloaded={offloaded}) must not transmit any datagram"
                );
                // Subsequent non-expired send on the same handle must succeed.
                let (_, sent) = write
                    .send(&[0x42; 48], Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap();
                assert_eq!(sent, 48);
                peer.set_nonblocking(false).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                let (n, _) = peer.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[..n], &[0x42; 48]);
            }

            // Part 2: End-to-end RR and FF reproduction on an offloaded UDP association:
            // 60 ms timeout, 2 injected WouldBlocks so the writer enters `writable().await`,
            // then 125 ms scheduling pause before resuming. Both RR and FF must time out with
            // zero datagrams reaching the peer, and the shared connection must stay alive for
            // subsequent normal requests.
            for ff in [false, true] {
                let harness = OffloadTestHarness::start(2);
                let dummy_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let first =
                    harness.outbound_for(0x1111, dummy_peer.local_addr().unwrap().port(), 0);
                first
                    .call(
                        None,
                        2,
                        b"anchor".to_vec(),
                        None,
                        true,
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();

                let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let port = peer.local_addr().unwrap().port();
                let (stop, recv_count, echo_thread) = spawn_udp_echo_thread(peer);
                let offloaded = harness.outbound_for(0x2222, port, 0);

                // Warm up connection and capture the shared offloaded UDP handle.
                let warm = offloaded
                    .call(
                        None,
                        1,
                        b"warm".to_vec(),
                        None,
                        false,
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(warm.payload.as_ref(), b"warm");
                let udp = udp_handle_of(&offloaded);
                assert!(!udp.is_local() && udp.local_socket().is_none());
                assert_eq!(udp.stats.direct_sends.get(), 1);
                assert_eq!(recv_count.load(std::sync::atomic::Ordering::Relaxed), 1);

                // Inject 2 WouldBlocks (direct try_send + writer try_send) so the writer
                // registers AsyncFd(WRITABLE) and parks in `writable().await`.
                udp.faults.borrow_mut().try_send_would_block = 2;
                let method = if ff { 2 } else { 1 };
                {
                    let call = offloaded.call(
                        None,
                        method,
                        vec![0xAB; 32],
                        None,
                        ff,
                        Duration::from_millis(60),
                    );
                    tokio::pin!(call);

                    // Drive the local executor until the writer task enters `write.send()`.
                    let mut early_result = None;
                    for _ in 0..32 {
                        if udp.stats.async_writable_waits.get() >= 1 {
                            break;
                        }
                        let mut cx = Context::from_waker(std::task::Waker::noop());
                        if let Poll::Ready(res) = call.as_mut().poll(&mut cx) {
                            early_result = Some(res);
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                    assert!(
                        early_result.is_none(),
                        "call (ff={ff}) should still be waiting in write.send before pause"
                    );
                    assert_eq!(udp.stats.async_writable_waits.get(), 1);
                    assert_eq!(udp.stats.writable_fd_registrations.get(), 1);

                    // Pause scheduling past the 60 ms deadline so `writable().await` wakes after expiry.
                    std::thread::sleep(Duration::from_millis(125));

                    let err = call.await.expect_err(
                        "request expiring while awaiting writable must return TimedOut",
                    );
                    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
                }

                // Give the peer thread a brief window and verify ZERO packets were transmitted.
                tokio::time::sleep(Duration::from_millis(40)).await;
                assert_eq!(
                    recv_count.load(std::sync::atomic::Ordering::Relaxed),
                    1,
                    "expired request (ff={ff}) must not transmit any datagram after writable wakes"
                );
                assert_eq!(udp.stats.single_segment_sends.get(), 0);

                // Shared connection must remain alive (same handle) and serve subsequent calls
                // via direct send.
                let next_method = if ff { 2 } else { 1 };
                let follow = offloaded
                    .call(
                        None,
                        next_method,
                        b"after-timeout".to_vec(),
                        None,
                        ff,
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                if ff {
                    assert!(follow.is_none());
                } else {
                    assert_eq!(follow.unwrap().payload.as_ref(), b"after-timeout");
                }
                let same_udp = udp_handle_of(&offloaded);
                assert!(
                    Rc::ptr_eq(&udp.stats, &same_udp.stats),
                    "single-request send timeout (ff={ff}) must not tear down shared connection"
                );
                assert_eq!(udp.stats.direct_sends.get(), 2);
                tokio::time::timeout(Duration::from_secs(1), async {
                    while recv_count.load(std::sync::atomic::Ordering::Relaxed) < 2 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();

                drop((first, offloaded));
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
                echo_thread.join().unwrap();
                harness.shutdown();
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn same_microsecond_opposite_order_and_different_peers_same_id_are_isolated() {
    tokio::task::LocalSet::new()
        .run_until(async {
            // 1) Sub-microsecond opposite ordering on FineMonoTime: two instants inside the
            // same microsecond (1000.001us vs 1000.002us) never collapse to admit an early reply.
            let ctx = test_ctx();
            let def = definition(&ctx, 12345);
            let origin = Instant::now();
            let mut core =
                OutboundAssociationCore::new(1, OUTBOUND_PENDING_CALLS, UDP_RETIRED_SOCKETS);
            let req = Message {
                service_id: 0x1234,
                method_id: 1,
                client_id: 0x0010,
                session_id: 7,
                interface_version: 1,
                message_type: message_type::REQUEST,
                return_code: return_code::OK,
                payload: Default::default(),
            };
            let key = pending_key_of(&req);
            let dl = FineMonoTime::from_nanos(5_000_000);
            core.insert_pending(
                key,
                1,
                1,
                false,
                dl,
                Some(FineMonoTime::from_nanos(1_000_002)),
            );
            let early_hdr = wire_header(&Message {
                message_type: message_type::RESPONSE,
                ..req.clone()
            });
            // Early reply 1ns before write within same microsecond -> ignored, slot preserved.
            assert_eq!(
                core.on_response(
                    &early_hdr,
                    FineMonoTime::from_nanos(1_000_001),
                    FineMonoTime::from_nanos(1_500_000),
                ),
                OutboundResponseDecision::Ignored(
                    someipx_protocol::outbound::ResponseMismatch::BeforeSendCompleted
                )
            );
            assert_eq!(core.pending_len(), 1);
            // Same microsecond, 1ns after write -> succeeds.
            assert_eq!(
                core.on_response(
                    &early_hdr,
                    FineMonoTime::from_nanos(1_000_003),
                    FineMonoTime::from_nanos(1_500_000),
                ),
                OutboundResponseDecision::Complete {
                    key,
                    job_id: 1,
                    terminal: TerminalKind::Response(someipx_protocol::call::ReplyKind::Response),
                }
            );
            assert!(core.is_pending_empty());

            // 2) Two distinct UDP peers serving the exact same (service, method) and receiving
            // the same session_id=1 must remain strictly isolated by association/peer.
            let peer_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port_a = peer_a.local_addr().unwrap().port();
            let port_b = peer_b.local_addr().unwrap().port();
            let client_a = client(&ctx, definition(&ctx, port_a), 1);
            let client_b = client(&ctx, definition(&ctx, port_b), 1);

            let task_a = tokio::task::spawn_local(async move {
                client_a
                    .call(
                        None,
                        1,
                        b"for-a".to_vec(),
                        None,
                        false,
                        Duration::from_secs(2),
                    )
                    .await
            });
            let task_b = tokio::task::spawn_local(async move {
                client_b
                    .call(
                        None,
                        1,
                        b"for-b".to_vec(),
                        None,
                        false,
                        Duration::from_secs(2),
                    )
                    .await
            });

            let mut buf_a = [0u8; 256];
            let mut buf_b = [0u8; 256];
            let (na, src_a) =
                tokio::time::timeout(Duration::from_secs(2), peer_a.recv_from(&mut buf_a))
                    .await
                    .unwrap()
                    .unwrap();
            let (nb, src_b) =
                tokio::time::timeout(Duration::from_secs(2), peer_b.recv_from(&mut buf_b))
                    .await
                    .unwrap()
                    .unwrap();
            let msg_a = Message::decode(&buf_a[..na], usize::MAX, Default::default()).unwrap();
            let msg_b = Message::decode(&buf_b[..nb], usize::MAX, Default::default()).unwrap();
            assert_eq!(msg_a.session_id, 1);
            assert_eq!(msg_b.session_id, 1);

            // Reply from peer_b first, then peer_a; each caller must receive only its own peer's payload.
            let reply_b = Message {
                message_type: message_type::RESPONSE,
                payload: b"from-b".to_vec().into(),
                ..msg_b
            };
            peer_b
                .send_to(&reply_b.encode().unwrap(), src_b)
                .await
                .unwrap();
            let reply_a = Message {
                message_type: message_type::RESPONSE,
                payload: b"from-a".to_vec().into(),
                ..msg_a
            };
            peer_a
                .send_to(&reply_a.encode().unwrap(), src_a)
                .await
                .unwrap();

            assert_eq!(
                task_a.await.unwrap().unwrap().unwrap().payload.as_ref(),
                b"from-a"
            );
            assert_eq!(
                task_b.await.unwrap().unwrap().unwrap().payload.as_ref(),
                b"from-b"
            );
            let _ = (def, origin);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn old_tcp_connection_late_reply_cannot_complete_new_connection_request() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let interface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let text = format!(
                "schema_version=1\n[[domains]]\nname='d'\ninterface='{interface}'\naddress='127.0.0.1'\n[[remote_services]]\ndomain='d'\nservice_id=0x3199\ninstance_id=1\nmajor=1\naddress='127.0.0.1'\ntcp_port={port}\n[[remote_services.methods]]\nid=1\ntransport='tcp'\n[remote_services.methods.e2e]\nprofile='p04'\ndata_id=1\noffset=64\nmax_delta_counter=1\n"
            );
            let doc = someipx_config::ConfigDocument::parse("tcp-late.toml", &text).unwrap();
            let route = crate::remote::Route::from_config(&doc.remote_services[0]).unwrap();
            let outbound = Outbound::new(ctx.clone(), route, &doc.domains[0], None);
            let client_id = 0x0063;
            let p_max = ordinary_prefix(client_id, u16::MAX, message_type::REQUEST);
            let p_wrap = ordinary_prefix(client_id, 1, message_type::REQUEST);

            let server = tokio::task::spawn_local(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                let mut hdr = [0u8; 16];
                s1.read_exact(&mut hdr).await.unwrap();
                let len1 = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize - 8;
                let mut body1 = vec![0u8; len1];
                s1.read_exact(&mut body1).await.unwrap();
                let mut wire1 = hdr.to_vec();
                wire1.extend_from_slice(&body1);
                let req1 = Message::decode(&wire1, usize::MAX, Default::default()).unwrap();
                assert_eq!(req1.session_id, u16::MAX);
                let reply1 = Message {
                    message_type: message_type::RESPONSE,
                    return_code: return_code::OK,
                    payload: b"conn1-ok".to_vec().into(),
                    ..req1
                };
                s1.write_all(&reply1.encode().unwrap()).await.unwrap();

                // Second call wraps session_id -> rotates to connection 2!
                let (mut s2, _) = listener.accept().await.unwrap();
                s2.read_exact(&mut hdr).await.unwrap();
                let len2 = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize - 8;
                let mut body2 = vec![0u8; len2];
                s2.read_exact(&mut body2).await.unwrap();
                let mut wire2 = hdr.to_vec();
                wire2.extend_from_slice(&body2);
                let req2 = Message::decode(&wire2, usize::MAX, Default::default()).unwrap();
                assert_eq!(req2.session_id, 1);

                // Attempt to inject a spoofed late reply with req2's exact IDs on OLD connection 1.
                let stale = Message {
                    message_type: message_type::RESPONSE,
                    return_code: return_code::OK,
                    payload: b"stale-conn1".to_vec().into(),
                    ..req2.clone()
                };
                let _ = s1.write_all(&stale.encode().unwrap()).await;

                // Send legitimate reply on NEW connection 2.
                let fresh = Message {
                    message_type: message_type::RESPONSE,
                    return_code: return_code::OK,
                    payload: b"fresh-conn2".to_vec().into(),
                    ..req2
                };
                s2.write_all(&fresh.encode().unwrap()).await.unwrap();
            });

            let first = outbound
                .call(
                    None,
                    1,
                    b"one".to_vec(),
                    Some(p_max),
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(first.payload.as_ref(), b"conn1-ok");

            let second = outbound
                .call(
                    None,
                    1,
                    b"two".to_vec(),
                    Some(p_wrap),
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(second.payload.as_ref(), b"fresh-conn2");
            server.await.unwrap();
        })
        .await;
}
