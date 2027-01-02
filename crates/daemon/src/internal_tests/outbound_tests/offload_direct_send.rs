use super::*;

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn local_and_offloaded_udp_small_packets_use_direct_send_path() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let harness = OffloadTestHarness::start(2);
            let peer1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port1 = peer1.local_addr().unwrap().port();
            let peer2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port2 = peer2.local_addr().unwrap().port();
            let (stop1, count1, t1) = spawn_udp_echo_thread(peer1);
            let (stop2, count2, t2) = spawn_udp_echo_thread(peer2);

            let first = harness.outbound_for(0x1111, port1, 0);
            let second = harness.outbound_for(0x2222, port2, 0);

            // First UDP association stays local; second offloads reception to worker 1.
            // Prime the local tokio socket so its initial reactor WRITABLE readiness is populated.
            let prime = first
                .call(
                    None,
                    1,
                    b"prime".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(prime.payload.as_ref(), b"prime");
            let local_udp = udp_handle_of(&first);
            let local_direct_base = local_udp.stats.direct_sends.get();
            let local_queued_base = local_udp.stats.queued_jobs.get();

            for idx in 0..3u8 {
                let r1 = first
                    .call(None, 1, vec![idx; 16], None, false, Duration::from_secs(2))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(r1.payload.as_ref(), &[idx; 16]);
            }
            first
                .call(None, 2, vec![0xAA; 12], None, true, Duration::from_secs(2))
                .await
                .unwrap();

            for idx in 0..3u8 {
                let r2 = second
                    .call(
                        None,
                        1,
                        vec![idx + 10; 16],
                        None,
                        false,
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(r2.payload.as_ref(), &[idx + 10; 16]);
            }
            second
                .call(None, 2, vec![0xBB; 12], None, true, Duration::from_secs(2))
                .await
                .unwrap();

            let offloaded_udp = udp_handle_of(&second);
            assert!(
                local_udp.is_local(),
                "first UDP association must remain local"
            );
            assert!(
                !offloaded_udp.is_local() && offloaded_udp.local_socket().is_none(),
                "second UDP association must offload reception without domain reactor registration"
            );
            assert_eq!(local_udp.stats.direct_sends.get() - local_direct_base, 4);
            assert_eq!(local_udp.stats.queued_jobs.get() - local_queued_base, 0);

            assert_eq!(offloaded_udp.stats.direct_sends.get(), 4);
            assert_eq!(offloaded_udp.stats.queued_jobs.get(), 0);
            assert_eq!(offloaded_udp.stats.single_segment_sends.get(), 0);
            assert_eq!(offloaded_udp.stats.writable_fd_registrations.get(), 0);

            tokio::time::timeout(Duration::from_secs(1), async {
                while count1.load(std::sync::atomic::Ordering::Relaxed) < 5
                    || count2.load(std::sync::atomic::Ordering::Relaxed) < 4
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();

            drop((first, second));
            stop1.store(true, std::sync::atomic::Ordering::Relaxed);
            stop2.store(true, std::sync::atomic::Ordering::Relaxed);
            t1.join().unwrap();
            t2.join().unwrap();
            harness.shutdown();
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn offloaded_udp_direct_send_respects_backlog_order() {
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

            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = peer.local_addr().unwrap().port();
            let offloaded = harness.outbound_for(0x2222, port, 10_000);

            // Warm up connection via direct send, then verify backlog forces FIFO queueing.
            offloaded
                .call(
                    None,
                    2,
                    b"warmup".to_vec(),
                    None,
                    true,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            let udp = udp_handle_of(&offloaded);
            assert!(!udp.is_local());
            assert_eq!(udp.stats.direct_sends.get(), 1);

            let receiver = tokio::task::spawn_local(async move {
                let mut reassembler = someipx_wire::Reassembler::new(128 * 1024, 16, 2000);
                let mut received = Vec::new();
                let mut buf = [0u8; 2048];
                while received.len() < 6 {
                    let (n, _) =
                        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
                            .await
                            .unwrap()
                            .unwrap();
                    let msg = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
                    if let Some(full) = reassembler.push(1, msg, 0).unwrap() {
                        received.push(full.payload.to_vec());
                    }
                }
                (peer, received)
            });

            // Start a 3-segment paced TP job on method 2 (sets writer_busy = true),
            // then immediately submit 3 small FF messages on the same method 2.
            let large = vec![0x55; 3200];
            let c_large =
                offloaded.call(None, 2, large.clone(), None, true, Duration::from_secs(3));
            let c_s1 = offloaded.call(
                None,
                2,
                b"small-1".to_vec(),
                None,
                true,
                Duration::from_secs(3),
            );
            let c_s2 = offloaded.call(
                None,
                2,
                b"small-2".to_vec(),
                None,
                true,
                Duration::from_secs(3),
            );
            let c_s3 = offloaded.call(
                None,
                2,
                b"small-3".to_vec(),
                None,
                true,
                Duration::from_secs(3),
            );
            let (rl, r1, r2, r3) = tokio::join!(c_large, c_s1, c_s2, c_s3);
            rl.unwrap();
            r1.unwrap();
            r2.unwrap();
            r3.unwrap();

            assert_eq!(
                udp.stats.direct_sends.get(),
                1,
                "small packets must not bypass an active backlog via direct send"
            );
            assert_eq!(udp.stats.queued_jobs.get(), 4);

            // Once backlog drains and writer becomes idle, direct send resumes.
            offloaded
                .call(
                    None,
                    2,
                    b"after-idle".to_vec(),
                    None,
                    true,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            assert_eq!(udp.stats.direct_sends.get(), 2);
            assert_eq!(udp.stats.queued_jobs.get(), 4);

            let (_peer, received) = receiver.await.unwrap();
            assert_eq!(received[0], b"warmup");
            assert_eq!(received[1], large);
            assert_eq!(received[2], b"small-1");
            assert_eq!(received[3], b"small-2");
            assert_eq!(received[4], b"small-3");
            assert_eq!(received[5], b"after-idle");

            drop((first, offloaded));
            harness.shutdown();
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn offloaded_udp_would_block_waits_writable_and_recovers_without_duplicates() {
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

            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = peer.local_addr().unwrap().port();
            let (stop, recv_count, echo_thread) = spawn_udp_echo_thread(peer);
            let offloaded = harness.outbound_for(0x2222, port, 0);

            // Warm-up call takes the direct send path without registering any WRITABLE fd.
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
            assert!(!udp.is_local());
            assert_eq!(udp.stats.direct_sends.get(), 1);
            assert_eq!(udp.stats.writable_fd_registrations.get(), 0);

            // First WouldBlock: direct try_send -> queue -> writer try_send -> AsyncFd::writable.
            udp.faults.borrow_mut().try_send_would_block = 2;
            let r1 = offloaded
                .call(
                    None,
                    1,
                    b"blocked-1".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r1.payload.as_ref(), b"blocked-1");
            assert_eq!(udp.stats.direct_sends.get(), 1);
            assert_eq!(udp.stats.direct_would_block.get(), 1);
            assert_eq!(udp.stats.queued_jobs.get(), 1);
            assert_eq!(udp.stats.writable_fd_registrations.get(), 1);
            assert_eq!(udp.stats.async_writable_waits.get(), 1);
            assert_eq!(udp.stats.single_segment_sends.get(), 1);
            assert_eq!(
                recv_count.load(std::sync::atomic::Ordering::Relaxed),
                2,
                "blocked datagram must be transmitted exactly once"
            );

            // Second WouldBlock must reuse the already-registered WRITABLE AsyncFd.
            udp.faults.borrow_mut().try_send_would_block = 2;
            let r2 = offloaded
                .call(
                    None,
                    1,
                    b"blocked-2".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r2.payload.as_ref(), b"blocked-2");
            assert_eq!(udp.stats.writable_fd_registrations.get(), 1);
            assert_eq!(udp.stats.async_writable_waits.get(), 2);
            assert_eq!(udp.stats.queued_jobs.get(), 2);

            // Once writable again, idle small packets recover back to direct send.
            let r3 = offloaded
                .call(
                    None,
                    1,
                    b"recovered".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r3.payload.as_ref(), b"recovered");
            assert_eq!(udp.stats.direct_sends.get(), 2);
            assert_eq!(udp.stats.queued_jobs.get(), 2);
            assert_eq!(
                recv_count.load(std::sync::atomic::Ordering::Relaxed),
                4,
                "zero duplicate datagrams across direct/blocked/recovered sends"
            );

            drop((first, offloaded));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            echo_thread.join().unwrap();
            harness.shutdown();
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn offloaded_udp_tp_partial_batch_would_block_and_errors_preserve_segments() {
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

            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = peer.local_addr().unwrap().port();
            let offloaded = harness.outbound_for(0x2222, port, 0);

            // Warm up connection so we can script partial batch behavior.
            let warm_peer = tokio::task::spawn_local(async move {
                let mut buf = [0u8; 2048];
                let (n, from) =
                    tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                buf[14] = message_type::RESPONSE;
                buf[15] = return_code::OK;
                peer.send_to(&buf[..n], from).await.unwrap();
                peer
            });
            offloaded
                .call(
                    None,
                    1,
                    b"warm".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            let peer = warm_peer.await.unwrap();
            let udp = udp_handle_of(&offloaded);
            assert!(!udp.is_local());

            // Script partial batch send across a 64 KiB (48-segment) TP request:
            // - 0..5 via partial batch (5)
            // - 5..24 batch WouldBlock -> fallback send_udp_segment hits WouldBlock -> AsyncFd::writable sends seg 5
            // - 6..16 via partial batch (10)
            // - 16..24 via burst-clamped batch (8) -> yield at 24
            // - 24..48 via full batch (24) -> completes with no trailing yield
            {
                let mut faults = udp.faults.borrow_mut();
                faults.batch_plan.push_back(Ok(5));
                faults
                    .batch_plan
                    .push_back(Err(io::Error::from(io::ErrorKind::WouldBlock)));
                faults.batch_plan.push_back(Ok(10));
                faults.batch_plan.push_back(Ok(24));
                faults.batch_plan.push_back(Ok(24));
                faults.try_send_would_block = 1;
            }
            let payload: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
            let expected_payload = payload.clone();
            let server = tokio::task::spawn_local(async move {
                let mut reassembler = someipx_wire::Reassembler::new(128 * 1024, 4, 2000);
                let mut offsets = Vec::with_capacity(48);
                let mut completed = None;
                let mut buf = [0u8; 2048];
                for _ in 0..48 {
                    let (n, from) =
                        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
                            .await
                            .unwrap()
                            .unwrap();
                    let tp_header = u32::from_be_bytes(buf[16..20].try_into().unwrap());
                    offsets.push(tp_header & !0x0f);
                    let part = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
                    if let Some(full) = reassembler.push(from, part, 0).unwrap() {
                        let reply = Message {
                            message_type: message_type::RESPONSE,
                            payload: b"tp-ok".to_vec().into(),
                            ..full.clone()
                        };
                        peer.send_to(&reply.encode().unwrap(), from).await.unwrap();
                        completed = Some(full);
                    }
                }
                // Confirm no extra duplicate datagram was transmitted.
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), peer.recv_from(&mut buf))
                        .await
                        .is_err(),
                    "must not transmit duplicate TP segments"
                );
                let expected_offsets: Vec<u32> = (0..48u32).map(|i| i * 1392).collect();
                assert_eq!(offsets, expected_offsets, "TP segment order must be exact");
                let full = completed.expect("64 KiB TP request must reassemble");
                assert_eq!(full.payload.as_ref(), expected_payload.as_slice());
            });

            let reply = offloaded
                .call(None, 1, payload, None, false, Duration::from_secs(3))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply.payload.as_ref(), b"tp-ok");
            server.await.unwrap();

            assert_eq!(udp.stats.batch_calls.get(), 4);
            assert_eq!(udp.stats.batch_segments.get(), 47);
            assert_eq!(udp.stats.batch_would_block.get(), 1);
            assert_eq!(udp.stats.single_segment_sends.get(), 1);
            assert_eq!(udp.stats.async_writable_waits.get(), 1);
            assert_eq!(udp.stats.writable_fd_registrations.get(), 1);
            assert_eq!(udp.stats.yields.get(), 1);

            // Verify Ok(0) -> WriteZero and non-WouldBlock batch error propagation directly.
            let raw_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            raw.set_nonblocking(true).unwrap();
            raw.connect(raw_peer.local_addr().unwrap()).unwrap();
            let err_handle = UdpSocketHandle::offloaded(Rc::new(raw));
            let err_job = SendJob {
                job_id: 1,
                origin: Instant::now(),
                runtime_call: None,
                binding: Rc::new(definition(
                    &harness.ctx,
                    raw_peer.local_addr().unwrap().port(),
                )),
                _permit: Rc::new(Reservation {
                    used: Rc::new(Cell::new(3000)),
                    bytes: 3000,
                }),
                cancelled: Rc::new(Cell::new(false)),
                sent: Rc::new(Cell::new(None)),
                message: Message {
                    service_id: 4660,
                    method_id: 1,
                    client_id: 1,
                    session_id: 1,
                    interface_version: 1,
                    message_type: message_type::REQUEST,
                    return_code: return_code::OK,
                    payload: vec![1; 3000].into(),
                },
                ff: false,
                stream_offset: 0,
                cfg: TpConfig {
                    datagram_budget: 1416,
                },
                tp_separation: Duration::ZERO,
                deadline: Instant::now() + Duration::from_secs(2),
            };
            let segments: Vec<_> = segment_parts(&err_job.message, &err_job.cfg)
                .unwrap()
                .collect();
            let mut scratch = Vec::new();
            let mut err_write = UdpWriteHandle::new(err_handle.clone());
            err_handle.faults.borrow_mut().batch_plan.push_back(Ok(0));
            let zero_err =
                write_udp_request_unpaced(&mut err_write, &err_job, &segments, &mut scratch)
                    .await
                    .unwrap_err();
            assert_eq!(zero_err.kind(), io::ErrorKind::WriteZero);

            err_handle
                .faults
                .borrow_mut()
                .batch_plan
                .push_back(Err(io::Error::from(io::ErrorKind::PermissionDenied)));
            let fatal_err =
                write_udp_request_unpaced(&mut err_write, &err_job, &segments, &mut scratch)
                    .await
                    .unwrap_err();
            assert_eq!(fatal_err.kind(), io::ErrorKind::PermissionDenied);

            drop((first, offloaded));
            harness.shutdown();
        })
        .await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn linux_offloaded_udp_large_tp_request_uses_real_sendmmsg_batch() {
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

            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = peer.local_addr().unwrap().port();
            let payload: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
            let expected = payload.clone();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let server = std::thread::spawn(move || {
                let mut reassembler = someipx_wire::Reassembler::new(128 * 1024, 4, 2000);
                let mut buf = [0u8; 2048];
                for _ in 0..48 {
                    let (n, from) = peer.recv_from(&mut buf).unwrap();
                    let part = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
                    if let Some(full) = reassembler.push(from, part, 0).unwrap() {
                        assert_eq!(full.payload.as_ref(), expected.as_slice());
                        let reply = Message {
                            message_type: message_type::RESPONSE,
                            payload: b"linux-batch-ok".to_vec().into(),
                            ..full
                        };
                        peer.send_to(&reply.encode().unwrap(), from).unwrap();
                        return;
                    }
                }
                panic!("did not reassemble 64 KiB TP request");
            });

            let offloaded = harness.outbound_for(0x2222, port, 0);
            let reply = offloaded
                .call(None, 1, payload, None, false, Duration::from_secs(3))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply.payload.as_ref(), b"linux-batch-ok");
            server.join().unwrap();

            let udp = udp_handle_of(&offloaded);
            assert!(!udp.is_local() && udp.local_socket().is_none());
            assert!(
                udp.stats.batch_calls.get() >= 2,
                "expected real Linux sendmmsg batches for 48 segments, got {}",
                udp.stats.batch_calls.get()
            );
            assert_eq!(udp.stats.batch_segments.get(), 48);
            assert_eq!(udp.stats.single_segment_sends.get(), 0);
            assert_eq!(udp.stats.yields.get(), 1);
            assert_eq!(udp.stats.writable_fd_registrations.get(), 0);

            drop((first, offloaded));
            harness.shutdown();
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn offloaded_udp_direct_send_fast_cross_core_rr_accepts_every_response() {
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

            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = peer.local_addr().unwrap().port();
            let (stop, count, echo_thread) = spawn_udp_echo_thread(peer);
            let offloaded = harness.outbound_for(0x2222, port, 0);

            const ROUNDS: usize = 300;
            for i in 0..ROUNDS {
                let req = (i as u32).to_be_bytes().to_vec();
                let resp = offloaded
                    .call(None, 1, req.clone(), None, false, Duration::from_secs(2))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(resp.payload.as_ref(), req.as_slice());
            }

            let udp = udp_handle_of(&offloaded);
            assert!(!udp.is_local());
            assert_eq!(udp.stats.direct_sends.get(), ROUNDS);
            assert_eq!(udp.stats.queued_jobs.get(), 0);
            assert_eq!(udp.stats.writable_fd_registrations.get(), 0);
            assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), ROUNDS);

            drop((first, offloaded));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            echo_thread.join().unwrap();
            harness.shutdown();
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn offloaded_udp_tp_separation_time_us_remains_enforced() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let harness = OffloadTestHarness::start(2);
            let dummy_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let first = harness.outbound_for(0x1111, dummy_peer.local_addr().unwrap().port(), 0);
            first
                .call(None, 2, b"anchor".to_vec(), None, true, Duration::from_secs(2))
                .await
                .unwrap();

            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = peer.local_addr().unwrap().port();
            let offloaded = harness.outbound_for(0x2222, port, 10_000);

            let start = Instant::now();
            let receiver = tokio::task::spawn_local(async move {
                let mut reassembler = someipx_wire::Reassembler::new(128 * 1024, 8, 2000);
                let mut paced_done = None;
                let mut fast_done = None;
                let mut buf = [0u8; 2048];
                while paced_done.is_none() || fast_done.is_none() {
                    let (n, _) =
                        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
                            .await
                            .unwrap()
                            .unwrap();
                    let msg =
                        Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
                    let method_id = msg.method_id;
                    if let Some(full) = reassembler.push(1, msg, 0).unwrap() {
                        if method_id == 2 {
                            assert_eq!(full.payload.as_ref(), &[0x44; 3200]);
                            paced_done = Some(start.elapsed());
                        } else if method_id == 3 {
                            assert_eq!(full.payload.as_ref(), b"fast");
                            fast_done = Some(start.elapsed());
                        }
                    }
                }
                (paced_done.unwrap(), fast_done.unwrap())
            });

            // 3 segments with 10 ms separation on method 2 + 0 us fast message on method 3.
            let c_paced = offloaded.call(None, 2, vec![0x44; 3200], None, true, Duration::from_secs(3));
            let c_fast = async {
                tokio::time::sleep(Duration::from_millis(2)).await;
                offloaded
                    .call(None, 3, b"fast".to_vec(), None, true, Duration::from_secs(3))
                    .await
            };
            let (rp, rf) = tokio::join!(c_paced, c_fast);
            rp.unwrap();
            rf.unwrap();
            let (paced_elapsed, fast_elapsed) = receiver.await.unwrap();
            assert!(
                paced_elapsed >= Duration::from_millis(18),
                "expected >= 18 ms for 3 paced segments at 10 ms separation, got {paced_elapsed:?}"
            );
            assert!(
                fast_elapsed < paced_elapsed,
                "0 us method must not stall behind paced method ({fast_elapsed:?} vs {paced_elapsed:?})"
            );

            let udp = udp_handle_of(&offloaded);
            assert!(!udp.is_local());
            assert_eq!(
                udp.stats.batch_calls.get(),
                0,
                "paced TP send must not use batch send"
            );
            assert_eq!(udp.stats.single_segment_sends.get(), 4);

            drop((first, offloaded));
            harness.shutdown();
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn rr_only_udp_associations_stay_local_with_multiple_workers() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let harness = OffloadTestHarness::start(2);
            let peer1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port1 = peer1.local_addr().unwrap().port();
            let peer2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port2 = peer2.local_addr().unwrap().port();
            let (stop1, _, t1) = spawn_udp_echo_thread(peer1);
            let (stop2, _, t2) = spawn_udp_echo_thread(peer2);

            let first = harness.outbound_rr_only(0x1111, port1);
            let second = harness.outbound_rr_only(0x2222, port2);

            let r1 = first
                .call(
                    None,
                    1,
                    b"rr-1".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            let r2 = second
                .call(
                    None,
                    1,
                    b"rr-2".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r1.payload.as_ref(), b"rr-1");
            assert_eq!(r2.payload.as_ref(), b"rr-2");

            assert!(
                udp_handle_of(&first).is_local(),
                "first RR-only UDP association must stay local"
            );
            assert!(
                udp_handle_of(&second).is_local(),
                "second RR-only UDP association without UDP events must also stay local"
            );

            drop((first, second));
            stop1.store(true, std::sync::atomic::Ordering::Relaxed);
            stop2.store(true, std::sync::atomic::Ordering::Relaxed);
            t1.join().unwrap();
            t2.join().unwrap();
            harness.shutdown();
        })
        .await;
}
