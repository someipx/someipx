use super::*;

#[tokio::test(flavor = "current_thread")]
async fn queued_datagram_prefix_cannot_restart_the_tail_tp_reception_clock() {
    tokio::task::LocalSet::new().run_until(async {
        let ctx = test_ctx();
        let peer=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        let local=socket.local_addr().unwrap();
        let service=Arc::new(definition(&ctx, peer.local_addr().unwrap().port()).interface);
        let members=Arc::new(parking_lot::RwLock::new(vec![Arc::downgrade(&service)]));
        let diagnostic=ctx.connection(someipx_runtime::connections::Identity {domain:"tp-datagram-tail".into(),services:vec![],role:"outbound",transport:"udp",local:Some(local),peer:Some(peer.local_addr().unwrap()),recoverable:true});
        let mut connection=datagram(ctx.clone(),socket.into_std().unwrap(),1416,members,40,Default::default(),diagnostic,#[cfg(unix)] None).await.unwrap();
        let response=|session|Message {service_id:4660,method_id:1,client_id:1,session_id:session,interface_version:1,message_type:message_type::RESPONSE,return_code:0,payload:vec![7].into()};
        let mut bytes=Vec::new();
        for id in 1..=OUTBOUND_QUEUE_ITEMS+1 {bytes.extend(response(id as u16).encode().unwrap());}
        let partial=Message {message_type:message_type::RESPONSE|message_type::TP_FLAG,payload:[1u32.to_be_bytes().as_slice(),&[9;16]].concat().into(),..response(500)};
        bytes.extend(partial.encode().unwrap());peer.send_to(&bytes,local).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1),async {while connection.events.len()!=OUTBOUND_QUEUE_ITEMS {tokio::task::yield_now().await;}}).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        for id in 1..=OUTBOUND_QUEUE_ITEMS+1 {
            let event=connection.events.recv().await.unwrap();
            assert!(matches!(event,Event::Message(m,_) if m.session_id==id as u16));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        let last=Message {message_type:message_type::RESPONSE|message_type::TP_FLAG,payload:[16u32.to_be_bytes().as_slice(),&[8]].concat().into(),..response(500)};
        peer.send_to(&last.encode().unwrap(),local).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(60),connection.events.recv()).await.is_err(),"a TP first segment from the same old UDP read must not be retimed after blocked earlier messages");
    }).await;
}
#[tokio::test(flavor = "current_thread")]
async fn blocked_response_and_rejection_delivery_keeps_tp_expiry_and_fifo() {
    for rejection in [false, true] {
        let budget = someipx_wire::ByteBudget::new(1024);
        let mut reassembly = Reassembler::with_budget(budget.clone(), 4, 40);
        let origin = Instant::now();
        let mut expiry = tokio::time::interval(Duration::from_millis(5));
        let (sender, mut receiver) = mpsc::channel(2);
        let response = |id| Message {
            service_id: 4660,
            method_id: 1,
            client_id: 1,
            session_id: id,
            interface_version: 1,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![id as u8].into(),
        };
        let partial = Message {
            message_type: message_type::RESPONSE | message_type::TP_FLAG,
            payload: [1u32.to_be_bytes().as_slice(), &[9; 16]].concat().into(),
            ..response(99)
        };
        assert!(reassembly.push(1, partial, 0).unwrap().is_none());
        assert_eq!(reassembly.usage().0, 1);
        let received_at = Instant::now();
        for id in [1, 2] {
            let message = reassembly.push(1, response(id), 0).unwrap().unwrap();
            assert!(
                sender
                    .send(Event::Message(message, received_at))
                    .await
                    .is_ok()
            );
        }
        let event = if rejection {
            let oversized = Message {
                payload: vec![0; 2048].into(),
                ..response(3)
            };
            assert!(matches!(
                reassembly.push(1, oversized, 0),
                Err(someipx_wire::Error::ResourceExhausted)
            ));
            Event::Rejected(
                Message {
                    payload: Default::default(),
                    ..response(3)
                },
                protocol(someipx_wire::Error::ResourceExhausted),
                received_at,
            )
        } else {
            Event::Message(
                reassembly.push(1, response(3), 0).unwrap().unwrap(),
                received_at,
            )
        };
        {
            let waiting =
                deliver_datagram_event(event, &sender, &mut reassembly, origin, &mut expiry);
            tokio::pin!(waiting);
            assert!(
                tokio::time::timeout(Duration::from_millis(80), &mut waiting)
                    .await
                    .is_err()
            );
            assert_eq!(
                receiver.len(),
                2,
                "consumer must remain blocked during expiry"
            );
            assert_eq!(
                budget.used(),
                if rejection { 2 } else { 3 },
                "incomplete TP storage must already be released"
            );
            let first = receiver.recv().await.unwrap();
            assert!(
                matches!(&first, Event::Message(m, at) if m.session_id == 1 && *at == received_at)
            );
            drop(first);
            assert!(
                tokio::time::timeout(Duration::from_secs(1), &mut waiting)
                    .await
                    .unwrap()
                    .is_ok()
            );
        }
        assert_eq!(reassembly.usage().0, 0);
        let second = receiver.recv().await.unwrap();
        assert!(
            matches!(&second, Event::Message(m, at) if m.session_id == 2 && *at == received_at)
        );
        drop(second);
        let third = receiver.recv().await.unwrap();
        if rejection {
            assert!(
                matches!(&third, Event::Rejected(m, e, at) if m.session_id == 3 && e.kind() == io::ErrorKind::OutOfMemory && *at == received_at)
            );
        } else {
            assert!(
                matches!(&third, Event::Message(m, at) if m.session_id == 3 && m.payload.as_ref() == [3] && *at == received_at)
            );
        }
        drop(third);
        assert_eq!(budget.used(), 0);
        assert!(receiver.try_recv().is_err());
    }
}
#[tokio::test(flavor = "current_thread")]
async fn last_fragment_of_a_full_udp_burst_does_not_defer_completion() {
    let ctx = test_ctx();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    socket.connect(address).await.unwrap();
    socket.writable().await.unwrap();
    // Small datagrams keep the full burst below socket buffer limits.
    let size = 16 * NETWORK_DATAGRAM_BURST;
    let origin = Instant::now();
    let job = SendJob {
        job_id: 1,
        origin,
        runtime_call: None,
        binding: Rc::new(definition(&ctx, address.port())),
        _permit: Rc::new(Reservation {
            used: Rc::new(Cell::new(size)),
            bytes: size,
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
            payload: vec![1; size].into(),
        },
        ff: false,
        stream_offset: 0,
        cfg: TpConfig {
            datagram_budget: 36,
        },
        tp_separation: Duration::ZERO,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    let mut bytes = Vec::new();
    let segments: Vec<_> = segment_parts(&job.message, &job.cfg).unwrap().collect();
    let mut write = UdpWriteHandle::new(UdpSocketHandle::local(Rc::new(socket)));
    let operation = write_udp_request_unpaced(&mut write, &job, &segments, &mut bytes);
    tokio::pin!(operation);
    assert!(matches!(
        operation
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop())),
        Poll::Ready(Ok(_))
    ));
    let mut datagram = [0; 36];
    for index in 0..NETWORK_DATAGRAM_BURST {
        assert_eq!(
            tokio::time::timeout_at(job.deadline, peer.recv(&mut datagram))
                .await
                .unwrap()
                .unwrap(),
            36
        );
        let word = u32::from_be_bytes(datagram[16..20].try_into().unwrap());
        assert_eq!(
            word,
            (index as u32 * 16) | u32::from(index + 1 < NETWORK_DATAGRAM_BURST)
        );
    }
}
#[tokio::test(flavor = "current_thread")]
async fn response_requires_completed_send_at_reception_not_event_processing() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let def = definition(&ctx, 12345);
            let diagnostic = ctx.connection(someipx_runtime::connections::Identity {
                domain: "d".into(),
                services: vec![],
                role: "outbound",
                transport: "tcp",
                local: None,
                peer: Some(def.target),
                recoverable: true,
            });
            let (socket, mut peer) = tokio::io::duplex(32);
            let mut connection = Some(stream(socket, diagnostic, None, Default::default()).await);
            let request = Message {
                service_id: 4660,
                method_id: 1,
                client_id: 1,
                session_id: 1,
                interface_version: 1,
                message_type: message_type::REQUEST,
                return_code: return_code::OK,
                payload: vec![7; 1024].into(),
            };
            let origin = Instant::now();
            let sent = Rc::new(Cell::new(None));
            let permit = Rc::new(Reservation {
                used: Rc::new(Cell::new(1024)),
                bytes: 1024,
            });
            let deadline = origin + Duration::from_secs(2);
            let (result, mut reply) = oneshot::channel();
            let key = pending_key_of(&request);
            let mut core =
                OutboundAssociationCore::new(1, OUTBOUND_PENDING_CALLS, UDP_RETIRED_SOCKETS);
            core.insert_pending(
                key,
                1,
                request.interface_version,
                false,
                fine_from_instant(origin, deadline),
                None,
            );
            let mut pending_res = HashMap::from([(
                key,
                PendingResources {
                    job_id: 1,
                    result,
                    sent: sent.clone(),
                    _permit: permit.clone(),
                },
            )]);
            assert!(
                connection
                    .as_ref()
                    .unwrap()
                    .writer
                    .send(SendJob {
                        job_id: 1,
                        origin,
                        runtime_call: None,
                        binding: Rc::new(def.clone()),
                        _permit: permit,
                        cancelled: Rc::new(Cell::new(false)),
                        sent: sent.clone(),
                        message: request.clone(),
                        ff: true,
                        stream_offset: 0,
                        cfg: TpConfig {
                            datagram_budget: usize::MAX
                        },
                        tp_separation: Duration::ZERO,
                        deadline,
                    })
                    .await
                    .is_ok()
            );
            let mut header = [0; 16];
            peer.read_exact(&mut header).await.unwrap();
            assert!(sent.get().is_none());
            let mut response = Message {
                message_type: message_type::RESPONSE,
                payload: b"early".to_vec().into(),
                ..request
            };
            peer.write_all(&response.encode().unwrap()).await.unwrap();
            let early = tokio::time::timeout(
                Duration::from_secs(1),
                connection.as_mut().unwrap().events.recv(),
            )
            .await
            .unwrap();
            assert!(matches!(early, Some(Event::Message(_, _))));
            // Delay processing this early response until after all request bytes
            // are sent: checking only the current boolean would accept it.
            let mut body = vec![0; 1024];
            peer.read_exact(&mut body).await.unwrap();
            assert_eq!(body, vec![7; 1024]);
            let sent_event = tokio::time::timeout(
                Duration::from_secs(1),
                connection.as_mut().unwrap().events.recv(),
            )
            .await
            .unwrap();
            assert!(matches!(sent_event, Some(Event::Sent(k, 1)) if k == key));
            assert!(sent.get().is_some());
            handle_event(
                early,
                &def,
                origin,
                &mut core,
                &mut pending_res,
                &mut connection,
            );
            assert!(pending_res.contains_key(&key));
            assert_eq!(core.pending_len(), 1);
            assert!(matches!(
                reply.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            response.payload = b"complete".to_vec().into();
            peer.write_all(&response.encode().unwrap()).await.unwrap();
            let complete = tokio::time::timeout(
                Duration::from_secs(1),
                connection.as_mut().unwrap().events.recv(),
            )
            .await
            .unwrap();
            // The writer's Sent event is still unprocessed. Its queue ordering
            // must not cause a valid response to be rejected.
            handle_event(
                complete,
                &def,
                origin,
                &mut core,
                &mut pending_res,
                &mut connection,
            );
            assert_eq!(
                reply.await.unwrap().unwrap().unwrap().payload.as_ref(),
                b"complete"
            );
            assert!(core.is_pending_empty());
            handle_event(
                sent_event,
                &def,
                origin,
                &mut core,
                &mut pending_res,
                &mut connection,
            );
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn queued_and_pending_writes_retire_on_network_generation_change() {
    let interfaces = someipx_platform::interfaces().unwrap();
    struct Gate {
        bytes: Rc<RefCell<Vec<u8>>>,
        open: Rc<Cell<bool>>,
        blocked: Rc<tokio::sync::Notify>,
        waker: Rc<RefCell<Option<std::task::Waker>>>,
    }
    impl AsyncRead for Gate {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Gate {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.open.get() {
                *self.waker.borrow_mut() = Some(cx.waker().clone());
                self.blocked.notify_one();
                return Poll::Pending;
            }
            self.bytes.borrow_mut().extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            ctx.host().observe_for_test(interfaces.clone());
            let definition = Rc::new(definition(&ctx, 12347));
            let bytes = Rc::new(RefCell::new(Vec::new()));
            let open = Rc::new(Cell::new(false));
            let blocked = Rc::new(tokio::sync::Notify::new());
            let waker = Rc::new(RefCell::new(None));
            let gate = Gate {
                bytes: bytes.clone(),
                open: open.clone(),
                blocked: blocked.clone(),
                waker: waker.clone(),
            };
            let diagnostic = ctx.connection(someipx_runtime::connections::Identity {
                domain: "d".into(),
                services: vec![],
                role: "outbound",
                transport: "tcp",
                local: None,
                peer: Some(definition.target),
                recoverable: true,
            });
            let mut connection = stream(gate, diagnostic, None, Default::default()).await;
            let used = Rc::new(Cell::new(2));
            let mut completions = Vec::new();
            let origin = Instant::now();
            for session_id in 1..=2 {
                let sent = Rc::new(Cell::new(None));
                completions.push(sent.clone());
                connection
                    .writer
                    .send(SendJob {
                        job_id: u64::from(session_id),
                        origin,
                        runtime_call: None,
                        binding: definition.clone(),
                        _permit: Rc::new(Reservation {
                            used: used.clone(),
                            bytes: 1,
                        }),
                        cancelled: Rc::new(Cell::new(false)),
                        sent,
                        message: Message {
                            service_id: 4660,
                            method_id: 1,
                            client_id: 1,
                            session_id,
                            interface_version: 1,
                            message_type: message_type::REQUEST,
                            return_code: return_code::OK,
                            payload: vec![session_id as u8].into(),
                        },
                        ff: false,
                        stream_offset: 0,
                        cfg: TpConfig {
                            datagram_budget: usize::MAX,
                        },
                        tp_separation: Duration::ZERO,
                        deadline: Instant::now() + Duration::from_secs(5),
                    })
                    .await
                    .unwrap();
            }
            blocked.notified().await;
            let mut changed = interfaces.clone();
            changed.retain(|interface| {
                !(interface.interface == definition.network_interface
                    && interface.address == definition.local.ip())
            });
            ctx.host().observe_for_test(changed);
            assert!(!definition.binding_current());
            // No writable wake, consumer progress, or request deadline is needed
            // to release either the current job or its queued successor.
            let event = tokio::time::timeout(Duration::from_millis(200), connection.events.recv())
                .await
                .expect("stale writer must be woken promptly");
            assert!(matches!(event, Some(Event::Failed(_))));
            assert!(bytes.borrow().is_empty());
            assert!(completions.iter().all(|sent| sent.get().is_none()));
            assert_eq!(used.get(), 0);
            open.set(true);
            if let Some(waker) = waker.borrow_mut().take() {
                waker.wake();
            }
            tokio::task::yield_now().await;
            assert!(bytes.borrow().is_empty());
            drop(connection);
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn send_completion_is_per_job_and_not_set_for_cancelled_or_failed_writes() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let diagnostic = ctx.connection(someipx_runtime::connections::Identity {
                domain: "d".into(),
                services: vec![],
                role: "outbound",
                transport: "tcp",
                local: None,
                peer: Some("127.0.0.1:12346".parse().unwrap()),
                recoverable: true,
            });
            let (socket, mut peer) = tokio::io::duplex(64);
            let mut connection = stream(socket, diagnostic, None, Default::default()).await;
            let origin = Instant::now();
            let make_job = |id, cancelled| SendJob {
                job_id: u64::from(id),
                origin,
                runtime_call: None,
                binding: Rc::new(definition(&ctx, 12346)),
                _permit: Rc::new(Reservation {
                    used: Rc::new(Cell::new(1)),
                    bytes: 1,
                }),
                cancelled: Rc::new(Cell::new(cancelled)),
                sent: Rc::new(Cell::new(None)),
                message: Message {
                    service_id: 4660,
                    method_id: 1,
                    client_id: 1,
                    session_id: id,
                    interface_version: 1,
                    message_type: message_type::REQUEST,
                    return_code: return_code::OK,
                    payload: vec![id as u8].into(),
                },
                ff: true,
                stream_offset: 0,
                cfg: TpConfig {
                    datagram_budget: usize::MAX,
                },
                tp_separation: Duration::ZERO,
                deadline: Instant::now() + Duration::from_secs(1),
            };
            let cancelled = make_job(1, true);
            let cancelled_sent = cancelled.sent.clone();
            let successful = make_job(2, false);
            let successful_sent = successful.sent.clone();
            assert!(connection.writer.send(cancelled).await.is_ok());
            assert!(connection.writer.send(successful).await.is_ok());
            let mut frame = [0; 17];
            peer.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame[16], 2); // The cancelled job sent no bytes.
            assert!(matches!(
                connection.events.recv().await,
                Some(Event::Sent(k, 2)) if k.session_id == 2
            ));
            assert!(cancelled_sent.get().is_none());
            assert!(successful_sent.get().is_some());
            drop(peer);
            let failed = make_job(3, false);
            let failed_sent = failed.sent.clone();
            assert!(connection.writer.send(failed).await.is_ok());
            tokio::time::timeout(Duration::from_secs(1), async {
                while let Some(done) = connection.tasks.join_next().await {
                    done.unwrap();
                }
            })
            .await
            .unwrap();
            assert!(failed_sent.get().is_none());
            assert!(successful_sent.get().is_some());
            // A replacement connection/job cannot inherit the previous job's
            // successful send, even when Request IDs are reused after rotation.
            let replacement = make_job(2, false);
            assert!(replacement.sent.get().is_none());
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn ending_failed_actor_abandons_only_its_connection_intent() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let state = std::sync::Arc::new(someipx_runtime::Runtime::new(42));
            let ctx = WorkerContext::for_test(state.clone());
            ctx.host().sample_interfaces().unwrap();
            let monitor = state.connections();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::task::spawn_local(async move {
                let (socket, _) = listener.accept().await.unwrap();
                drop(socket);
            });
            let isolated = monitor.register(someipx_runtime::connections::Identity {
                domain: "d".into(),
                services: vec![someipx_ipc::ServiceKey {
                    domain: "d".into(),
                    service_id: 4660,
                    instance_id: 1,
                    major: 1,
                }],
                role: "outbound",
                transport: "tcp",
                local: Some("127.0.0.1:0".parse().unwrap()),
                peer: Some(SocketAddr::from((
                    [127, 0, 0, 1],
                    if port == 65535 { port - 1 } else { port + 1 },
                ))),
                recoverable: true,
            });
            isolated.failed(io::ErrorKind::ConnectionReset);
            let mut definition = definition(&ctx, port);
            definition.interface.tcp_port = Some(port);
            definition.interface.methods[0].transport = Transport::Tcp;
            let domain = someipx_config::Domain {
                socket_buffers: Default::default(),
                qos: Default::default(),
                tcp_keepalive: Default::default(),
                multicast_ttl: None,
                tp_separation_time_us: 0,
                protocol: Default::default(),
                name: "d".into(),
                interface: if cfg!(target_os = "macos") {
                    "lo0"
                } else {
                    "lo"
                }
                .into(),
                address: definition.local.ip(),

                client_id_prefix: Default::default(),
                discovery: None,
                tp_reassembly_timeout_ms: 1000,
            };
            let outbound = Outbound::new(
                ctx.clone(),
                crate::remote::Route::from_config(&someipx_config::ConsumedServiceConfig {
                    static_subscription: None,
                    contract: definition.interface,
                    address: Some(definition.target.ip()),
                })
                .unwrap(),
                &domain,
                None,
            );
            assert!(
                outbound
                    .call(
                        None,
                        1,
                        someipx_ipc::Payload::new(),
                        None,
                        false,
                        Duration::from_millis(500)
                    )
                    .await
                    .is_err()
            );
            server.await.unwrap();
            assert_eq!(monitor.snapshot()["health"]["unresolved"], 2);
            drop(outbound);
            for _ in 0..100 {
                if monitor.snapshot()["health"]["unresolved"] == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(monitor.snapshot()["health"]["unresolved"], 1);
            assert_eq!(monitor.snapshot()["metrics"]["abandoned_recoveries"], 1);
            assert_eq!(monitor.snapshot()["metrics"]["recoveries"], 0);
            isolated.ready(None, None);
            assert_eq!(monitor.snapshot()["health"]["unresolved"], 0);
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn async_wrap_changes_port_and_quarantines_late_response() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = peer.local_addr().unwrap();
            let server = tokio::task::spawn_local(async move {
                let mut bytes = [0u8; 256];
                let (n, old) = peer.recv_from(&mut bytes).await.unwrap();
                assert_eq!(u16::from_be_bytes([bytes[10], bytes[11]]), 65535);
                bytes[14] = 0x80;
                peer.send_to(&bytes[..n], old).await.unwrap();
                let (n, new) = peer.recv_from(&mut bytes).await.unwrap();
                assert_eq!(u16::from_be_bytes([bytes[10], bytes[11]]), 1);
                assert_ne!(old, new);
                assert!(
                    tokio::net::UdpSocket::bind(old).await.is_err(),
                    "retired source port must stay bound"
                );
                bytes[14] = 0x80;
                let mut late = bytes[..n].to_vec();
                late[16..].fill(b'x');
                peer.send_to(&late, old).await.unwrap();
                peer.send_to(&bytes[..n], new).await.unwrap();
            });
            let outbound = client(&ctx, definition(&ctx, address.port()), 65535);
            assert_eq!(
                outbound
                    .call(
                        None,
                        1,
                        b"old".to_vec(),
                        None,
                        false,
                        Duration::from_secs(2)
                    )
                    .await
                    .unwrap()
                    .unwrap()
                    .payload,
                b"old".as_slice()
            );
            assert_eq!(
                outbound
                    .call(
                        None,
                        1,
                        b"new".to_vec(),
                        None,
                        false,
                        Duration::from_secs(2)
                    )
                    .await
                    .unwrap()
                    .unwrap()
                    .payload,
                b"new".as_slice()
            );
            server.await.unwrap();
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn async_continuous_131072_requests_cross_two_wraps() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = peer.local_addr().unwrap();
            let server = tokio::task::spawn_local(async move {
                let mut bytes = [0u8; 128];
                let mut sources = std::collections::BTreeSet::new();
                for _ in 0..131072 {
                    let (n, source) = peer.recv_from(&mut bytes).await.unwrap();
                    sources.insert(source);
                    bytes[14] = 0x80;
                    peer.send_to(&bytes[..n], source).await.unwrap();
                }
                assert_eq!(sources.len(), 3);
            });
            let outbound = client(&ctx, definition(&ctx, address.port()), 1);
            for _ in 0..131072 {
                assert_eq!(
                    outbound
                        .call(
                            None,
                            1,
                            b"wrap".to_vec(),
                            None,
                            false,
                            Duration::from_secs(2)
                        )
                        .await
                        .unwrap()
                        .unwrap()
                        .payload,
                    b"wrap".as_slice()
                );
            }
            server.await.unwrap();
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn cancelled_queued_call_does_not_transmit() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let def = definition(&ctx, peer.local_addr().unwrap().port());
            let (tx, rx) = mpsc::channel(8);
            let (result, receiver) = oneshot::channel();
            drop(receiver);
            tx.send(Call {
                runtime_call: None,
                service_id: def.interface.service_id,
                major: def.interface.major,
                cancelled: Rc::new(Cell::new(true)),
                method: 1,
                ordinary_e2e: false,
                payload: b"cancelled".to_vec().into(),
                ff: false,
                tp_separation: Duration::ZERO,
                deadline: Instant::now() + Duration::from_secs(1),
                result,
                permit: Rc::new(Reservation {
                    used: Rc::new(Cell::new(9)),
                    bytes: 9,
                }),
                wire_prefix: None,
            })
            .await
            .unwrap();
            drop(tx);
            actor_at(def, rx, 1, Rc::new(Shared::new())).await;
            let mut bytes = [0u8; 128];
            assert!(
                tokio::time::timeout(Duration::from_millis(20), peer.recv_from(&mut bytes))
                    .await
                    .is_err()
            );
        })
        .await;
}
