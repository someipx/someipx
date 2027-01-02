use super::*;

pub(super) fn ordinary_prefix(client_id: u16, session_id: u16, msg_type: u8) -> [u8; 8] {
    let [c0, c1] = client_id.to_be_bytes();
    let [s0, s1] = session_id.to_be_bytes();
    [
        c0,
        c1,
        s0,
        s1,
        someipx_wire::protocol::PROTOCOL_VERSION,
        1,
        msg_type,
        return_code::OK,
    ]
}

fn remote_outbound_config(
    interface: &str,
    port: u16,
    service_id: u16,
    methods: &[(u16, bool, bool)],
) -> (crate::remote::Route, someipx_config::Domain) {
    let mut text = format!(
        "schema_version=1\n\
         [[domains]]\nname='d'\ninterface='{interface}'\naddress='127.0.0.1'\n\
         [[remote_services]]\naddress='127.0.0.1'\ndomain='d'\n\
         service_id={service_id}\ninstance_id=1\nmajor=1\nudp_port={port}\n"
    );
    for &(id, ff, ordinary_e2e) in methods {
        text.push_str(&format!(
            "[[remote_services.methods]]\nid={id}\ntransport='udp'\n"
        ));
        if ff {
            text.push_str("fire_and_forget=true\n");
        }
        if ordinary_e2e {
            text.push_str(&format!(
                "e2e={{profile='p04',data_id={id},min_data_length=160,max_data_length=256,max_delta_counter=2}}\n"
            ));
        }
    }
    let doc = someipx_config::ConfigDocument::parse("outbound-e2e-test", &text).unwrap();
    let domain = doc.domains[0].clone();
    let route = crate::remote::Route::from_config(&doc.remote_services[0]).unwrap();
    (route, domain)
}

#[tokio::test(flavor = "current_thread")]
async fn ordinary_e2e_concurrent_methods_and_services_share_client_id_and_session_id() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let interface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = peer.local_addr().unwrap().port();
            let (route_a, domain) = remote_outbound_config(
                interface,
                port,
                0x1234,
                &[(1, false, true), (2, false, true), (3, true, true)],
            );
            let (route_b, _) = remote_outbound_config(interface, port, 0x1235, &[(1, false, true)]);
            let outbound_a = Outbound::new(ctx.clone(), route_a, &domain, None);
            let outbound_b = Outbound::new(ctx.clone(), route_b, &domain, None);

            let client_id = 0x0042;
            let session_id = 1;
            let rr_prefix = ordinary_prefix(client_id, session_id, message_type::REQUEST);
            let ff_prefix = ordinary_prefix(client_id, session_id, message_type::REQUEST_NO_RETURN);

            let call_a1 = tokio::task::spawn_local({
                let o = outbound_a.clone();
                async move {
                    o.call(
                        None,
                        1,
                        b"a1".to_vec(),
                        Some(rr_prefix),
                        false,
                        Duration::from_secs(2),
                    )
                    .await
                }
            });
            let call_a2 = tokio::task::spawn_local({
                let o = outbound_a.clone();
                async move {
                    o.call(
                        None,
                        2,
                        b"a2".to_vec(),
                        Some(rr_prefix),
                        false,
                        Duration::from_secs(2),
                    )
                    .await
                }
            });
            let call_b1 = tokio::task::spawn_local({
                let o = outbound_b.clone();
                async move {
                    o.call(
                        None,
                        1,
                        b"b1".to_vec(),
                        Some(rr_prefix),
                        false,
                        Duration::from_secs(2),
                    )
                    .await
                }
            });
            let call_a3_ff = tokio::task::spawn_local({
                let o = outbound_a.clone();
                async move {
                    o.call(
                        None,
                        3,
                        b"ff".to_vec(),
                        Some(ff_prefix),
                        true,
                        Duration::from_secs(2),
                    )
                    .await
                }
            });

            // Receive all four concurrent datagrams before sending any reply.
            let mut received = Vec::new();
            let mut buf = [0u8; 256];
            for _ in 0..4 {
                let (n, src) =
                    tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                let msg = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
                assert_eq!((msg.client_id, msg.session_id), (client_id, session_id));
                received.push((msg, src));
            }
            assert!(call_a3_ff.await.unwrap().unwrap().is_none());

            // An exact duplicate (service_id, method_id, client_id, session_id) while
            // still pending must still be rejected.
            let dup = outbound_a
                .call(
                    None,
                    1,
                    b"dup".to_vec(),
                    Some(rr_prefix),
                    false,
                    Duration::from_secs(1),
                )
                .await
                .unwrap_err();
            assert_eq!(dup.kind(), io::ErrorKind::WouldBlock);

            // Reply to all three RR requests in reverse arrival order.
            for (req, src) in received
                .into_iter()
                .filter(|(m, _)| m.message_type == message_type::REQUEST)
                .rev()
            {
                let mut body = b"ok:".to_vec();
                body.extend_from_slice(&req.payload);
                let reply = Message {
                    message_type: message_type::RESPONSE,
                    return_code: return_code::OK,
                    payload: body.into(),
                    ..req
                };
                peer.send_to(&reply.encode().unwrap(), src).await.unwrap();
            }

            assert_eq!(
                call_a1.await.unwrap().unwrap().unwrap().payload.as_ref(),
                b"ok:a1"
            );
            assert_eq!(
                call_a2.await.unwrap().unwrap().unwrap().payload.as_ref(),
                b"ok:a2"
            );
            assert_eq!(
                call_b1.await.unwrap().unwrap().unwrap().payload.as_ref(),
                b"ok:b1"
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn shared_association_uses_calling_service_ordinary_e2e_contract() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let interface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };

            // Order 1: Ordinary-E2E service opens the shared Association first,
            // then a non-E2E service on the same endpoint calls method 1 without wire_prefix.
            let peer1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port1 = peer1.local_addr().unwrap().port();
            let (route_e2e_first, domain) =
                remote_outbound_config(interface, port1, 0x2001, &[(1, false, true)]);
            let (route_plain_second, _) =
                remote_outbound_config(interface, port1, 0x2002, &[(1, false, false)]);
            let e2e_first = Outbound::new(ctx.clone(), route_e2e_first, &domain, None);
            let plain_second = Outbound::new(ctx.clone(), route_plain_second, &domain, None);

            let prefix1 = ordinary_prefix(0x0051, 1, message_type::REQUEST);
            let server1 = tokio::task::spawn_local(async move {
                let mut buf = [0u8; 256];
                for _ in 0..2 {
                    let (n, src) = peer1.recv_from(&mut buf).await.unwrap();
                    let req = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
                    let reply = Message {
                        message_type: message_type::RESPONSE,
                        return_code: return_code::OK,
                        payload: req.payload.clone(),
                        ..req
                    };
                    peer1.send_to(&reply.encode().unwrap(), src).await.unwrap();
                }
            });

            let r1 = e2e_first
                .call(
                    None,
                    1,
                    b"e2e".to_vec(),
                    Some(prefix1),
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r1.client_id, 0x0051);
            assert_eq!(r1.payload.as_ref(), b"e2e");

            let r2 = plain_second
                .call(
                    None,
                    1,
                    b"plain".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r2.payload.as_ref(), b"plain");
            assert_ne!(r2.client_id, 0x0051);
            server1.await.unwrap();

            let bad_plain = plain_second
                .call(
                    None,
                    1,
                    b"bad".to_vec(),
                    Some(prefix1),
                    false,
                    Duration::from_secs(1),
                )
                .await
                .unwrap_err();
            assert_eq!(bad_plain.kind(), io::ErrorKind::InvalidInput);

            // Order 2: Non-E2E service opens a new shared Association first,
            // then an Ordinary-E2E service on the same endpoint must still require wire_prefix.
            let peer2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port2 = peer2.local_addr().unwrap().port();
            let (route_plain_first, domain2) =
                remote_outbound_config(interface, port2, 0x2003, &[(1, false, false)]);
            let (route_e2e_second, _) =
                remote_outbound_config(interface, port2, 0x2004, &[(1, false, true)]);
            let plain_first = Outbound::new(ctx.clone(), route_plain_first, &domain2, None);
            let e2e_second = Outbound::new(ctx.clone(), route_e2e_second, &domain2, None);

            let prefix2 = ordinary_prefix(0x0052, 7, message_type::REQUEST);
            let server2 = tokio::task::spawn_local(async move {
                let mut buf = [0u8; 256];
                for _ in 0..2 {
                    let (n, src) = peer2.recv_from(&mut buf).await.unwrap();
                    let req = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
                    let reply = Message {
                        message_type: message_type::RESPONSE,
                        return_code: return_code::OK,
                        payload: req.payload.clone(),
                        ..req
                    };
                    peer2.send_to(&reply.encode().unwrap(), src).await.unwrap();
                }
            });

            let r3 = plain_first
                .call(
                    None,
                    1,
                    b"plain2".to_vec(),
                    None,
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r3.payload.as_ref(), b"plain2");

            let missing_prefix = e2e_second
                .call(
                    None,
                    1,
                    b"missing".to_vec(),
                    None,
                    false,
                    Duration::from_secs(1),
                )
                .await
                .unwrap_err();
            assert_eq!(missing_prefix.kind(), io::ErrorKind::InvalidInput);

            let r4 = e2e_second
                .call(
                    None,
                    1,
                    b"e2e2".to_vec(),
                    Some(prefix2),
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!((r4.client_id, r4.session_id), (0x0052, 7));
            assert_eq!(r4.payload.as_ref(), b"e2e2");
            server2.await.unwrap();
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn ff_sent_event_and_mismatched_response_only_match_exact_pending_key() {
    let ctx = test_ctx();
    let def = definition(&ctx, 12345);
    let origin = Instant::now();
    let now = origin;
    let deadline = now + Duration::from_secs(2);
    let used = Rc::new(Cell::new(0));
    let mk_permit = || {
        Rc::new(Reservation {
            used: used.clone(),
            bytes: 0,
        })
    };
    let rr_header = Message {
        service_id: 0x1234,
        method_id: 1,
        client_id: 0x0042,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::REQUEST,
        return_code: return_code::OK,
        payload: Default::default(),
    };
    let ff_header = Message {
        method_id: 2,
        message_type: message_type::REQUEST_NO_RETURN,
        ..rr_header.clone()
    };
    let rr_key = pending_key_of(&rr_header);
    let ff_key = pending_key_of(&ff_header);
    let (rr_tx, mut rr_rx) = oneshot::channel();
    let (ff_tx, ff_rx) = oneshot::channel();
    let mut core = OutboundAssociationCore::new(1, OUTBOUND_PENDING_CALLS, UDP_RETIRED_SOCKETS);
    let now_fine = fine_from_instant(origin, now);
    let dl_fine = fine_from_instant(origin, deadline);
    core.insert_pending(
        rr_key,
        1,
        rr_header.interface_version,
        false,
        dl_fine,
        Some(now_fine),
    );
    core.insert_pending(
        ff_key,
        2,
        ff_header.interface_version,
        true,
        dl_fine,
        Some(now_fine),
    );
    let mut pending_res = HashMap::from([
        (
            rr_key,
            PendingResources {
                job_id: 1,
                result: rr_tx,
                sent: Rc::new(Cell::new(Some(now_fine))),
                _permit: mk_permit(),
            },
        ),
        (
            ff_key,
            PendingResources {
                job_id: 2,
                result: ff_tx,
                sent: Rc::new(Cell::new(Some(now_fine))),
                _permit: mk_permit(),
            },
        ),
    ]);
    let mut connection = None;

    // Completing the FF send with wrong job_id must be ignored.
    handle_event(
        Some(Event::Sent(ff_key, 99)),
        &def,
        origin,
        &mut core,
        &mut pending_res,
        &mut connection,
    );
    assert!(pending_res.contains_key(&ff_key));
    assert_eq!(core.pending_len(), 2);

    // Completing the FF send for method 2 with exact job_id must not touch the pending RR call on method 1.
    handle_event(
        Some(Event::Sent(ff_key, 2)),
        &def,
        origin,
        &mut core,
        &mut pending_res,
        &mut connection,
    );
    assert!(ff_rx.await.unwrap().unwrap().is_none());
    assert!(pending_res.contains_key(&rr_key));
    assert!(!pending_res.contains_key(&ff_key));
    assert_eq!(core.pending_len(), 1);

    // Responses with a wrong service_id or method_id (same client_id + session_id) must be ignored.
    let wrong_service = Message {
        service_id: 0x9999,
        message_type: message_type::RESPONSE,
        ..rr_header.clone()
    };
    let wrong_method = Message {
        method_id: 9,
        message_type: message_type::RESPONSE,
        ..rr_header.clone()
    };
    let after = now + Duration::from_millis(1);
    handle_event(
        Some(Event::Message(wrong_service, after)),
        &def,
        origin,
        &mut core,
        &mut pending_res,
        &mut connection,
    );
    handle_event(
        Some(Event::Message(wrong_method, after)),
        &def,
        origin,
        &mut core,
        &mut pending_res,
        &mut connection,
    );
    assert!(pending_res.contains_key(&rr_key));
    assert_eq!(core.pending_len(), 1);
    assert!(matches!(
        rr_rx.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    // Exact (service_id, method_id, client_id, session_id) response completes the RR call.
    let ok_reply = Message {
        message_type: message_type::RESPONSE,
        payload: b"matched".to_vec().into(),
        ..rr_header
    };
    handle_event(
        Some(Event::Message(ok_reply, after)),
        &def,
        origin,
        &mut core,
        &mut pending_res,
        &mut connection,
    );
    assert!(core.is_pending_empty());
    assert_eq!(
        rr_rx.await.unwrap().unwrap().unwrap().payload.as_ref(),
        b"matched"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn ordinary_e2e_udp_session_wrap_rotates_socket_and_isolates_late_responses() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let interface = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = peer.local_addr().unwrap().port();
            let (route, domain) =
                remote_outbound_config(interface, port, 0x3100, &[(1, false, true)]);
            let outbound = Outbound::new(ctx.clone(), route, &domain, None);
            let client_id = 0x0061;
            let mut buf = [0u8; 256];

            // Session 1 completes on ephemeral source port p1.
            let p_1 = ordinary_prefix(client_id, 1, message_type::REQUEST);
            let call1 = tokio::task::spawn_local({
                let o = outbound.clone();
                async move {
                    o.call(
                        None,
                        1,
                        b"first".to_vec(),
                        Some(p_1),
                        false,
                        Duration::from_secs(2),
                    )
                    .await
                }
            });
            let (n, src1) = peer.recv_from(&mut buf).await.unwrap();
            let req1 = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
            assert_eq!(req1.session_id, 1);
            let reply1 = Message {
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: b"ok1".to_vec().into(),
                ..req1
            };
            peer.send_to(&reply1.encode().unwrap(), src1).await.unwrap();
            assert_eq!(
                call1.await.unwrap().unwrap().unwrap().payload.as_ref(),
                b"ok1"
            );

            // Session 65535 stays in-flight while wrapped session 1 is submitted;
            // wrapped call must wait until 65535 finishes, then rotate to a new port.
            let p_max = ordinary_prefix(client_id, u16::MAX, message_type::REQUEST);
            let call_max = tokio::task::spawn_local({
                let o = outbound.clone();
                async move {
                    o.call(
                        None,
                        1,
                        b"max".to_vec(),
                        Some(p_max),
                        false,
                        Duration::from_secs(2),
                    )
                    .await
                }
            });
            let (n, src_max) = peer.recv_from(&mut buf).await.unwrap();
            let req_max = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
            assert_eq!(req_max.session_id, u16::MAX);
            assert_eq!(src_max, src1);

            let call_wrap = tokio::task::spawn_local({
                let o = outbound.clone();
                async move {
                    o.call(
                        None,
                        1,
                        b"wrap".to_vec(),
                        Some(p_1),
                        false,
                        Duration::from_secs(2),
                    )
                    .await
                }
            });
            // Wrapped call must not share the old socket while 65535 is still pending.
            assert!(
                tokio::time::timeout(Duration::from_millis(60), peer.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            // Complete session 65535 on src1.
            let reply_max = Message {
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: b"okmax".to_vec().into(),
                ..req_max
            };
            peer.send_to(&reply_max.encode().unwrap(), src1)
                .await
                .unwrap();
            assert_eq!(
                call_max.await.unwrap().unwrap().unwrap().payload.as_ref(),
                b"okmax"
            );

            // Wrapped session 1 must arrive on a distinct ephemeral source port src2.
            let (n, src2) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let req_wrap = Message::decode(&buf[..n], usize::MAX, Default::default()).unwrap();
            assert_eq!(req_wrap.session_id, 1);
            assert_ne!(
                src2, src1,
                "PRS_SOMEIP_00521 requires a new transport epoch on wrap"
            );

            // A late reply aimed at retired src1 must not complete the wrapped call on src2.
            let stale = Message {
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: b"stale".to_vec().into(),
                ..req_wrap.clone()
            };
            peer.send_to(&stale.encode().unwrap(), src1).await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(!call_wrap.is_finished());

            let fresh = Message {
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: b"fresh".to_vec().into(),
                ..req_wrap
            };
            peer.send_to(&fresh.encode().unwrap(), src2).await.unwrap();
            assert_eq!(
                call_wrap.await.unwrap().unwrap().unwrap().payload.as_ref(),
                b"fresh"
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn ordinary_e2e_tcp_session_wrap_rotates_connection() {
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
                "schema_version=1\n[[domains]]\nname='d'\ninterface='{interface}'\naddress='127.0.0.1'\n[[remote_services]]\ndomain='d'\nservice_id=0x3101\ninstance_id=1\nmajor=1\naddress='127.0.0.1'\ntcp_port={port}\n[[remote_services.methods]]\nid=1\ntransport='tcp'\n[remote_services.methods.e2e]\nprofile='p04'\ndata_id=1\noffset=64\nmax_delta_counter=1\n"
            );
            let doc = someipx_config::ConfigDocument::parse("tcp-e2e.toml", &text).unwrap();
            let route = crate::remote::Route::from_config(&doc.remote_services[0]).unwrap();
            let outbound = Outbound::new(ctx.clone(), route, &doc.domains[0], None);
            let client_id = 0x0062;
            let p_max = ordinary_prefix(client_id, u16::MAX, message_type::REQUEST);
            let p_wrap = ordinary_prefix(client_id, 1, message_type::REQUEST);

            let server = tokio::task::spawn_local(async move {
                let (mut s1, peer1) = listener.accept().await.unwrap();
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
                    payload: b"tcp-max".to_vec().into(),
                    ..req1
                };
                s1.write_all(&reply1.encode().unwrap()).await.unwrap();

                let (mut s2, peer2) =
                    tokio::time::timeout(Duration::from_secs(2), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                assert_ne!(
                    peer2, peer1,
                    "PRS_SOMEIP_00521 requires a new TCP connection on Ordinary E2E wrap"
                );
                s2.read_exact(&mut hdr).await.unwrap();
                let len2 = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize - 8;
                let mut body2 = vec![0u8; len2];
                s2.read_exact(&mut body2).await.unwrap();
                let mut wire2 = hdr.to_vec();
                wire2.extend_from_slice(&body2);
                let req2 = Message::decode(&wire2, usize::MAX, Default::default()).unwrap();
                assert_eq!(req2.session_id, 1);
                let reply2 = Message {
                    message_type: message_type::RESPONSE,
                    return_code: return_code::OK,
                    payload: b"tcp-wrap".to_vec().into(),
                    ..req2
                };
                s2.write_all(&reply2.encode().unwrap()).await.unwrap();
            });

            let r1 = outbound
                .call(
                    None,
                    1,
                    b"a".to_vec(),
                    Some(p_max),
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r1.payload.as_ref(), b"tcp-max");

            let r2 = outbound
                .call(
                    None,
                    1,
                    b"b".to_vec(),
                    Some(p_wrap),
                    false,
                    Duration::from_secs(2),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r2.payload.as_ref(), b"tcp-wrap");
            server.await.unwrap();
        })
        .await;
}
