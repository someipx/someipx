use super::*;

#[test]
fn stream_ids_recycle_immediately_and_datagram_ids_recycle_after_quarantine() {
    use std::sync::{Arc, Mutex};
    let clock_now = Arc::new(Mutex::new(std::time::Instant::now()));
    let clock = Arc::clone(&clock_now);
    let pool = Arc::new(someipx_runtime::ClientIdPool::with_clock(move || {
        *clock.lock().unwrap()
    }));
    let prefix = ClientIdPrefix {
        value: 0x6a22,
        bits: 15,
    };
    let tcp_q = someipx_runtime::client_id_quarantine(&Transport::Tcp, 1000);
    let tls_q = someipx_runtime::client_id_quarantine(&Transport::Tls, 1000);
    let udp_q = someipx_runtime::client_id_quarantine(&Transport::Udp, 1000);
    let dtls_q = someipx_runtime::client_id_quarantine(&Transport::Dtls, 1000);
    assert!(tcp_q.is_none() && tls_q.is_none());
    let quarantine = udp_q.expect("UDP requires quarantine");
    assert_eq!(dtls_q, Some(quarantine));
    assert!(quarantine >= someipx_runtime::limits::DATAGRAM_CLIENT_ID_QUARANTINE);

    // Stream leases are unique while live and return immediately on drop.
    let first = pool.allocate(prefix, tcp_q).unwrap();
    let second = pool.allocate(prefix, tls_q).unwrap();
    assert_ne!(first.value, second.value);
    assert!(pool.allocate(prefix, tcp_q).is_err());
    let released = first.value;
    drop(first);
    let replacement = pool.allocate(prefix, tcp_q).unwrap();
    assert_eq!(replacement.value, released);
    drop(replacement);
    drop(second);

    // Datagram leases stay quarantined during the window and become reusable once it elapses.
    let datagram = pool.allocate(prefix, udp_q).unwrap();
    let quarantined_id = datagram.value;
    drop(datagram);
    let stream = pool.allocate(prefix, tcp_q).unwrap();
    assert_ne!(stream.value, quarantined_id);
    // Just before quarantine expires, the second slot in the 15-bit prefix is still reserved.
    *clock_now.lock().unwrap() += quarantine - Duration::from_millis(1);
    assert!(
        pool.allocate(prefix, tcp_q).is_err(),
        "datagram ID must stay reserved until full quarantine expires"
    );
    // At quarantine expiry, the datagram ID becomes allocatable again.
    *clock_now.lock().unwrap() += Duration::from_millis(1);
    let reused = pool.allocate(prefix, udp_q).unwrap();
    assert_eq!(reused.value, quarantined_id);
    // Observing a future call deadline extends quarantine past deadline + margin.
    let call_deadline = *clock_now.lock().unwrap() + Duration::from_secs(30);
    reused.observe_deadline(call_deadline);
    drop(reused);
    *clock_now.lock().unwrap() += quarantine;
    assert!(
        pool.allocate(prefix, tcp_q).is_err(),
        "ID must remain quarantined until latest call deadline + margin"
    );
    *clock_now.lock().unwrap() += Duration::from_secs(30);
    let after_deadline = pool.allocate(prefix, tcp_q).unwrap();
    assert_eq!(after_deadline.value, quarantined_id);
    drop((after_deadline, stream));
}
#[tokio::test(flavor = "current_thread")]
async fn narrow_client_prefix_supports_repeated_tcp_recovery_beyond_its_capacity() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let prefix = ClientIdPrefix {
                value: 0x6a23,
                bits: 15,
            };
            let mut definition = definition(&ctx, address.port());
            definition.interface.domain = "prefix-tcp-recovery".into();
            definition.interface.methods[0].transport = Transport::Tcp;
            definition.interface.tcp_port = Some(address.port());
            definition.interface.udp_port = None;
            let domain = someipx_config::Domain {
                socket_buffers: Default::default(),
                qos: Default::default(),
                tcp_keepalive: Default::default(),
                multicast_ttl: None,
                tp_separation_time_us: 0,
                protocol: Default::default(),
                name: definition.interface.domain.clone(),
                interface: if cfg!(target_os = "macos") {
                    "lo0"
                } else {
                    "lo"
                }
                .into(),
                address: address.ip(),

                client_id_prefix: prefix,
                discovery: None,
                tp_reassembly_timeout_ms: 1000,
            };
            let route = crate::remote::Route::from_config(&someipx_config::ConsumedServiceConfig {
                static_subscription: None,
                contract: definition.interface,
                address: Some(address.ip()),
            })
            .unwrap();
            let outbound = Outbound::new(ctx.clone(), route, &domain, None);
            let server = tokio::task::spawn_local(async move {
                let mut clients = std::collections::BTreeSet::new();
                for _ in 0..8 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut header = [0; 16];
                    stream.read_exact(&mut header).await.unwrap();
                    let mut body =
                        vec![0; u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize - 8];
                    stream.read_exact(&mut body).await.unwrap();
                    let client = u16::from_be_bytes(header[8..10].try_into().unwrap());
                    assert_eq!(client >> 1, prefix.value);
                    clients.insert(client);
                    header[14] = message_type::RESPONSE;
                    stream.write_all(&header).await.unwrap();
                    stream.write_all(&body).await.unwrap();
                    stream.shutdown().await.unwrap();
                }
                assert!(clients.len() <= 2);
            });
            let monitor = ctx.connections();
            for _ in 0..8 {
                assert_eq!(
                    outbound
                        .call(
                            None,
                            1,
                            b"repeat".to_vec(),
                            None,
                            false,
                            Duration::from_secs(1)
                        )
                        .await
                        .unwrap()
                        .unwrap()
                        .payload
                        .as_ref(),
                    b"repeat"
                );
                tokio::time::timeout(Duration::from_secs(1), async {
                    loop {
                        if monitor.snapshot()["health"]["affected"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|f| f["domain"] == domain.name)
                        {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            }
            drop(outbound);
            server.await.unwrap();
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn notification_retry_preserves_fault_until_explicit_release_without_erasing_method_fault() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut def = definition(&ctx, peer.local_addr().unwrap().port());
            def.interface.domain = "notification-fault-lifetime".into();
            def.interface.service_id = 60000;
            def.interface.events.push(
                serde_json::from_value(
                    serde_json::json!({"id":32769,"transport":"udp","groups":[1]}),
                )
                .unwrap(),
            );
            let domain = someipx_config::Domain {
                socket_buffers: Default::default(),
                qos: Default::default(),
                tcp_keepalive: Default::default(),
                multicast_ttl: None,
                tp_separation_time_us: 0,
                protocol: Default::default(),
                name: def.interface.domain.clone(),
                interface: if cfg!(target_os = "macos") {
                    "lo0"
                } else {
                    "lo"
                }
                .into(),
                address: def.local.ip(),

                client_id_prefix: Default::default(),
                discovery: None,
                tp_reassembly_timeout_ms: def.tp_timeout_ms,
            };
            let service = someipx_ipc::ServiceKey {
                domain: domain.name.clone(),
                service_id: 60000,
                instance_id: 1,
                major: 1,
            };
            let route = crate::remote::Route::from_config(&someipx_config::ConsumedServiceConfig {
                static_subscription: None,
                contract: def.interface.clone(),
                address: Some(peer.local_addr().unwrap().ip()),
            })
            .unwrap();
            let monitor = ctx.connections();
            let baseline = monitor.snapshot()["metrics"]["abandoned_recoveries"]
                .as_u64()
                .unwrap();
            for attempt in 0..2 {
                let notifications = Notifications::connect(
                    ctx.clone(),
                    &domain,
                    &route,
                    None,
                    Transport::Udp,
                    Rc::new(tokio::sync::Notify::new()),
                )
                .unwrap();
                let diagnostic = monitor.register(someipx_runtime::connections::Identity {
                    domain: domain.name.clone(),
                    services: vec![service.clone()],
                    role: "outbound",
                    transport: "udp",
                    local: Some(def.local),
                    peer: Some(def.target),
                    recoverable: true,
                });
                if attempt == 0 {
                    diagnostic.failed(io::ErrorKind::TimedOut);
                }
                *notifications.association.shared.diagnostic.borrow_mut() =
                    Some(diagnostic.clone());
                // This is the internal failed-receiver replacement, not an
                // application release. No network task is polled in this part.
                drop(notifications);
                drop(diagnostic);
                let view = monitor.snapshot();
                assert!(
                    view["health"]["affected"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|f| f["domain"] == domain.name)
                );
                assert_eq!(view["metrics"]["abandoned_recoveries"], baseline);
            }
            release_notifications(&ctx, &service, &Transport::Udp);
            assert!(
                !monitor.snapshot()["health"]["affected"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["domain"] == domain.name)
            );
            assert_eq!(
                monitor.snapshot()["metrics"]["abandoned_recoveries"],
                baseline + 1
            );
            let server = tokio::task::spawn_local(async move {
                let mut bytes = [0; 128];
                let (n, source) = peer.recv_from(&mut bytes).await.unwrap();
                bytes[14] = message_type::RESPONSE;
                peer.send_to(&bytes[..n], source).await.unwrap();
                peer
            });
            let outbound = Outbound::new(ctx.clone(), route.clone(), &domain, None);
            outbound
                .call(
                    None,
                    1,
                    b"rpc".to_vec(),
                    None,
                    false,
                    Duration::from_secs(1),
                )
                .await
                .unwrap();
            let _peer = server.await.unwrap();
            let diagnostic = outbound.inner.actors.borrow()[&Transport::Udp]
                .shared
                .diagnostic
                .borrow()
                .as_ref()
                .unwrap()
                .clone();
            diagnostic.failed(io::ErrorKind::ConnectionReset);
            let notifications = Notifications::connect(
                ctx.clone(),
                &domain,
                &route,
                None,
                Transport::Udp,
                Rc::new(tokio::sync::Notify::new()),
            )
            .unwrap();
            drop(notifications);
            release_notifications(&ctx, &service, &Transport::Udp);
            assert!(
                monitor.snapshot()["health"]["affected"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["domain"] == domain.name)
            );
            assert_eq!(
                monitor.snapshot()["metrics"]["abandoned_recoveries"],
                baseline + 1,
                "method user still needs recovery"
            );
            drop(outbound);
            assert!(
                !monitor.snapshot()["health"]["affected"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["domain"] == domain.name)
            );
            assert_eq!(
                monitor.snapshot()["metrics"]["abandoned_recoveries"],
                baseline + 2
            );
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn fixed_udp_ids_survive_wrap_and_owner_recreation_without_late_results() {
    tokio::task::LocalSet::new().run_until(async {
        let ctx = test_ctx();
        let peer=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local=std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let text=format!("schema_version=1\n[[domains]]\nname='fixed'\ninterface='{}'\naddress='127.0.0.1'\n[[remote_services]]\naddress='127.0.0.1'\ndomain='fixed'\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port={}\ngroups=[1]\nstatic_subscription={{groups=[1],local_endpoint='{}'}}\n[[remote_services.methods]]\nid=1\ntransport='udp'\n[[remote_services.events]]\nid=32769\ntransport='udp'\ngroups=[1]\n",if cfg!(target_os="macos") {"lo0"} else {"lo"},peer.local_addr().unwrap().port(),local);
        let document=someipx_config::ConfigDocument::parse("fixed",&text).unwrap();
        let mut store=someipx_config::ConfigStore::new(); store.attach("fixed",vec![document.clone()]).unwrap();
        ctx.endpoints().prepare(store.effective()).unwrap();
        let domain=&document.domains[0]; let route=crate::remote::Route::from_config(&document.remote_services[0]).unwrap();
        let outbound=Outbound::new(ctx.clone(),route.clone(),domain, None);
        let def=Definition { ctx: ctx.clone(), socket_buffers: domain.socket_buffers, socket_qos: domain.qos.udp(), tcp_keepalive: domain.tcp_keepalive, multicast_ttl: domain.multicast_ttl, network_interface:domain.interface.clone(), network_handle:ctx.host().handle(domain).unwrap(), client_id_prefix:domain.client_id_prefix, interface:route.interface.clone(),target:peer.local_addr().unwrap(),local,tp_timeout_ms:domain.tp_reassembly_timeout_ms,receive_return_code:crate::host::receive_return_code(domain),budget:1416,security:None,transport:Transport::Udp };
        let association=new_association(def,65535).unwrap();
        association.shared.members.write().push(Arc::downgrade(&outbound.inner.service));
        ctx.outbound().associations.borrow_mut().push(Rc::downgrade(&association));
        outbound.inner.actors.borrow_mut().insert(Transport::Udp,association.clone());
        drop(association);
        let (trigger,release)=oneshot::channel();
        let server=tokio::task::spawn_local(async move {
            let mut bytes=[0;512]; let mut clients=Vec::new(); let mut release=Some(release);
            for index in 0..3 {
                let (n,source)=peer.recv_from(&mut bytes).await.unwrap(); assert_eq!(source,local);
                let request=Message::decode(&bytes[..n],512, Default::default()).unwrap();
                assert_eq!(request.session_id,if index==0 {65535} else {1});
                if index>0 { assert!(!clients.contains(&request.client_id)); }
                let response=Message {message_type:message_type::RESPONSE,..request.clone()};
                if index>0 {
                    let stale=Message {client_id:clients[0],session_id:1,payload:b"stale".to_vec().into(),..response.clone()};
                    peer.send_to(&[stale.encode().unwrap(),response.encode().unwrap()].concat(),source).await.unwrap();
                } else { peer.send_to(&response.encode().unwrap(),source).await.unwrap(); }
                clients.push(request.client_id);
                if index==1 {
                    release.take().unwrap().await.unwrap();
                    let notification=Message {method_id:32769,client_id:0,session_id:1,message_type:message_type::NOTIFICATION,payload:vec![43].into(),..request};
                    peer.send_to(&notification.encode().unwrap(),source).await.unwrap();
                }
            }
        });
        let call=|outbound:Outbound,value:&'static [u8]|async move {assert_eq!(outbound.call(None,1,value.to_vec(),None,false,Duration::from_secs(1)).await.unwrap().unwrap().payload.as_ref(),value);};
        call(outbound.clone(),b"old").await;
        let wake=Rc::new(tokio::sync::Notify::new());
        let notifications=Notifications::connect(ctx.clone(),domain,&route,None,Transport::Udp,wake.clone()).unwrap();
        assert_eq!(notifications.local_addr().unwrap(),local);
        let previous=notifications.readiness();
        call(outbound.clone(),b"wrap").await;
        assert!(previous.local_addr().is_none());
        assert_eq!(notifications.local_addr().unwrap_err().kind(),io::ErrorKind::ConnectionAborted);
        drop(notifications);
        let mut notifications=Notifications::connect(ctx.clone(),domain,&route,None,Transport::Udp,wake).unwrap();
        assert_eq!(notifications.local_addr().unwrap(),local);
        trigger.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1),async {loop {match notifications.try_recv() {Ok((m,_))=>{assert_eq!(m.payload.as_ref(),[43]);break;},Err(e) if e.kind()==io::ErrorKind::WouldBlock=>tokio::task::yield_now().await,Err(e)=>panic!("{e}")}}}).await.unwrap();
        drop(notifications); drop(outbound); tokio::task::yield_now().await;
        let replacement=Outbound::new(ctx.clone(),route,domain, None);
        call(replacement.clone(),b"recreated").await;
        drop(replacement); server.await.unwrap(); tokio::task::yield_now().await;
        ctx.endpoints().prepare(&someipx_config::EffectiveConfig::default()).unwrap();
    }).await;
}
#[tokio::test(flavor = "current_thread")]
async fn tls_services_share_current_context_but_reloaded_ca_requires_a_new_connection() {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{
            X509, X509NameBuilder,
            extension::{BasicConstraints, SubjectAlternativeName},
        },
    };
    fn identity(name: &str) -> (Vec<u8>, Vec<u8>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.append_extension(
            SubjectAlternativeName::new()
                .dns("localhost")
                .build(&cert.x509v3_context(None, None))
                .unwrap(),
        )
        .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        (
            cert.build().to_pem().unwrap(),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
    }
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    tokio::task::LocalSet::new()
        .run_until(async {
            let ctx = test_ctx();
            let path = std::env::temp_dir().join(format!(
                "someipx-context-socket-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir(&path).unwrap();
            let directory = Directory(path);
            let (first_cert, first_key) = identity("first-ca");
            let (second_cert, second_key) = identity("second-ca");
            let trust = directory.0.join("trust.pem");
            std::fs::write(&trust, &first_cert).unwrap();
            let profile: SecurityProfile = serde_json::from_value(
                serde_json::json!({"name":"reload","trust_file":trust,"server_name":"localhost"}),
            )
            .unwrap();
            let mut config = someipx_config::EffectiveConfig::default();
            config
                .security_profiles
                .insert(profile.name.clone(), profile.clone());
            ctx.endpoints().prepare(&config).unwrap();
            let first = ctx.endpoints().security_profile(&profile).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let next_trust = second_cert.clone();
            let accepted = Rc::new(Cell::new(0));
            let accepted_by_server = accepted.clone();
            let server = tokio::task::spawn_local(async move {
                let mut connections = JoinSet::new();
                for (certificate, key) in [(first_cert, first_key), (second_cert, second_key)] {
                    let (stream, _) = listener.accept().await.unwrap();
                    accepted_by_server.set(accepted_by_server.get() + 1);
                    let identity = someipx_platform::security_material::IdentityMaterial::from_pem(
                        &certificate,
                        &key,
                    )
                    .unwrap();
                    let acceptor =
                        someipx_platform::security_material::tls_acceptor(&identity, None).unwrap();
                    connections.spawn_local(async move {
                        let tls = someipx_platform::async_security::tls_accept(
                            &acceptor,
                            stream,
                            Default::default(),
                            Duration::from_secs(2),
                        )
                        .await
                        .unwrap();
                        let (mut tls_read, mut tls_write) =
                            someipx_platform::async_security::split_tls(tls, ());
                        loop {
                            let mut header = [0; 16];
                            if tls_read.read_exact(&mut header).await.is_err() {
                                break;
                            }
                            let mut body = vec![
                                0;
                                u32::from_be_bytes(header[4..8].try_into().unwrap())
                                    as usize
                                    - 8
                            ];
                            tls_read.read_exact(&mut body).await.unwrap();
                            let notice = Message {
                                service_id: 4660,
                                method_id: 32769,
                                client_id: 0,
                                session_id: 1,
                                interface_version: 1,
                                message_type: message_type::NOTIFICATION,
                                return_code: 0,
                                payload: b"notice".to_vec().into(),
                            }
                            .encode()
                            .unwrap();
                            header[14] = message_type::RESPONSE;
                            tls_write
                                .write_all(&[notice, header.to_vec(), body].concat())
                                .await
                                .unwrap();
                        }
                    });
                }
                while let Some(result) = connections.join_next().await {
                    result.unwrap();
                }
            });
            let mut definition = definition(&ctx, target.port());
            definition.interface.udp_port = None;
            definition.interface.tcp_port = Some(target.port());
            definition.interface.methods[0].transport = Transport::Tls;
            definition.interface.events.push(
                serde_json::from_value(
                    serde_json::json!({"id":32769,"transport":"tls","groups":[1]}),
                )
                .unwrap(),
            );
            let domain = someipx_config::Domain {
                socket_buffers: Default::default(),
                qos: Default::default(),
                tcp_keepalive: Default::default(),
                multicast_ttl: None,
                tp_separation_time_us: 0,
                protocol: Default::default(),
                name: "d".into(),
                interface: definition.network_interface.clone(),
                address: target.ip(),
                client_id_prefix: Default::default(),
                discovery: None,
                tp_reassembly_timeout_ms: 1000,
            };
            let network_generation = ctx.host().generation(&domain);
            let route = crate::remote::Route::from_config(&someipx_config::ConsumedServiceConfig {
                static_subscription: None,
                contract: definition.interface,
                address: Some(target.ip()),
            })
            .unwrap();
            let mut sibling_route = route.clone();
            sibling_route.interface.service_id = 4661;
            let a = Outbound::new(ctx.clone(), route.clone(), &domain, Some(first.clone()));
            let b = Outbound::new(
                ctx.clone(),
                sibling_route.clone(),
                &domain,
                Some(first.clone()),
            );
            let mut notifications = Notifications::connect(
                ctx.clone(),
                &domain,
                &route,
                Some(profile.clone()),
                Transport::Tls,
                Rc::new(tokio::sync::Notify::new()),
            )
            .unwrap();
            async fn call(client: &Outbound, value: &[u8]) {
                assert_eq!(
                    client
                        .call(None, 1, value.to_vec(), None, false, Duration::from_secs(2))
                        .await
                        .unwrap()
                        .unwrap()
                        .payload
                        .as_ref(),
                    value
                );
            }
            async fn notice(receiver: &mut Notifications) {
                tokio::time::timeout(Duration::from_secs(1), async {
                    loop {
                        match receiver.try_recv() {
                            Ok((message, _)) => {
                                assert_eq!(message.payload.as_ref(), b"notice");
                                break;
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                tokio::task::yield_now().await
                            }
                            Err(error) => panic!("{error}"),
                        }
                    }
                })
                .await
                .unwrap();
            }
            call(&a, b"first").await;
            notice(&mut notifications).await;
            call(&b, b"sibling").await;
            notice(&mut notifications).await;
            assert_eq!(accepted.get(), 1);
            drop(a);
            call(&b, b"still shared").await;
            notice(&mut notifications).await;
            assert_eq!(
                accepted.get(),
                1,
                "releasing another Service must keep the shared valid connection"
            );
            let replacement = Outbound::new(
                ctx.clone(),
                route.clone(),
                &domain,
                Some(ctx.endpoints().security_profile(&profile).unwrap()),
            );
            call(&replacement, b"same cached context").await;
            notice(&mut notifications).await;
            assert_eq!(accepted.get(), 1);
            ctx.endpoints()
                .prepare(&someipx_config::EffectiveConfig::default())
                .unwrap();
            std::fs::write(&trust, &next_trust).unwrap();
            ctx.endpoints().prepare(&config).unwrap();
            let fresh = ctx.endpoints().security_profile(&profile).unwrap();
            assert_eq!(fresh.definition, first.definition);
            assert_ne!(fresh.context_generation, first.context_generation);
            assert_eq!(
                ctx.host().generation(&domain),
                network_generation,
                "only the loaded trust changed, not the route or network"
            );
            let current = Outbound::new(ctx.clone(), route, &domain, Some(fresh.clone()));
            call(&current, b"new ca").await;
            assert_eq!(
                accepted.get(),
                2,
                "equal profile paths must not reuse the previous TLS context or connection"
            );
            assert_eq!(
                b.call(
                    None,
                    1,
                    b"stale".to_vec(),
                    None,
                    false,
                    Duration::from_secs(1)
                )
                .await
                .unwrap_err()
                .kind(),
                io::ErrorKind::NotConnected
            );
            let sibling = Outbound::new(ctx.clone(), sibling_route, &domain, Some(fresh));
            call(&sibling, b"new shared context").await;
            assert_eq!(accepted.get(), 2);
            drop(current);
            call(&sibling, b"remaining new owner").await;
            drop(sibling);
            drop(replacement);
            drop(b);
            drop(notifications);
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
            ctx.endpoints()
                .prepare(&someipx_config::EffectiveConfig::default())
                .unwrap();
        })
        .await;
}
#[tokio::test(flavor = "current_thread")]
async fn a_response_from_a_prior_network_cannot_complete_its_pending_call() {
    tokio::task::LocalSet::new().run_until(async {
        let ctx = test_ctx();
        let observed = ctx.host().sample_interfaces().unwrap();
        let peer=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outbound=client(&ctx, definition(&ctx, peer.local_addr().unwrap().port()),1);
        let call=outbound.call(None,1,b"old".to_vec(),None,false,Duration::from_secs(1));tokio::pin!(call);
        let mut bytes=[0;4096];
        let (n,local)=tokio::select!{result=&mut call=>panic!("completed before response: {result:?}"),packet=peer.recv_from(&mut bytes)=>packet.unwrap()};
        let request=Message::decode(&bytes[..n],4096, Default::default()).unwrap();
        let mut down=observed.interfaces.clone();
        for interface in &mut down{if interface.address==local.ip(){interface.up=false;}}
        ctx.host().observe_for_test(down);ctx.host().observe_for_test(observed.interfaces.clone());
        peer.send_to(&Message{message_type:message_type::RESPONSE,..request}.encode().unwrap(),local).await.unwrap();
        let error=tokio::time::timeout(Duration::from_secs(1),&mut call).await.unwrap().unwrap_err();
        assert_eq!(error.kind(),io::ErrorKind::ConnectionAborted,"a correctly correlated old response still belongs to the retired network");
        assert_eq!(outbound.call(None,1,b"not resent".to_vec(),None,false,Duration::from_secs(1)).await.unwrap_err().kind(),io::ErrorKind::NotConnected);
        assert!(tokio::time::timeout(Duration::from_millis(20),peer.recv_from(&mut bytes)).await.is_err());
    }).await;
}
#[tokio::test(flavor = "current_thread")]
async fn a_new_network_generation_cannot_acquire_a_still_live_old_association() {
    tokio::task::LocalSet::new().run_until(async {
        let ctx = test_ctx();
        let observed=ctx.host().sample_interfaces().unwrap();
        let socket=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target=socket.local_addr().unwrap();let mut definition=definition(&ctx, target.port());
        definition.interface.events.push(serde_json::from_value(serde_json::json!({"id":32769,"transport":"udp","groups":[1]})).unwrap());
        let domain=someipx_config::Domain{socket_buffers: Default::default(), qos: Default::default(), tcp_keepalive: Default::default(), multicast_ttl: None, tp_separation_time_us: 0, protocol:Default::default(),name:"d".into(),interface:definition.network_interface.clone(),address:target.ip(),client_id_prefix:Default::default(),discovery:None,tp_reassembly_timeout_ms:40};
        let route=crate::remote::Route::from_config(&someipx_config::ConsumedServiceConfig{static_subscription: None, contract:definition.interface,address: Some(target.ip())}).unwrap();
        let old=Outbound::new(ctx.clone(),route.clone(),&domain, None);
        let old_notifications=Notifications::connect(ctx.clone(),&domain,&route,None,Transport::Udp,Rc::new(tokio::sync::Notify::new())).unwrap();
        let ready=|notifications:Notifications|async move {
            let local=tokio::time::timeout(Duration::from_secs(1),async{loop{match notifications.local_addr(){Ok(local)=>break local,Err(error) if error.kind()==io::ErrorKind::WouldBlock=>tokio::task::yield_now().await,Err(error)=>panic!("{error}")}}}).await.unwrap();(notifications,local)
        };
        let (old_notifications,old_local)=ready(old_notifications).await;
        async fn transaction(outbound:&Outbound,socket:&tokio::net::UdpSocket)->SocketAddr{
            let call=outbound.call(None,1,b"echo".to_vec(),None,false,Duration::from_secs(1));
            let server=async{let mut bytes=[0;4096];let(n,peer)=socket.recv_from(&mut bytes).await.unwrap();let message=Message::decode(&bytes[..n],4096, Default::default()).unwrap();socket.send_to(&Message{message_type:message_type::RESPONSE,..message}.encode().unwrap(),peer).await.unwrap();peer};
            let(result,peer)=tokio::join!(call,server);assert_eq!(result.unwrap().unwrap().payload.as_ref(),b"echo");peer
        }
        assert_eq!(transaction(&old,&socket).await,old_local);
        let mut down=observed.interfaces.clone();for interface in &mut down{if interface.interface==domain.interface&&interface.address==domain.address{interface.up=false;}}
        ctx.host().observe_for_test(down);ctx.host().observe_for_test(observed.interfaces.clone());
        let fresh=Outbound::new(ctx.clone(),route.clone(),&domain, None);
        let fresh_notifications=Notifications::connect(ctx.clone(),&domain,&route,None,Transport::Udp,Rc::new(tokio::sync::Notify::new())).unwrap();
        let(mut fresh_notifications,fresh_local)=ready(fresh_notifications).await;
        assert_ne!(fresh_local,old_local,"old owners are still alive, but may not donate their previous-generation descriptor");
        assert_eq!(transaction(&fresh,&socket).await,fresh_local);
        let notification=|value|Message{service_id:4660,method_id:32769,client_id:0,session_id:1,interface_version:1,message_type:message_type::NOTIFICATION,return_code:0,payload:vec![value].into()}.encode().unwrap();
        socket.send_to(&notification(1),old_local).await.unwrap();socket.send_to(&notification(2),fresh_local).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1),async{loop{match fresh_notifications.try_recv(){Ok((message,_))=>{assert_eq!(message.payload.as_ref(),[2]);break;},Err(error) if error.kind()==io::ErrorKind::WouldBlock=>tokio::task::yield_now().await,Err(error)=>panic!("{error}")}}}).await.unwrap();
        drop(old_notifications);drop(old);assert_eq!(transaction(&fresh,&socket).await,fresh_local);
        drop(fresh_notifications);drop(fresh);
    }).await;
}
#[tokio::test(flavor = "current_thread")]
async fn one_physical_reader_serves_methods_and_notifications_in_both_orders_and_services() {
    tokio::task::LocalSet::new().run_until(async {
        let ctx = test_ctx();
        for tcp in [false, true] {
            for method_first in [false, true] {
                let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = if tcp { listener.local_addr().unwrap() } else { udp.local_addr().unwrap() };
                let mut def = definition(&ctx, address.port());
                def.interface.events.push(serde_json::from_value(serde_json::json!({"id":32769,"transport":if tcp {"tcp"} else {"udp"},"groups":[1]})).unwrap());
                if tcp { def.interface.tcp_port = Some(address.port()); def.interface.udp_port = None; def.interface.methods[0].transport = Transport::Tcp; }
                let domain = someipx_config::Domain { socket_buffers: Default::default(), qos: Default::default(), tcp_keepalive: Default::default(), multicast_ttl: None, tp_separation_time_us: 0, protocol: Default::default(), name:"d".into(), interface:if cfg!(target_os="macos") {"lo0"} else {"lo"}.into(), address:address.ip(),  client_id_prefix:Default::default(), discovery:None, tp_reassembly_timeout_ms:40 };
                let route = crate::remote::Route::from_config(&someipx_config::ConsumedServiceConfig { static_subscription: None, contract:def.interface.clone(), address: Some(address.ip()) }).unwrap();
                let transport = if tcp { Transport::Tcp } else { Transport::Udp };
                let outbound = Outbound::new(ctx.clone(), route.clone(), &domain, None);
                let (trigger, release) = oneshot::channel();
                let server = tokio::task::spawn_local(async move {
                    let mut stream = if tcp { Some(listener.accept().await.unwrap().0) } else { None };
                    let notification = |value| Message { service_id:4660, method_id:32769, client_id:0, session_id:1, interface_version:1, message_type:message_type::NOTIFICATION, return_code:0, payload:vec![value].into() }.encode().unwrap();
                    let mut sources = std::collections::BTreeSet::new();
                    for _ in 0..(3 + usize::from(method_first)) {
                        let (request, peer) = if let Some(socket) = &mut stream {
                            let mut header = [0;16]; socket.read_exact(&mut header).await.unwrap();
                            let mut body = vec![0;u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize - 8]; socket.read_exact(&mut body).await.unwrap();
                            (Message::decode(&[header.as_slice(),body.as_slice()].concat(),4096, Default::default()).unwrap(),socket.peer_addr().unwrap())
                        } else { let mut bytes=[0;4096]; let (n,peer)=udp.recv_from(&mut bytes).await.unwrap(); (Message::decode(&bytes[..n],4096, Default::default()).unwrap(),peer) };
                        sources.insert(peer);
                        let response = Message { message_type:message_type::RESPONSE, ..request }.encode().unwrap();
                        let both = [notification(42),response].concat();
                        if let Some(socket) = &mut stream { socket.write_all(&both).await.unwrap(); } else { udp.send_to(&both,peer).await.unwrap(); }
                    }
                    assert_eq!(sources.len(),1,"different services and event leases share the client's actual source endpoint");
                    release.await.unwrap();
                    if let Some(socket) = &mut stream { socket.write_all(&notification(43)).await.unwrap(); let mut byte=[0]; assert_eq!(tokio::time::timeout(Duration::from_secs(1), socket.read(&mut byte)).await.unwrap().unwrap(),0); }
                    else { udp.send_to(&notification(43),*sources.first().unwrap()).await.unwrap(); }
                });
                let call = |outbound:Outbound| async move { assert_eq!(outbound.call(None,1,b"shared".to_vec(),None,false,Duration::from_secs(1)).await.unwrap().unwrap().payload.as_ref(),b"shared"); };
                if method_first { call(outbound.clone()).await; }
                let wake=Rc::new(tokio::sync::Notify::new());
                let mut notifications=Notifications::connect(ctx.clone(),&domain,&route,None,transport.clone(),wake.clone()).unwrap();
                let wait_ready = |notifications:&Notifications| notifications.local_addr();
                let local=tokio::time::timeout(Duration::from_secs(1), async { loop { if let Ok(local)=wait_ready(&notifications) {break local;} tokio::task::yield_now().await; } }).await.unwrap();
                call(outbound.clone()).await;
                let receive = |mut notifications:Notifications, expected| async move { tokio::time::timeout(Duration::from_secs(1),async { loop { match notifications.try_recv() { Ok((message,_))=>{ assert_eq!(message.payload.as_ref(),[expected]); break; }, Err(e) if e.kind()==io::ErrorKind::WouldBlock=>tokio::task::yield_now().await, Err(e)=>panic!("notification failed: {e}") } } }).await.unwrap(); notifications };
                notifications=receive(notifications,42).await;
                let mut other=route.clone(); other.interface.service_id=4661;
                let other=Outbound::new(ctx.clone(), other,&domain, None);
                call(other.clone()).await;
                notifications=receive(notifications,42).await;
                drop(other);
                drop(notifications);
                call(outbound.clone()).await; // Removing events cannot close the method user's link.
                let mut notifications=Notifications::connect(ctx.clone(),&domain,&route,None,transport,wake).unwrap();
                assert_eq!(notifications.local_addr().unwrap(),local);
                let readiness=notifications.readiness();
                drop(outbound); // Removing methods cannot close the event user's link.
                trigger.send(()).unwrap();
                notifications=receive(notifications,43).await;
                drop(notifications);
                assert!(readiness.local_addr().is_none(),"last lease synchronously revokes readiness");
                server.await.unwrap();
                if !tcp { tokio::time::timeout(Duration::from_secs(1),async { loop { if std::net::UdpSocket::bind(local).is_ok() {break;} tokio::task::yield_now().await; } }).await.unwrap(); }
            }
        }
    }).await;
}
