use super::*;
use std::{pin::Pin, task::Context};
fn test_ctx() -> Rc<WorkerContext> {
    let ctx = WorkerContext::for_test(std::sync::Arc::new(someipx_runtime::Runtime::new(1)));
    ctx.host().sample_interfaces().unwrap();
    ctx
}
fn definition(ctx: &Rc<WorkerContext>, port: u16) -> Definition {
    let text = format!(
        "schema_version=1\n[[domains]]\nname='d'\ninterface='test'\naddress='127.0.0.1'\n[[services]]\nudp_port={port}\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\n[[services.methods]]\nid=1\ntransport='udp'\n"
    );
    let doc = someipx_config::ConfigDocument::parse("test", &text).unwrap();
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    Definition {
        ctx: ctx.clone(),
        socket_buffers: doc.domains[0].socket_buffers,
        socket_qos: doc.domains[0].qos.udp(),
        tcp_keepalive: doc.domains[0].tcp_keepalive,
        multicast_ttl: doc.domains[0].multicast_ttl,
        network_interface: iface.into(),
        network_generation: ctx
            .host()
            .network_generation(iface, "127.0.0.1".parse().unwrap())
            .unwrap(),
        network_address: "127.0.0.1".parse().unwrap(),
        client_id_prefix: Default::default(),
        interface: doc.services[0].contract.clone(),
        target: SocketAddr::from(([127, 0, 0, 1], port)),
        local: "127.0.0.1:0".parse().unwrap(),
        tp_timeout_ms: doc.domains[0].tp_reassembly_timeout_ms,
        receive_return_code: crate::host::receive_return_code(&doc.domains[0]),
        budget: someipx_config::UDP_DATAGRAM_BUDGET,
        security: None,
        transport: Transport::Udp,
    }
}
fn client(ctx: &Rc<WorkerContext>, definition: Definition, next: u32) -> Outbound {
    let outbound = Outbound::new(
        ctx.clone(),
        crate::remote::Route::from_config(&someipx_config::ConsumedServiceConfig {
            static_subscription: None,
            contract: definition.interface.clone(),
            address: Some(definition.target.ip()),
        })
        .unwrap(),
        &someipx_config::Domain {
            socket_buffers: definition.socket_buffers,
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
            tp_reassembly_timeout_ms: definition.tp_timeout_ms,
        },
        None,
    );
    let association = new_association(definition, next).unwrap();
    association
        .shared
        .members
        .write()
        .push(Arc::downgrade(&outbound.inner.service));
    outbound
        .inner
        .actors
        .borrow_mut()
        .insert(Transport::Udp, association);
    outbound
}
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
        let def=Definition { ctx: ctx.clone(), socket_buffers: domain.socket_buffers, socket_qos: domain.qos.udp(), tcp_keepalive: domain.tcp_keepalive, multicast_ttl: domain.multicast_ttl, network_interface:domain.interface.clone(), network_generation:ctx.host().generation(domain).unwrap(), network_address:domain.address, client_id_prefix:domain.client_id_prefix, interface:route.interface.clone(),target:peer.local_addr().unwrap(),local,tp_timeout_ms:domain.tp_reassembly_timeout_ms,receive_return_code:crate::host::receive_return_code(domain),budget:1416,security:None,transport:Transport::Udp };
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
                        someipx_platform::security::tls_acceptor(&identity, None).unwrap();
                    connections.spawn_local(async move {
                        let mut tls = someipx_platform::async_security::tls_accept(
                            &acceptor,
                            stream,
                            Default::default(),
                            Duration::from_secs(2),
                        )
                        .await
                        .unwrap();
                        loop {
                            let mut header = [0; 16];
                            if tls.read_exact(&mut header).await.is_err() {
                                break;
                            }
                            let mut body = vec![
                                0;
                                u32::from_be_bytes(header[4..8].try_into().unwrap())
                                    as usize
                                    - 8
                            ];
                            tls.read_exact(&mut body).await.unwrap();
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
                            tls.write_all(&[notice, header.to_vec(), body].concat())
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
        let mut connection=datagram(socket.into_std().unwrap(),1416,members,40,Default::default(),diagnostic,#[cfg(unix)] None).await.unwrap();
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
                    && interface.address == definition.network_address)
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

fn ordinary_prefix(client_id: u16, session_id: u16, msg_type: u8) -> [u8; 8] {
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
            let mut connection = datagram(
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
            let mut connection = datagram(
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
        let d = definition(&ctx, port);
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

#[cfg(unix)]
struct OffloadTestHarness {
    ctx: Rc<WorkerContext>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    pool: Option<crate::execution::WorkerPool>,
    configuration: Option<crate::Configuration>,
    config_worker: Option<crate::ConfigWorker>,
}

#[cfg(unix)]
impl OffloadTestHarness {
    fn start(workers: usize) -> Self {
        let runtime = std::sync::Arc::new(someipx_runtime::Runtime::with_shards(1, workers));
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
        Self {
            ctx,
            stop_tx,
            pool: Some(pool),
            configuration: Some(configuration),
            config_worker: Some(config_worker),
        }
    }

    fn outbound_for(&self, service_id: u16, port: u16, tp_separation_m1_us: u32) -> Outbound {
        let iface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let text = format!(
            r#"
schema_version = 1
[[domains]]
name = "d"
interface = "{iface}"
address = "127.0.0.1"
[[remote_services]]
domain = "d"
service_id = {service_id}
instance_id = 1
major = 1
address = "127.0.0.1"
udp_port = {port}
[[remote_services.methods]]
id = 1
transport = "udp"
tp_separation_time_us = {tp_separation_m1_us}
[[remote_services.methods]]
id = 2
transport = "udp"
fire_and_forget = true
tp_separation_time_us = {tp_separation_m1_us}
[[remote_services.methods]]
id = 3
transport = "udp"
fire_and_forget = true
tp_separation_time_us = 0
"#
        );
        let doc = someipx_config::ConfigDocument::parse("offload-test", &text).unwrap();
        let domain = &doc.domains[0];
        let route = crate::remote::Route::from_config(&doc.remote_services[0]).unwrap();
        Outbound::new(self.ctx.clone(), route, domain, None)
    }

    fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(pool) = self.pool.take() {
            pool.join().unwrap();
        }
        drop(self.configuration.take());
        if let Some(worker) = self.config_worker.take() {
            worker.join().unwrap();
        }
    }
}

#[cfg(unix)]
fn udp_handle_of(outbound: &Outbound) -> UdpSocketHandle {
    outbound.inner.actors.borrow()[&Transport::Udp]
        .shared
        .last_udp
        .borrow()
        .clone()
        .expect("UDP handle recorded after connect")
}

#[cfg(unix)]
fn spawn_udp_echo_thread(
    socket: std::net::UdpSocket,
) -> (
    Arc<std::sync::atomic::AtomicBool>,
    Arc<std::sync::atomic::AtomicUsize>,
    std::thread::JoinHandle<()>,
) {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let count_bg = Arc::clone(&count);
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = socket.recv_from(&mut buf)
                && n >= 16
            {
                count_bg.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if buf[14] == message_type::REQUEST {
                    buf[14] = message_type::RESPONSE;
                    buf[15] = return_code::OK;
                    let _ = socket.send_to(&buf[..n], from);
                }
            }
        }
    });
    (stop, count, handle)
}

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
            let wrap_def = definition(&harness.ctx, wrap_port);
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
                    datagram_receive_loop(
                        &rx_socket,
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
