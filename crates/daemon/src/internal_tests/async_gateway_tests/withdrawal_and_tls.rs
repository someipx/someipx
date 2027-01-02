use super::*;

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
