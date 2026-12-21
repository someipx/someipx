use super::*;
use std::io::{Read, Write};
#[test]
fn large_payloads_and_retained_response_exhaustion_recover_without_losing_terminals() {
    let _serial = APPLICATION_TEST_LOCK.lock().unwrap();
    let daemon = daemon_mode(false);
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    let config = include_str!("../../../../examples/sdk-example.toml")
        .replace("30401", &udp.local_addr().unwrap().port().to_string())
        .replace("[[services]]", &format!("[[services]]\ntcp_port={port}"))
        .replace("id = 1\ntransport = \"udp\"", "id = 1\ntransport = \"tcp\"")
        .replace(
            "lo0",
            if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            },
        );
    drop(udp);
    drop(tcp);
    let provider = Application::connect_blocking(
        &daemon.path,
        "large-provider",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    // A second provider owning method 4 makes the service collaborative so
    // method 1 exercises the centralized daemon data_budget without switches.
    let collab_holder = Application::connect_blocking(
        &daemon.path,
        "large-collab-holder",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &daemon.path,
        "large-consumer",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();
    let service = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let large: Payload = (0..5 * 1024 * 1024)
        .map(|n| (n % 251) as u8)
        .collect::<Vec<_>>()
        .into();
    let reply = large.clone();
    provider
        .register_request_handler(service, 1, move |request| {
            let mut response = request.defer().unwrap();
            if request.payload.as_slice() == b"exhaust-reply" {
                let held =
                    response.reserve_send_budget_for_test(someipx_ipc::IPC_QUEUE_BYTES as u32);
                assert_eq!(
                    response
                        .respond_blocking(MethodResponse::response(
                            crate::ReturnCode::Ok,
                            reply.clone()
                        ))
                        .unwrap_err()
                        .code,
                    ErrorCode::ResourceExhausted
                );
                assert!(response.expects_response());
                drop(held);
                response
                    .respond_blocking(MethodResponse::response(
                        crate::ReturnCode::Ok,
                        b"recovered",
                    ))
                    .unwrap();
            } else {
                response
                    .respond_blocking(MethodResponse::response(
                        crate::ReturnCode::Ok,
                        if request.payload.is_empty() {
                            reply.clone()
                        } else {
                            request.payload
                        },
                    ))
                    .unwrap();
            }
        })
        .unwrap();
    collab_holder
        .register_request_handler(service, 4, |_| {
            MethodResponse::response(crate::ReturnCode::Ok, Payload::new())
        })
        .unwrap();
    collab_holder.offer_service(service).unwrap();
    let field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(32770),
    };
    provider
        .register_field(
            service,
            field,
            Some(vec![1; 1024 * 1024].into()),
            Some(Setter::new(|request| {
                MethodResponse::response(crate::ReturnCode::Ok, request.payload)
            })),
        )
        .unwrap();
    provider.offer_service(service).unwrap();
    let token = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    for method in [1, 2, 3] {
        let tx = tx.clone();
        let done_tx = done_tx.clone();
        consumer
            .register_method_result_handler(&token, method, move |result| {
                let id = result.request_id;
                tx.send(result).unwrap();
                done_tx.send(id).unwrap();
            })
            .unwrap();
    }
    // The actual response is much larger than the empty request. Keep it alive
    // outside the callback, so the next receive must compete for the same bytes.
    let first = consumer
        .call_with(&token, 1, Payload::new(), WAIT, 1, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), first);
    let second = consumer
        .call_with(&token, 1, Payload::new(), WAIT, 2, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), second);
    let a = rx.recv_timeout(WAIT).unwrap();
    let b = rx.recv_timeout(WAIT).unwrap();
    assert!(matches!(&a.outcome,RequestOutcome::Response(response) if response.payload==large));
    assert!(matches!(
        b.outcome,
        RequestOutcome::Failed(Error {
            code: ErrorCode::ResourceExhausted,
            ..
        })
    ));
    drop(a);
    let third = consumer
        .call_with(&token, 1, large.clone(), WAIT, 3, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), third);
    let result = rx.recv_timeout(WAIT).unwrap();
    assert!(
        matches!(&result.outcome,RequestOutcome::Response(response) if response.payload==large)
    );
    drop(result);
    assert!(rx.try_recv().is_err());
    // Local delayed-response admission failure preserves the reply capability;
    // the business worker retries once its held byte reservation is released.
    let exhausted = consumer
        .call_with(
            &token,
            1,
            Payload::from(b"exhaust-reply"),
            WAIT,
            6,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), exhausted);
    assert!(matches!(
        rx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Response(MethodResponse {
            kind:ResponseKind::Response, return_code:ReturnCode::Ok, payload,
        }) if payload.as_slice()==b"recovered"
    ));
    // Independent TCP peer verifies >4 MiB input/output through the real gateway.
    let mut peer = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    peer.set_read_timeout(Some(WAIT)).unwrap();
    peer.set_write_timeout(Some(WAIT)).unwrap();
    let mut header = [0u8; 16];
    header[..2].copy_from_slice(&4660u16.to_be_bytes());
    header[2..4].copy_from_slice(&1u16.to_be_bytes());
    header[4..8].copy_from_slice(&((large.len() + 8) as u32).to_be_bytes());
    header[8..10].copy_from_slice(&1u16.to_be_bytes());
    header[10..12].copy_from_slice(&1u16.to_be_bytes());
    header[12] = 1;
    header[13] = 1;
    peer.write_all(&header).unwrap();
    peer.write_all(large.as_slice()).unwrap();
    peer.read_exact(&mut header).unwrap();
    assert_eq!(&header[14..], &[0x80, 0]);
    assert_eq!(
        u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize,
        large.len() + 8
    );
    let mut received = vec![0; large.len()];
    peer.read_exact(&mut received).unwrap();
    assert_eq!(received.as_slice(), large.as_slice());
    drop(peer);
    // An untrusted TCP length must fail admission before its body is allocated.
    let mut rejected = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    rejected.set_read_timeout(Some(WAIT)).unwrap();
    header[4..8].copy_from_slice(&(9 * 1024 * 1024 + 8u32).to_be_bytes());
    header[14] = 0;
    header[15] = 0;
    rejected.write_all(&header).unwrap();
    rejected.read_exact(&mut header).unwrap();
    assert_eq!(&header[14..], &[0x81, 4]);
    drop(rejected);
    let mut healthy = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    healthy.set_read_timeout(Some(WAIT)).unwrap();
    header[4..8].copy_from_slice(&10u32.to_be_bytes());
    header[14] = 0;
    header[15] = 0;
    healthy.write_all(&header).unwrap();
    healthy.write_all(b"ok").unwrap();
    healthy.read_exact(&mut header).unwrap();
    let mut body = [0; 2];
    healthy.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"ok");
    drop(healthy);
    // Event and Field use the same complete-payload API beyond the former ceiling.
    let (event_tx, event_rx) = std::sync::mpsc::channel();
    consumer
        .subscribe(
            &token,
            32769,
            move |event| event_tx.send(event.payload).unwrap(),
            |_| {},
        )
        .and_then(|subscription| subscription.wait_active_blocking(WAIT))
        .unwrap();

    assert_eq!(
        provider
            .publish_event(service, 32769, vec![0; someipx_ipc::IPC_QUEUE_BYTES].into())
            .and_then(|publication| publication.wait_blocking(WAIT))
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    provider
        .publish_event(service, 32769, large.clone())
        .and_then(|publication| publication.wait_blocking(WAIT))
        .unwrap();
    let event = event_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(event, large);
    drop(event);
    let value: Payload = vec![2; 1024 * 1024].into();
    let setter = consumer
        .call_with(&token, 3, value.clone(), WAIT, 4, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), setter);
    let result = rx.recv_timeout(WAIT).unwrap();
    assert!(matches!(result.outcome,RequestOutcome::Response(response) if response.payload==value));
    let getter = consumer
        .call_with(&token, 2, Payload::new(), WAIT, 5, None::<fn(MethodResult)>)
        .unwrap();
    assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), getter);
    assert!(
        matches!(rx.recv_timeout(WAIT).unwrap().outcome,RequestOutcome::Response(response) if response.payload==value)
    );
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}
