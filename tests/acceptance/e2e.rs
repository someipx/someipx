//! Independent application processes for the local E2E/TP integration test.
use someipx_sdk::*;
use std::{
    io::{Read, Write},
    time::Duration,
};
const S: ServiceId = ServiceId {
    service_id: 4660,
    instance_id: 1,
    major: 1,
    minor: 0,
};
const FIELD: FieldAccessors = FieldAccessors {
    getter: Some(3),
    setter: Some(4),
    notifier: Some(0x8001),
};
const WAIT: Duration = Duration::from_secs(5);
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().collect();
    let app = Application::connect_blocking(
        &args[2],
        args[1].clone(),
        Config::from_file(&args[3]).unwrap(),
    )
    .unwrap();
    if args[1] == "provider" {
        for method in [1, 2] {
            app.register_request_handler(S, method, |r| {
                assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);
                if r.payload.as_slice() == b"error" {
                    MethodResponse::error(ReturnCode::NotOk, r.payload)
                } else {
                    MethodResponse::response(ReturnCode::Ok, r.payload)
                }
            })
            .unwrap();
        }
        app.register_request_handler(S, 5, |r| {
            assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);
            assert_eq!(r.payload.as_slice(), [42]);
            println!("FF 42");
            std::io::stdout().flush().unwrap();
        })
        .unwrap();
        app.register_field(
            S,
            FIELD,
            Some(vec![19].into()),
            Some(Setter::new(|r| {
                assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);
                if r.payload.as_slice() == [250] {
                    return MethodResponse::response(ReturnCode::Ok, vec![250, 1]);
                }
                MethodResponse::response(ReturnCode::Ok, r.payload)
            })),
        )
        .unwrap();
        app.offer_service(S).unwrap();
        println!("READY");
        std::io::stdout().flush().unwrap();
        std::io::stdin().read_exact(&mut [0u8]).ok();
    } else {
        let token = app
            .resolve_service(
                ServiceMatch {
                    service_id: S.service_id,
                    instance: Instance::Exact(1),
                    major: 1,
                    minor: MinorMatch::Exact(0),
                    domain: None,
                },
                WAIT,
            )
            .await
            .unwrap();
        if args[1].starts_with("load-") {
            let size: usize = args[4].parse().unwrap();
            let count: usize = args[5].parse().unwrap();
            let data = vec![0x5a; size];
            let run = || async {
                let t = std::time::Instant::now();
                let reply = app
                    .call(&token, 1, data.as_slice().into(), WAIT)
                    .await
                    .unwrap();
                assert_eq!(reply.e2e.unwrap().profile, ProfileCheckStatus::Ok);
                assert_eq!(reply.payload.as_slice(), data.as_slice());
                t.elapsed().as_micros() as u64
            };
            for _ in 0..32 {
                run().await;
            }
            println!("READY");
            std::io::stdout().flush().unwrap();
            std::io::stdin().read_exact(&mut [0u8]).unwrap();
            let mut us = Vec::with_capacity(count);
            for _ in 0..count {
                us.push(run().await);
            }
            println!("{}", serde_json::to_string(&us).unwrap());
            std::io::stdout().flush().unwrap();
            std::io::stdin().read_exact(&mut [0u8]).unwrap();
            app.release_service(&token).unwrap();
            app.shutdown_blocking().unwrap();
            return;
        }
        if args[1] == "reordered" {
            let send = |tag: u8| {
                let (tx, rx) = std::sync::mpsc::channel();
                let id = app
                    .call_with(
                        &token,
                        1,
                        vec![tag].into(),
                        WAIT,
                        0,
                        Some(move |r: MethodResult| tx.send(r).unwrap()),
                    )
                    .unwrap();
                (id, rx)
            };
            let check = |rx: std::sync::mpsc::Receiver<MethodResult>, tag: u8| {
                let r = rx.recv_timeout(WAIT).unwrap();
                assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);
                let RequestOutcome::Response(reply) = r.outcome else {
                    panic!("missing protected reply")
                };
                assert_eq!(reply.payload.as_slice(), [tag]);
            };
            let (_, first) = send(1);
            let (_, second) = send(2);
            check(second, 2);
            check(first, 1);
            let (id, third) = send(3);
            std::io::stdin().read_exact(&mut [0u8]).unwrap();
            app.cancel(id).unwrap();
            let cancelled = third.recv_timeout(WAIT).unwrap();
            assert!(
                matches!(cancelled.outcome,RequestOutcome::Failed(e) if e.code==ErrorCode::Cancelled)
            );
            assert!(cancelled.e2e.is_none());
            let (_, fourth) = send(4);
            check(fourth, 4);
            app.release_service(&token).unwrap();
            app.shutdown_blocking().unwrap();
            return;
        }
        if args[1] == "concurrent-ordinary" {
            let token_b = app
                .resolve_service(
                    ServiceMatch {
                        service_id: 4661,
                        instance: Instance::Exact(1),
                        major: 1,
                        minor: MinorMatch::Exact(0),
                        domain: None,
                    },
                    WAIT,
                )
                .await
                .unwrap();
            let token_plain = app
                .resolve_service(
                    ServiceMatch {
                        service_id: 4662,
                        instance: Instance::Exact(1),
                        major: 1,
                        minor: MinorMatch::Exact(0),
                        domain: None,
                    },
                    WAIT,
                )
                .await
                .unwrap();
            let send = |svc: &ServiceToken, method: u16, tag: u8| {
                let (tx, rx) = std::sync::mpsc::channel();
                app.call_with(
                    svc,
                    method,
                    vec![tag].into(),
                    WAIT,
                    0,
                    Some(move |r: MethodResult| tx.send(r).unwrap()),
                )
                .unwrap();
                rx
            };
            // All three Ordinary Profile calls start at session_id=1 under the same
            // client_id lease on the shared outbound Association; the plain service
            // shares the same Association without wire_prefix.
            let rx_a2 = send(&token, 2, 11);
            let rx_a6 = send(&token, 6, 22);
            let rx_b2 = send(&token_b, 2, 33);
            let rx_plain = send(&token_plain, 2, 44);
            for (rx, tag, expect_e2e) in [
                (rx_plain, 44, false),
                (rx_b2, 33, true),
                (rx_a6, 22, true),
                (rx_a2, 11, true),
            ] {
                let r = rx.recv_timeout(WAIT).unwrap();
                if expect_e2e {
                    assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);
                } else {
                    assert!(r.e2e.is_none());
                }
                let RequestOutcome::Response(reply) = r.outcome else {
                    panic!("missing reply for tag {tag}: {:?}", r.outcome);
                };
                assert_eq!(reply.payload.as_slice(), [tag]);
            }
            app.release_service(&token_plain).unwrap();
            app.release_service(&token_b).unwrap();
            app.release_service(&token).unwrap();
            app.shutdown_blocking().unwrap();
            return;
        }
        if args[1].ends_with("faults") {
            use ProfileCheckStatus as P;
            use SmState as S;
            let cases = [
                (P::Ok, S::Init),
                (P::Ok, S::Valid),
                (P::Error, S::Invalid),
                (P::Ok, S::Invalid),
                (P::Ok, S::Valid),
                (P::WrongSequence, S::Valid),
                (P::Error, S::Invalid),
                (P::Error, S::Invalid),
                (P::NoNewData, S::Invalid),
            ];
            for (i, (profile, state)) in cases.into_iter().enumerate() {
                let method = if args[1] == "ordinary-faults" { 2 } else { 1 };
                if profile == P::NoNewData && method == 1 {
                    let error = app
                        .call(
                            &token,
                            method,
                            vec![i as u8].into(),
                            Duration::from_millis(500),
                        )
                        .await
                        .unwrap_err();
                    assert_eq!(error.code, ErrorCode::Timeout);
                    assert_eq!(
                        error.e2e,
                        Some(E2eStatus {
                            profile,
                            state: Some(state)
                        }),
                        "step {i}"
                    );
                    continue;
                }
                let (tx, rx) = std::sync::mpsc::channel();
                app.call_with(
                    &token,
                    method,
                    vec![i as u8].into(),
                    Duration::from_millis(500),
                    0,
                    Some(move |r: MethodResult| tx.send(r).unwrap()),
                )
                .unwrap();
                let r = rx.recv_timeout(WAIT).unwrap();
                assert_eq!(
                    r.e2e,
                    Some(E2eStatus {
                        profile,
                        state: Some(state)
                    }),
                    "step {i}"
                );
                if profile == P::NoNewData {
                    assert!(
                        matches!(r.outcome, RequestOutcome::Failed(e) if e.code == ErrorCode::Timeout)
                    );
                } else if let RequestOutcome::Response(r) = r.outcome {
                    assert_eq!(r.payload.as_slice(), [i as u8]);
                } else {
                    panic!("missing response");
                }
            }
            app.release_service(&token).unwrap();
            app.shutdown_blocking().unwrap();
            return;
        }
        let data: Vec<_> = (0..32768).map(|i| (i % 251) as u8).collect();
        let mut calls = vec![1, 1, 1];
        if matches!(args[1].as_str(), "client-a" | "local-client") {
            calls.push(2);
        }
        for (i, method) in calls.into_iter().enumerate() {
            let (body, kind) = if i == 1 {
                (b"error".as_slice(), ResponseKind::Error)
            } else {
                (data.as_slice(), ResponseKind::Response)
            };
            let reply = app.call(&token, method, body.into(), WAIT).await.unwrap();
            let status = reply.e2e.unwrap();
            assert_eq!(status.profile, ProfileCheckStatus::Ok);
            assert_eq!(
                status.state,
                Some(if i == 0 || method == 2 {
                    SmState::Init
                } else {
                    SmState::Valid
                })
            );
            assert_eq!(reply.kind, kind);
            assert_eq!(reply.payload.as_slice(), body);
        }
        if matches!(args[1].as_str(), "client-a" | "local-client") {
            app.post(&token, 5, vec![42].into(), WAIT).await.unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let sub = app
                .subscribe(
                    &token,
                    0x8001,
                    move |n| {
                        tx.send(n).unwrap();
                    },
                    |_| {},
                )
                .unwrap();
            sub.wait_active(WAIT).await.unwrap();
            let (initial, update) = if args[1] == "local-client" {
                (73, 74)
            } else {
                (19, 73)
            };
            for (method, request, want) in [
                (3, &[][..], initial),
                (4, &[update][..], update),
                (3, &[][..], update),
            ] {
                let reply = app
                    .call(&token, method, request.into(), WAIT)
                    .await
                    .unwrap();
                assert_eq!(reply.e2e.unwrap().profile, ProfileCheckStatus::Ok);
                assert_eq!(reply.payload.as_slice(), [want]);
                if method == 4 {
                    loop {
                        let event = rx.recv_timeout(WAIT).unwrap();
                        assert!(event.e2e.unwrap().profile.accepted());
                        if event.payload.as_slice() == [want] {
                            break;
                        }
                        assert_eq!(event.payload.as_slice(), [initial]);
                    }
                }
            }
        }
        if args[1] == "local-client" {
            // The Setter returns two bytes outside its declared ordinary P04 range.
            let reply = app.call(&token, 4, vec![250].into(), WAIT).await.unwrap();
            assert_eq!(reply.kind, ResponseKind::Error);
            assert_eq!(reply.return_code, ReturnCode::E2eNotAvailable);
            assert_eq!(reply.e2e.unwrap().profile, ProfileCheckStatus::Ok);
            let cached = app.call(&token, 3, Payload::new(), WAIT).await.unwrap();
            assert_eq!(cached.payload.as_slice(), [74]);
        }
        app.release_service(&token).unwrap();
    }
    app.shutdown_blocking().unwrap();
}
