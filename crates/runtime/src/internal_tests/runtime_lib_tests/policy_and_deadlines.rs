use super::*;

#[test]
fn inbound_origin_reaches_policy_and_never_leaks_into_next_local_call() {
    struct Policy(std::sync::Arc<std::sync::Mutex<Vec<RequestOrigin>>>);
    impl Authorizer for Policy {
        fn authorize(&self, _: &Command, context: &AuthorizationContext<'_>) -> Result<(), Error> {
            self.0.lock().unwrap().push(context.request.origin.clone());
            if matches!(&context.request.origin, RequestOrigin::Network { .. }) {
                Err(Error::new(ErrorCode::NotOwner, "blocked peer"))
            } else {
                Ok(())
            }
        }
    }
    let r = Runtime::new(123);
    let (p, requests) = app(&r, "provider");
    let (c, results) = app(&r, "caller");
    r.execute(
        p.id,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    )
    .unwrap();
    r.execute(p.id, 2, Command::Provide { service: service() })
        .unwrap();
    while requests.try_recv().is_ok() {}
    while results.try_recv().is_ok() {}
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    r.set_authorizer(Box::new(Policy(seen.clone())));
    let call = || Command::Call {
        service: service(),
        method: 1,
        payload: Payload::new(),
        timeout_ms: 1000,
        fire_and_forget: false,
        wire_prefix: None,
    };
    r.handle_inbound(
        &c,
        Request {
            id: 1,
            session: Some(*c),
            command: call(),
        },
        RequestOrigin::Network {
            peer: "127.0.0.1:40000".parse().unwrap(),
            transport: RequestTransport::Tcp,
            client_id: 7,
            session_id: 9,
        },
        None,
    );
    assert!(matches!(
        results.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::NotOwner,
                ..
            }),
            ..
        }
    ));
    assert!(requests.try_recv().is_err());
    invoke(&r, &c, 2, call());
    let ServerMessage::Event(Event::Invocation { context, .. }) = requests.recv().unwrap() else {
        panic!("missing invocation")
    };
    assert!(
        matches!(&context.origin,RequestOrigin::Local{application,..} if application=="caller")
    );
    assert_eq!(context.daemon_boot, 123);
    assert!(context.remaining_budget() > Duration::ZERO);
    assert_eq!(seen.lock().unwrap().len(), 2);
}
#[test]
fn policy_and_handler_share_trusted_operation_context() {
    #[derive(Clone, Debug)]
    struct Seen {
        application: String,
        session: Session,
        operation: u64,
        request: RequestContext,
    }
    struct Policy(std::sync::Arc<std::sync::Mutex<Vec<Seen>>>);
    impl Authorizer for Policy {
        fn authorize(&self, _: &Command, context: &AuthorizationContext<'_>) -> Result<(), Error> {
            self.0.lock().unwrap().push(Seen {
                application: context.application.to_owned(),
                session: context.session,
                operation: context.operation_id,
                request: context.request.clone(),
            });
            Ok(())
        }
    }
    let runtime = Runtime::new(123);
    let (provider, requests) = app(&runtime, "provider");
    let (caller, results) = app_configured(&runtime, "caller", &token_doc());
    runtime
        .execute(
            provider.id,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 1,
            },
        )
        .unwrap();
    runtime
        .execute(provider.id, 2, Command::Provide { service: service() })
        .unwrap();
    while requests.try_recv().is_ok() {}
    while results.try_recv().is_ok() {}
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    runtime.set_authorizer(Box::new(Policy(seen.clone())));
    let forged = RequestContext {
        origin: RequestOrigin::Network {
            peer: "192.0.2.1:42".parse().unwrap(),
            transport: RequestTransport::Tls,
            client_id: 999,
            session_id: 999,
        },
        daemon_boot: 999,
        trace_id: 999,
        deadline_local: None,
        deadline_unix_ms: u64::MAX,
    };
    let payload: Payload = serde_json::to_vec(&forged).unwrap().into();
    let call = || Command::Call {
        service: service(),
        method: 1,
        payload: payload.clone(),
        timeout_ms: 1000,
        fire_and_forget: false,
        wire_prefix: None,
    };
    let network_origin = RequestOrigin::Network {
        peer: "127.0.0.1:40000".parse().unwrap(),
        transport: RequestTransport::Dtls,
        client_id: 7,
        session_id: 9,
    };
    runtime.handle_inbound(
        &caller,
        Request {
            id: 10,
            session: Some(*caller),
            command: call(),
        },
        network_origin.clone(),
        None,
    );
    let ServerMessage::Event(Event::Invocation {
        timing_ns: None,
        context: network,
        token,
        payload: actual_payload,
        ..
    }) = requests.try_recv().unwrap()
    else {
        panic!("network invocation")
    };
    assert_eq!(network.origin, network_origin);
    assert_eq!(network.daemon_boot, 123);
    assert_eq!(network.trace_id, token);
    assert_ne!(network.trace_id, forged.trace_id);
    assert_eq!(actual_payload, payload);
    assert!(
        network.remaining_budget() > Duration::ZERO
            && network.remaining_budget() <= Duration::from_millis(1000)
    );
    invoke(&runtime, &caller, 11, call());
    let ServerMessage::Event(Event::Invocation {
        timing_ns: None,
        context: local,
        ..
    }) = requests.try_recv().unwrap()
    else {
        panic!("local invocation")
    };
    assert_eq!(
        local.origin,
        RequestOrigin::Local {
            application: "caller".into(),
            session_id: caller.id
        }
    );
    assert_ne!(network.trace_id, local.trace_id);
    {
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        for (record, operation, context) in [
            (&recorded[0], 10, network.as_ref()),
            (&recorded[1], 11, local.as_ref()),
        ] {
            assert_eq!(record.application, "caller");
            assert_eq!(record.session, *caller);
            assert_eq!(record.operation, operation);
            assert_eq!(&record.request, context);
        }
    }
    // The transport-selected application identity cannot be replaced by a
    // different live application's Session in the request metadata.
    runtime.handle(
        &caller,
        Request {
            id: 12,
            session: Some(*provider),
            command: call(),
        },
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert!(matches!(
        results.try_recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            }),
            ..
        }
    ));
    assert!(requests.try_recv().is_err());
    // Both policy views of a token-scoped call keep the same operation,
    // trace, origin and deadline rather than minting a second context.
    let grant = handle(
        runtime
            .execute(
                caller.id,
                13,
                Command::AcquireService {
                    service: service(),
                    minor: 0,
                },
            )
            .unwrap(),
    );
    invoke(
        &runtime,
        &caller,
        14,
        Command::CallWithToken {
            handle: grant,
            method: 1,
            payload: Payload::new(),
            timeout_ms: 1000,
            wire_prefix: None,
        },
    );
    let ServerMessage::Event(Event::Invocation { context, .. }) = requests.try_recv().unwrap()
    else {
        panic!("token invocation")
    };
    {
        let recorded = seen.lock().unwrap();
        let views: Vec<_> = recorded
            .iter()
            .filter(|record| record.operation == 14)
            .collect();
        assert_eq!(views.len(), 2);
        assert!(views.iter().all(|record| record.request == *context));
        assert!(
            recorded
                .iter()
                .filter(|record| record.operation == 13)
                .all(|record| record.request.deadline_unix_ms == 0)
        );
    }
    assert!(
        matches!(context.origin, RequestOrigin::Local { session_id, .. } if session_id == caller.id)
    );
}
#[test]
fn policy_execution_cannot_dispatch_or_read_a_field_after_the_call_deadline() {
    struct SlowPolicy(std::sync::Arc<std::sync::Mutex<Vec<(u64, bool)>>>);
    impl Authorizer for SlowPolicy {
        fn authorize(
            &self,
            command: &Command,
            context: &AuthorizationContext<'_>,
        ) -> Result<(), Error> {
            let resolved_call = matches!(command, Command::Call { .. });
            self.0
                .lock()
                .unwrap()
                .push((context.operation_id, resolved_call));
            if resolved_call {
                assert!(context.request.deadline_unix_ms > 0);
                // For CallWithToken, only the second, resolved authorization
                // is slow. It must still share the original deadline.
                std::thread::sleep(Duration::from_millis(75));
            }
            Ok(())
        }
    }
    let runtime = Runtime::new(1);
    let (provider, requests) = app(&runtime, "provider");
    let mut document = token_doc();
    document.services[0].methods[1].fire_and_forget = false;
    let (caller, results) = app_configured(&runtime, "caller", &document);
    runtime
        .execute(
            provider.id,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 1,
            },
        )
        .unwrap();
    runtime
        .execute(
            provider.id,
            2,
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: Some(2),
                setter: None,
                notifier: None,
                initial: Some(vec![42].into()),
                initial_wire_prefix: None,
            },
        )
        .unwrap();
    runtime
        .execute(provider.id, 3, Command::Provide { service: service() })
        .unwrap();
    let grant = handle(
        runtime
            .execute(
                caller.id,
                1,
                Command::AcquireService {
                    service: service(),
                    minor: 0,
                },
            )
            .unwrap(),
    );
    while requests.try_recv().is_ok() {}
    while results.try_recv().is_ok() {}
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    runtime.set_authorizer(Box::new(SlowPolicy(seen.clone())));
    for (operation, method, token_scoped) in
        [(10, 1, false), (11, 2, false), (12, 1, true), (13, 2, true)]
    {
        let command = if token_scoped {
            Command::CallWithToken {
                handle: grant,
                method,
                payload: Payload::new(),
                timeout_ms: 50,
                wire_prefix: None,
            }
        } else {
            Command::Call {
                service: service(),
                method,
                payload: Payload::new(),
                timeout_ms: 50,
                fire_and_forget: false,
                wire_prefix: None,
            }
        };
        invoke(&runtime, &caller, operation, command);
        assert!(
            runtime.test_sole_shard().calls.is_empty(),
            "expired operation must not create a pending call"
        );
        assert!(
            requests.try_recv().is_err(),
            "expired operation must not reach the handler"
        );
        assert!(
            matches!(results.try_recv().unwrap(), ServerMessage::Result {
                id, result: Err(Error { code: ErrorCode::Timeout, .. }),
            } if id == operation),
            "expired Getter must not return its cached value"
        );
        runtime.expire();
        assert!(
            results.try_recv().is_err(),
            "timeout must complete exactly once"
        );
        let recorded = seen.lock().unwrap();
        let views: Vec<_> = recorded.iter().filter(|(id, _)| *id == operation).collect();
        assert_eq!(views.len(), if token_scoped { 2 } else { 1 });
        assert!(views.last().unwrap().1);
    }
    // Non-call operations do not acquire a business deadline.
    invoke(&runtime, &caller, 14, Command::Snapshot);
    assert!(matches!(
        results.try_recv().unwrap(),
        ServerMessage::Result {
            result: Ok(Reply::Snapshot { .. }),
            ..
        }
    ));
}
#[test]
fn sd_diagnostics_survive_base_refresh_and_follow_instance_lifecycle() {
    let runtime = Runtime::new(1);
    runtime.set_sd_diagnostics("first", Some(serde_json::json!({"peers": 3})));
    runtime.set_sd_diagnostics("second", Some(serde_json::json!({"peers": 7})));
    runtime.update_diagnostics(serde_json::json!({"configuration_revision": 2}));
    runtime.update_diagnostics(serde_json::json!({"execution_workers": 4}));
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot["diagnostics"]["configuration_revision"], 2);
    assert_eq!(snapshot["diagnostics"]["execution_workers"], 4);
    assert_eq!(snapshot["diagnostics"]["sd"]["first"]["peers"], 3);
    assert_eq!(snapshot["diagnostics"]["sd"]["second"]["peers"], 7);
    runtime.set_sd_diagnostics("first", None);
    assert!(
        runtime.snapshot()["diagnostics"]["sd"]
            .get("first")
            .is_none()
    );
    assert_eq!(
        runtime.snapshot()["diagnostics"]["sd"]["second"]["peers"],
        7
    );
    runtime.set_sd_diagnostics("first", Some(serde_json::json!({"peers": 0})));
    assert_eq!(runtime.snapshot()["diagnostics"]["sd"]["first"]["peers"], 0);
    runtime.set_sd_diagnostics("first", None);
    runtime.set_sd_diagnostics("second", None);
    assert!(runtime.snapshot()["diagnostics"].get("sd").is_none());
}
#[test]
fn zero_call_deadline_rejects_before_dispatch() {
    let runtime = Runtime::new(1);
    let (provider, requests) = app(&runtime, "provider");
    let (caller, results) = app(&runtime, "caller");
    runtime
        .execute(
            provider.id,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 1,
            },
        )
        .unwrap();
    runtime
        .execute(provider.id, 2, Command::Provide { service: service() })
        .unwrap();
    while requests.try_recv().is_ok() {}
    while results.try_recv().is_ok() {}
    invoke(
        &runtime,
        &caller,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 0,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert!(runtime.test_sole_shard().calls.is_empty());
    assert!(requests.try_recv().is_err());
    assert!(matches!(
        results.try_recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Timeout,
                ..
            }),
            ..
        }
    ));
    assert!(results.try_recv().is_err());
}
#[test]
fn policy_gate_and_remote_readiness_are_independent() {
    struct Deny;
    impl Authorizer for Deny {
        fn authorize(&self, _: &Command, _: &AuthorizationContext<'_>) -> Result<(), Error> {
            Err(Error::new(ErrorCode::NotOwner, "policy denial"))
        }
    }
    let r = Runtime::new(1);
    let (a, rx) = proxy(&r, "remote-test");
    invoke(
        &r,
        &a,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    invoke(&r, &a, 2, Command::Provide { service: service() });
    assert!(r.available(&service()));
    assert!(!r.ready(&service()));
    r.set_transport_ready(service(), true);
    assert!(r.ready(&service()));
    r.set_domain_online("local", false);
    assert!(!r.ready(&service()));
    while rx.try_recv().is_ok() {}
    r.set_authorizer(Box::new(Deny));
    assert_eq!(
        r.observer_snapshot(1).unwrap_err().code,
        ErrorCode::NotOwner
    );
    invoke(&r, &a, 3, Command::Snapshot);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::NotOwner,
                ..
            }),
            ..
        }
    ));
}
