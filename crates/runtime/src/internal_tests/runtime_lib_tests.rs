use super::*;
use crate::registry::{from_proto_service, to_proto_service};
use someipx_protocol::id::HandleId;
use someipx_protocol::service::{RegistrationKind, SubscriptionStatus};
use std::collections::{BTreeSet, HashMap};
struct Receiver(std::sync::Mutex<RuntimeReceiver>);
impl Receiver {
    fn recv(&self) -> Option<ServerMessage> {
        self.0.lock().unwrap().blocking_recv()
    }
    fn try_recv(&self) -> Result<ServerMessage, tokio::sync::mpsc::error::TryRecvError> {
        self.0.lock().unwrap().try_recv()
    }
}
fn sync_channel(n: usize) -> (RuntimeSender, Receiver) {
    let (tx, rx) = runtime_channel(n);
    (tx, Receiver(std::sync::Mutex::new(rx)))
}
fn service() -> ServiceKey {
    ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    }
}
fn app(r: &Runtime, n: &str) -> (SessionHandle, Receiver) {
    let (tx, rx) = sync_channel(32);
    (r.attach(n.into(), tx).unwrap(), rx)
}
fn app_configured(
    r: &Runtime,
    n: &str,
    doc: &someipx_config::ConfigDocument,
) -> (SessionHandle, Receiver) {
    let (tx, rx) = sync_channel(32);
    (r.attach_configured(n.into(), tx, doc).unwrap(), rx)
}
#[test]
fn observer_queries_at_application_capacity_do_not_allocate_a_session() {
    let r = Runtime::new(42);
    let apps: Vec<_> = (0..MAX_SESSIONS)
        .map(|i| app(&r, &format!("app-{i}")))
        .collect();
    let (tx, _rx) = sync_channel(1);
    assert_eq!(
        r.attach("diagnostics".into(), tx).unwrap_err().code,
        ErrorCode::ResourceExhausted
    );
    let Reply::Snapshot { value } = r.observer_snapshot(1).unwrap() else {
        panic!("snapshot")
    };
    assert_eq!(value["applications"], MAX_SESSIONS);
    for (session, _rx) in apps {
        r.disconnect(&session);
    }
    let Reply::Snapshot { value } = r.observer_snapshot(2).unwrap() else {
        panic!("snapshot")
    };
    for key in ["applications", "resources", "pending_calls"] {
        assert_eq!(value[key], 0, "{key}");
    }
}

fn proxy(r: &Runtime, name: &str) -> (SessionHandle, Receiver) {
    let (tx, rx) = sync_channel(32);
    let interest = r.attach(format!("{name}-interest"), tx.clone()).unwrap();
    r.alloc_kind(
        interest.id,
        RegistrationKind::Use(to_proto_service(&service())),
        None,
    )
    .unwrap();
    let period = r
        .used_services()
        .into_iter()
        .find(|(key, _)| key == &service())
        .unwrap()
        .1;
    let session = r
        .global
        .attach_session(
            name.into(),
            tx,
            AppRole::RemoteProxy,
            None,
            Some((service(), period)),
        )
        .unwrap();
    (session, rx)
}
fn invoke(r: &Runtime, s: &SessionHandle, id: u64, c: Command) {
    let plans = r.handle(
        s,
        Request {
            id,
            session: Some(**s),
            command: c,
        },
    );
    for plan in plans {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
}
fn public_reply(
    runtime: &Runtime,
    session: &SessionHandle,
    operation: u64,
    command: Command,
    replies: &Receiver,
) -> Reply {
    invoke(runtime, session, operation, command);
    while let Ok(message) = replies.try_recv() {
        if let ServerMessage::Result { id, result } = message
            && id == operation
        {
            return result.expect("public command must succeed");
        }
    }
    panic!("public command must complete immediately");
}
fn token_doc() -> someipx_config::ConfigDocument {
    someipx_config::ConfigDocument::parse(
        "tokens",
        r#"schema_version=1
[[domains]]
name="local"
interface="lo0"
address="127.0.0.1"
[[services]]
udp_port=30001
domain="local"
service_id=4660
instance_id=1
major=1
[[services.methods]]
id=1
transport="udp"
[[services.methods]]
id=2
transport="udp"
fire_and_forget=true
[[services.events]]
id=32769
transport="udp"
groups=[]
"#,
    )
    .unwrap()
}
fn handle(reply: Option<Reply>) -> u64 {
    match reply.unwrap() {
        Reply::Handle { handle } => handle,
        _ => panic!("expected handle"),
    }
}
fn acquire(r: &Runtime, app: &SessionHandle) -> u64 {
    handle(
        r.execute(
            app.id,
            1,
            Command::AcquireService {
                service: service(),
                minor: 0,
            },
        )
        .unwrap(),
    )
}
#[test]
fn service_tokens_enforce_owner_strict_mode_and_independent_lifetimes() {
    let r = Runtime::new(1);
    let (provider, _provider_rx) = app(&r, "provider");
    let (client, rx) = app_configured(&r, "client", &token_doc());
    let (other, _) = app(&r, "other");
    assert!(
        r.execute(
            client.id,
            1,
            Command::AcquireService {
                service: service(),
                minor: 0
            }
        )
        .is_err()
    );
    r.execute(
        provider.id,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    )
    .unwrap();
    r.execute(provider.id, 2, Command::Provide { service: service() })
        .unwrap();
    r.execute(client.id, 2, Command::RequireServiceTokens)
        .unwrap();
    let resources = r.test_sole_shard().registry.registrations().len();
    assert_eq!(
        r.execute(
            client.id,
            3,
            Command::AcquireService {
                service: service(),
                minor: 1,
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::Unavailable
    );
    assert_eq!(
        r.test_sole_shard().registry.registrations().len(),
        resources
    );
    let one = acquire(&r, &client);
    let two = acquire(&r, &client);
    assert_ne!(one, two);
    assert_eq!(
        r.access_service(other.id, one).unwrap_err().code,
        ErrorCode::NotOwner
    );
    assert!(
        r.execute(
            client.id,
            3,
            Command::Call {
                service: service(),
                method: 1,
                payload: Payload::new(),
                timeout_ms: 1000,
                fire_and_forget: false,
                wire_prefix: None,
            }
        )
        .is_err()
    );
    assert!(
        r.execute(
            client.id,
            4,
            Command::Subscribe {
                service: service(),
                events: vec![0x8001]
            }
        )
        .is_err()
    );
    let a = handle(
        r.execute(
            client.id,
            5,
            Command::SubscribeWithToken {
                handle: one,
                events: vec![0x8001],
            },
        )
        .unwrap(),
    );
    let b = handle(
        r.execute(
            client.id,
            6,
            Command::SubscribeWithToken {
                handle: two,
                events: vec![0x8001],
            },
        )
        .unwrap(),
    );
    for (operation, token) in [(100, one), (101, two)] {
        assert!(
            r.execute(
                client.id,
                operation,
                Command::CallWithToken {
                    handle: token,
                    method: 1,
                    payload: Payload::new(),
                    timeout_ms: 1000,
                    wire_prefix: None,
                }
            )
            .unwrap()
            .is_none()
        );
    }
    assert_eq!(r.test_sole_shard().calls.len(), 2);
    assert!(
        r.execute(other.id, 99, Command::Release { handle: a })
            .is_err()
    );
    assert_eq!(
        r.test_sole_shard()
            .registry
            .access_children()
            .get(&HandleId(a)),
        Some(&HandleId(one))
    );
    r.execute(client.id, 7, Command::Release { handle: one })
        .unwrap();
    assert!(
        !r.test_sole_shard()
            .registry
            .registrations()
            .contains_key(&HandleId(a))
    );
    assert!(
        r.test_sole_shard()
            .registry
            .registrations()
            .contains_key(&HandleId(b))
    );
    assert_eq!(r.test_sole_shard().calls.len(), 1);
    assert_eq!(
        r.test_sole_shard()
            .calls
            .iter()
            .next()
            .unwrap()
            .1
            .access_token,
        Some(HandleId(two))
    );
    assert!(r.access_service(client.id, one).is_err());
    assert!(r.access_service(client.id, two).is_ok());
    let mut cancelled = 0;
    while let Ok(message) = rx.try_recv() {
        if matches!(
            message,
            ServerMessage::Result {
                id: 100,
                result: Err(Error {
                    code: ErrorCode::Cancelled,
                    ..
                })
            }
        ) {
            cancelled += 1;
        }
    }
    assert_eq!(cancelled, 1);
}
#[test]
fn service_incarnation_survives_member_changes_and_offline_but_not_last_withdrawal() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "a");
    let (b, _) = app(&r, "b");
    let (c, _) = app(&r, "c");
    r.execute(
        a.id,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    )
    .unwrap();
    let first = handle(
        r.execute(a.id, 2, Command::Provide { service: service() })
            .unwrap(),
    );
    let token = acquire(&r, &c);
    r.execute(
        b.id,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 2,
        },
    )
    .unwrap();
    let second = handle(
        r.execute(b.id, 2, Command::Provide { service: service() })
            .unwrap(),
    );
    r.execute(a.id, 3, Command::Release { handle: first })
        .unwrap();
    assert!(r.access_service(c.id, token).is_ok());
    r.set_domain_online("local", false);
    assert!(r.access_service(c.id, token).is_err());
    r.execute(b.id, 3, Command::Release { handle: second })
        .unwrap();
    r.set_domain_online("local", true);
    let restored = handle(
        r.execute(b.id, 4, Command::Provide { service: service() })
            .unwrap(),
    );
    assert!(r.access_service(c.id, token).is_ok());
    r.execute(b.id, 5, Command::Release { handle: restored })
        .unwrap();
    r.execute(b.id, 6, Command::Provide { service: service() })
        .unwrap();
    assert!(r.access_service(c.id, token).is_err());
    assert_ne!(acquire(&r, &c), token);
}
#[test]
fn remote_interest_periods_keep_live_work_and_reject_old_proxies_between_snapshots() {
    let r = Runtime::new(1);
    let (a, arx) = app(&r, "a");
    let (b, brx) = app(&r, "b");
    let (subscriber, subscription_rx) = app(&r, "subscriber");
    let first = handle(Some(public_reply(
        &r,
        &a,
        1,
        Command::Use { service: service() },
        &arx,
    )));
    let period = r.used_services()[0].1;
    let second = handle(Some(public_reply(
        &r,
        &b,
        1,
        Command::Use { service: service() },
        &brx,
    )));
    let subscription = handle(Some(public_reply(
        &r,
        &subscriber,
        1,
        Command::Subscribe {
            service: service(),
            events: vec![0x8001],
        },
        &subscription_rx,
    )));
    let mut other = service();
    other.service_id += 1;
    public_reply(
        &r,
        &b,
        3,
        Command::Use {
            service: other.clone(),
        },
        &brx,
    );
    let other_period = r
        .used_services()
        .into_iter()
        .find(|(key, _)| key == &other)
        .unwrap()
        .1;
    let (tx, proxy_rx) = sync_channel(64);
    let proxy = r
        .attach_remote_proxy("proxy".into(), tx, &token_doc(), period)
        .unwrap();
    public_reply(
        &r,
        &proxy,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &proxy_rx,
    );
    public_reply(
        &r,
        &proxy,
        2,
        Command::Provide { service: service() },
        &proxy_rx,
    );
    r.set_transport_ready(service(), true);
    assert!(r.ready(&service()));
    public_reply(&r, &a, 2, Command::Release { handle: first }, &arx);
    public_reply(&r, &b, 4, Command::Release { handle: second }, &brx);
    assert_eq!(
        r.used_services()
            .into_iter()
            .find(|(key, _)| key == &service())
            .unwrap()
            .1,
        period
    );
    // A bare subscription keeps the same relationship without a Use.
    invoke(
        &r,
        &b,
        5,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![1].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let token = loop {
        if let ServerMessage::Event(Event::Invocation { token, .. }) = proxy_rx.recv().unwrap() {
            break token;
        }
    };
    public_reply(
        &r,
        &subscriber,
        2,
        Command::Release {
            handle: subscription,
        },
        &subscription_rx,
    );
    assert_eq!(
        r.used_services()
            .into_iter()
            .find(|(key, _)| key == &service())
            .unwrap()
            .1,
        period
    );
    public_reply(
        &r,
        &proxy,
        3,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![2].into(),
            wire_prefix: None,
        },
        &proxy_rx,
    );
    assert!(r.used_services().iter().all(|(key, _)| key != &service()));
    assert_eq!(r.test_sole_shard().registry.service_interests().len(), 1);
    assert!(!r.available(&service()));
    assert!(!r.ready(&service()));
    // No manager/Bridge snapshot occurs between the old last interest and
    // this new Use. Equal desired keys must still identify a fresh period.
    public_reply(&r, &a, 3, Command::Use { service: service() }, &arx);
    let next = r
        .used_services()
        .into_iter()
        .find(|(key, _)| key == &service())
        .unwrap()
        .1;
    assert_ne!(next, period);
    assert_eq!(
        r.used_services()
            .into_iter()
            .find(|(key, _)| key == &other)
            .unwrap()
            .1,
        other_period
    );
    assert!(!r.available(&service()));
    assert!(!r.ready(&service()));
    assert_eq!(
        r.execute(
            a.id,
            4,
            Command::Call {
                service: service(),
                method: 1,
                payload: vec![3].into(),
                timeout_ms: 5000,
                fire_and_forget: false,
                wire_prefix: None,
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::Unavailable
    );
    assert_eq!(
        r.execute(proxy.id, 4, Command::Provide { service: service() })
            .unwrap_err()
            .code,
        ErrorCode::StaleHandle
    );
    assert!(!r.request_pending(token));
    while let Ok(message) = proxy_rx.try_recv() {
        assert!(!matches!(
            message,
            ServerMessage::Event(Event::Invocation { .. })
        ));
    }
    let (tx, _) = runtime_channel(32);
    assert_eq!(
        r.attach_remote_proxy("stale".into(), tx, &token_doc(), period)
            .unwrap_err()
            .code,
        ErrorCode::StaleHandle
    );
    r.disconnect(&proxy);
    let (tx, new_rx) = sync_channel(64);
    let replacement = r
        .attach_remote_proxy("proxy".into(), tx, &token_doc(), next)
        .unwrap();
    public_reply(
        &r,
        &replacement,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &new_rx,
    );
    public_reply(
        &r,
        &replacement,
        2,
        Command::Provide { service: service() },
        &new_rx,
    );
    assert!(r.available(&service()));
    r.disconnect(&a);
    r.disconnect(&b);
    r.disconnect(&subscriber);
    assert!(r.used_services().is_empty());
    assert!(r.test_sole_shard().registry.service_interests().is_empty());
}
#[test]
fn remote_interest_period_ends_on_transport_failure_timeout_and_send_completion() {
    for completion in 0..3 {
        let r = Runtime::new(1);
        let (user, user_rx) = app(&r, "user");
        let used = handle(Some(public_reply(
            &r,
            &user,
            1,
            Command::Use { service: service() },
            &user_rx,
        )));
        let period = r.used_services()[0].1;
        let (tx, proxy_rx) = sync_channel(64);
        let proxy = r
            .attach_remote_proxy("proxy".into(), tx, &token_doc(), period)
            .unwrap();
        let method = if completion == 2 { 2 } else { 1 };
        public_reply(
            &r,
            &proxy,
            1,
            Command::RegisterMethod {
                service: service(),
                method,
            },
            &proxy_rx,
        );
        public_reply(
            &r,
            &proxy,
            2,
            Command::Provide { service: service() },
            &proxy_rx,
        );
        invoke(
            &r,
            &user,
            2,
            Command::Call {
                service: service(),
                method,
                payload: vec![1].into(),
                timeout_ms: 5000,
                fire_and_forget: completion == 2,
                wire_prefix: None,
            },
        );
        let token = loop {
            if let ServerMessage::Event(Event::Invocation { token, .. }) = proxy_rx.recv().unwrap()
            {
                break token;
            }
        };
        public_reply(&r, &user, 3, Command::Release { handle: used }, &user_rx);
        assert_eq!(r.used_services(), vec![(service(), period)]);
        match completion {
            0 => r.fail_request(
                token,
                Error::new(ErrorCode::Transport, "controlled failure"),
            ),
            1 => {
                r.set_call_deadline(token, Instant::now());
                r.expire();
            }
            2 => r.complete_send(token, Ok(())),
            _ => unreachable!(),
        }
        assert!(!r.request_pending(token));
        assert!(r.used_services().is_empty());
        assert!(r.test_sole_shard().registry.service_interests().is_empty());
        assert!(!r.available(&service()));
    }
}
#[test]
fn token_ff_uses_configuration_for_local_and_remote_completion() {
    for remote in [false, true] {
        let r = Runtime::new(1);
        let (p, events) = if remote {
            proxy(&r, "remote-test")
        } else {
            app(&r, "provider")
        };
        let (c, replies) = app_configured(&r, "client", &token_doc());
        r.execute(
            p.id,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 2,
            },
        )
        .unwrap();
        r.execute(p.id, 2, Command::Provide { service: service() })
            .unwrap();
        let token = acquire(&r, &c);
        let result = r
            .execute(
                c.id,
                100,
                Command::CallWithToken {
                    handle: token,
                    method: 2,
                    payload: Payload::from(b"ff"),
                    timeout_ms: 1000,
                    wire_prefix: None,
                },
            )
            .unwrap();
        if remote {
            assert!(result.is_none());
            let call = *r.test_sole_shard().calls.iter().next().unwrap().0;
            assert!(r.test_sole_shard().calls.get(call).unwrap().is_send_only());
            r.complete_send(call, Ok(()));
            assert!(replies.try_recv().is_ok());
        } else {
            assert!(matches!(result, Some(Reply::Accepted)));
            assert!(r.test_sole_shard().calls.is_empty());
        }
        let mut invocation = false;
        while let Ok(message) = events.try_recv() {
            if matches!(
                message,
                ServerMessage::Event(Event::Invocation {
                    fire_and_forget: true,
                    ..
                })
            ) {
                invocation = true;
            }
        }
        assert!(invocation);
    }
}
#[test]
fn remote_withdrawal_reoffer_before_worker_restart_invalidates_token() {
    let r = Runtime::new(1);
    let (p, _) = proxy(&r, "remote-test");
    let (c, _) = app(&r, "client");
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
    let token = acquire(&r, &c);
    r.discovery_status(service(), false);
    r.discovery_status(service(), true);
    assert_eq!(
        r.access_service(c.id, token).unwrap_err().code,
        ErrorCode::StaleHandle
    );
    let fresh = acquire(&r, &c);
    assert!(r.access_service(c.id, fresh).is_ok());
}
#[test]
fn token_notifications_are_scoped_and_event_only_offer_does_not_claim_event() {
    let r = Runtime::new(1);
    let mut doc = token_doc();
    doc.services[0].methods.clear();
    let (p, _) = app_configured(&r, "events", &doc);
    let (c, events) = app(&r, "client");
    r.execute(p.id, 1, Command::Provide { service: service() })
        .unwrap();
    assert!(r.local_available(&service()));
    assert!(!r.owns_event(&service(), 0x8001));
    let publisher = handle(
        r.execute(
            p.id,
            3,
            Command::RegisterEvent {
                service: service(),
                event: 0x8001,
            },
        )
        .unwrap(),
    );
    let one = acquire(&r, &c);
    let two = acquire(&r, &c);
    let a = handle(
        r.execute(
            c.id,
            2,
            Command::SubscribeWithToken {
                handle: one,
                events: vec![0x8001],
            },
        )
        .unwrap(),
    );
    let b = handle(
        r.execute(
            c.id,
            3,
            Command::SubscribeWithToken {
                handle: two,
                events: vec![0x8001],
            },
        )
        .unwrap(),
    );
    r.publish(
        publisher,
        &service(),
        0x8001,
        None,
        Payload::from(b"event"),
        true,
        &[],
    );
    let mut got = Vec::new();
    while let Ok(message) = events.try_recv() {
        if let ServerMessage::Event(Event::Notification {
            subscription: Some(handle),
            ..
        }) = message
        {
            got.push(handle);
        }
    }
    got.sort_unstable();
    let mut expected = vec![a, b];
    expected.sort_unstable();
    assert_eq!(got, expected);
    r.take_network_publications("local", usize::MAX, usize::MAX);
    assert!(
        r.execute(
            p.id,
            5,
            Command::PublishRemaining {
                handle: publisher,
                delivered: vec![a],
                payload: Payload::from(b"mixed"),
                wire_prefix: None,
            }
        )
        .unwrap()
        .is_none()
    );
    let mut remaining = Vec::new();
    while let Ok(message) = events.try_recv() {
        if let ServerMessage::Event(Event::Notification {
            subscription: Some(h),
            ..
        }) = message
        {
            remaining.push(h);
        }
    }
    assert_eq!(remaining, vec![b]);
    assert_eq!(
        r.take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .len(),
        1
    );
    r.execute(c.id, 4, Command::Release { handle: one })
        .unwrap();
    r.publish(
        publisher,
        &service(),
        0x8001,
        None,
        Payload::new(),
        true,
        &[],
    );
    let mut got = Vec::new();
    while let Ok(message) = events.try_recv() {
        if let ServerMessage::Event(Event::Notification {
            subscription: Some(handle),
            ..
        }) = message
        {
            got.push(handle);
        }
    }
    assert_eq!(got, vec![b]);
}
#[test]
fn rejected_publish_remaining_increments_metric() {
    let r = Runtime::new(1);
    let (p, _) = app(&r, "provider");
    let res = r.execute(
        p.id,
        1,
        Command::PublishRemaining {
            handle: 999,
            delivered: vec![1],
            payload: Payload::from(b"stale"),
            wire_prefix: None,
        },
    );
    assert!(res.is_err());
    let snap = r.snapshot();
    assert_eq!(snap["metrics"]["publish_remaining_rejected"], 1);
}
fn service_events(rx: &Receiver) -> Vec<(bool, bool)> {
    let mut states = Vec::new();
    while let Ok(message) = rx.try_recv() {
        if let ServerMessage::Event(Event::Service {
            discovered,
            transport_ready,
            ..
        }) = message
        {
            states.push((discovered, transport_ready));
        }
    }
    states
}
#[test]
fn use_snapshot_and_domain_edges_support_discovery_without_polling() {
    let r = Runtime::new(1);
    let (p, _) = app(&r, "provider");
    let (c, rx) = app(&r, "watcher");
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
    service_events(&rx);
    r.execute(c.id, 1, Command::Use { service: service() })
        .unwrap();
    assert_eq!(service_events(&rx), vec![(true, true)]);
    assert!(
        r.test_sole_shard()
            .registry
            .transport_ready_map()
            .is_empty()
    ); // No transport success is needed for local edge delivery.
    r.set_domain_online("local", false);
    assert_eq!(service_events(&rx), vec![(false, false)]);
    assert!(
        r.execute(
            c.id,
            2,
            Command::AcquireService {
                service: service(),
                minor: 0
            }
        )
        .is_err()
    );
    r.execute(c.id, 3, Command::Use { service: service() })
        .unwrap();
    assert_eq!(service_events(&rx), vec![(false, false)]);
    r.set_domain_online("local", true);
    assert_eq!(service_events(&rx), vec![(true, true)]);
    acquire(&r, &c);
}
#[test]
fn discovered_before_proxy_ready_is_followed_by_provider_event() {
    let r = Runtime::new(1);
    let (c, rx) = app(&r, "watcher");
    let (p, _) = proxy(&r, "remote-static");
    r.execute(c.id, 1, Command::Use { service: service() })
        .unwrap();
    assert_eq!(service_events(&rx), vec![(false, false)]);
    r.discovery_status(service(), true);
    assert_eq!(service_events(&rx), vec![(true, false)]);
    assert!(
        r.execute(
            c.id,
            2,
            Command::AcquireService {
                service: service(),
                minor: 0
            }
        )
        .is_err()
    );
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
    assert_eq!(service_events(&rx), vec![(true, false)]);
    acquire(&r, &c);
    r.disconnect(&p);
    assert_eq!(service_events(&rx), vec![(false, false)]);
}
#[test]
fn event_only_remote_proxy_exposes_route_without_claiming_notifier() {
    let r = Runtime::new(1);
    let (c, rx) = app(&r, "watcher");
    let (tx, _) = runtime_channel(32);
    let mut doc = token_doc();
    doc.services[0].methods.clear();
    doc.services[0].fields.push(someipx_config::Field {
        e2e: None,
        name: Some("remote-value".into()),
        getter: None,
        setter: None,
        notifier: Some(0x8001),
    });
    r.execute(c.id, 0, Command::Use { service: service() })
        .unwrap();
    let period = r.used_services()[0].1;
    service_events(&rx);
    let p = r
        .attach_remote_proxy("notifier-proxy".into(), tx, &doc, period)
        .unwrap();
    r.execute(p.id, 1, Command::Provide { service: service() })
        .unwrap();
    assert_eq!(service_events(&rx), vec![(true, false)]);
    assert!(!r.local_available(&service()));
    assert!(!r.owns_event(&service(), 0x8001));
    acquire(&r, &c);
}
#[test]
fn repeated_transport_readiness_does_not_flood_status_queue() {
    let r = Runtime::new(1);
    let (_, rx) = app(&r, "observer");
    r.set_transport_ready(service(), true);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Event(Event::Service {
            transport_ready: true,
            ..
        })
    ));
    for _ in 0..1000 {
        r.set_transport_ready(service(), true)
    }
    assert!(rx.try_recv().is_err());
    r.set_transport_ready(service(), false);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Event(Event::Service {
            transport_ready: false,
            ..
        })
    ));
}
#[test]
fn publication_queue_keeps_global_limits_and_domain_fifo_without_copying_the_backlog() {
    let runtime = Runtime::new(1);
    let (owner, _rx) = app(&runtime, "publisher");
    let publisher = handle(Some(
        runtime
            .alloc_kind(
                owner.id,
                RegistrationKind::Event {
                    service: to_proto_service(&service()),
                    event: 0x8001,
                },
                None,
            )
            .unwrap(),
    ));
    runtime
        .alloc_kind(
            owner.id,
            RegistrationKind::Provide(to_proto_service(&service())),
            None,
        )
        .unwrap();
    let validity = runtime.publication_validity(publisher, &service());
    let publication = |domain: &str, payload: Payload| {
        let mut key = service();
        key.domain = domain.into();
        NetworkPublication {
            service: key,
            event: 0x8001,
            payload,
            validity: validity.clone(),
            wire_prefix: None,
            _session_memory: None,
        }
    };
    let mut queue = PublicationQueue::default();
    for n in 0..4096 {
        assert!(queue.push(publication(
            if n % 2 == 0 { "a" } else { "b" },
            vec![(n / 2) as u8].into()
        )));
    }
    assert_eq!((queue.items, queue.bytes), (4096, 4096 * 64));
    assert!(!queue.push(publication("overflow", Payload::new())));
    let other_head = queue.domains["b"]
        .front()
        .unwrap()
        .payload
        .as_slice()
        .as_ptr();
    for n in 0..2048 {
        assert_eq!(queue.pop("a").unwrap().payload.as_slice(), &[n as u8]);
    }
    assert_eq!(
        queue.domains["b"]
            .front()
            .unwrap()
            .payload
            .as_slice()
            .as_ptr(),
        other_head
    );
    assert!(!queue.domains.contains_key("a"));
    assert_eq!((queue.items, queue.bytes), (2048, 2048 * 64));
    queue.clear();
    let large: Payload = vec![0; 4 * 1024 * 1024].into();
    assert!(queue.push(publication("a", large.clone())));
    assert!(queue.push(publication("b", large)));
    assert!(!queue.push(publication("c", vec![1].into())));
    drop(queue.pop("a"));
    assert_eq!((queue.items, queue.bytes), (1, 4 * 1024 * 1024));
    assert!(queue.push(publication("c", vec![1].into())));
    runtime.disconnect(&owner);
    queue.retain(|publication| publication.validity.is_valid());
    assert_eq!((queue.items, queue.bytes), (0, 0));
    assert!(queue.domains.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn publication_wakeups_are_domain_scoped_coalesced_and_rearmed_for_backlog() {
    let runtime = Runtime::new(1);
    let (owner, _rx) = app(&runtime, "publisher");
    let publisher = handle(Some(
        runtime
            .alloc_kind(
                owner.id,
                RegistrationKind::Event {
                    service: to_proto_service(&service()),
                    event: 0x8001,
                },
                None,
            )
            .unwrap(),
    ));
    runtime
        .alloc_kind(
            owner.id,
            RegistrationKind::Provide(to_proto_service(&service())),
            None,
        )
        .unwrap();
    let wake = runtime.network_publication_wakeup("local");
    let other = runtime.network_publication_wakeup("other");
    assert!(std::sync::Arc::ptr_eq(
        &wake,
        &runtime.network_publication_wakeup("local")
    ));
    for value in 0..8 {
        runtime.publish(
            publisher,
            &service(),
            0x8001,
            None,
            vec![value].into(),
            true,
            &[],
        );
    }
    for value in 0..8 {
        // The first publish precedes arming this future. A saved permit
        // prevents a missed wakeup; taking one re-arms the remaining work.
        tokio::time::timeout(Duration::from_millis(50), wake.notified())
            .await
            .unwrap();
        let publications = runtime.take_network_publications("local", 1, usize::MAX).0;
        assert_eq!(publications.len(), 1);
        assert_eq!(publications[0].payload.as_slice(), &[value]);
    }
    assert!(
        tokio::time::timeout(Duration::ZERO, other.notified())
            .await
            .is_err()
    );
    assert!(
        runtime
            .take_network_publications("local", 1, usize::MAX)
            .0
            .is_empty()
    );
    drop(other);
    let replacement = runtime.network_publication_wakeup("replacement");
    assert!(
        !runtime
            .test_sole_shard()
            .publication_wakeups
            .contains_key("other")
    );
    runtime.forget_domain("replacement");
    assert!(
        !runtime
            .test_sole_shard()
            .publication_wakeups
            .contains_key("replacement")
    );
    drop(replacement);
}

#[test]
fn fanout_and_field_cache_share_one_payload_allocation() {
    let r = Runtime::new(1);
    let (a, ra) = app(&r, "a");
    let (b, rb) = app(&r, "b");
    r.alloc_kind(
        a.id,
        RegistrationKind::Subscribe {
            service: to_proto_service(&service()),
            events: BTreeSet::from([0x8001]),
            groups: BTreeSet::new(),
            parent_token: None,
        },
        None,
    )
    .unwrap();
    r.alloc_kind(
        b.id,
        RegistrationKind::Subscribe {
            service: to_proto_service(&service()),
            events: BTreeSet::from([0x8001]),
            groups: BTreeSet::new(),
            parent_token: None,
        },
        None,
    )
    .unwrap();
    let publisher = handle(Some(
        r.alloc_kind(
            a.id,
            RegistrationKind::Event {
                service: to_proto_service(&service()),
                event: 0x8001,
            },
            None,
        )
        .unwrap(),
    ));
    r.alloc_kind(
        a.id,
        RegistrationKind::Provide(to_proto_service(&service())),
        None,
    )
    .unwrap();
    let payload: Payload = vec![7; 64 * 1024].into();
    let ptr = payload.as_slice().as_ptr();
    r.publish(
        publisher,
        &service(),
        0x8001,
        None,
        payload.clone(),
        true,
        &[],
    );
    for rx in [ra, rb] {
        match rx.recv().unwrap() {
            ServerMessage::Event(Event::Notification { payload, .. }) => {
                assert_eq!(payload.as_slice().as_ptr(), ptr)
            }
            _ => panic!(),
        }
    }
    r.execute(
        a.id,
        1,
        Command::RegisterField {
            service: service(),
            field: 1,
            getter: Some(1),
            setter: None,
            notifier: Some(0x8002),
            initial: Some(payload),
            initial_wire_prefix: None,
        },
    )
    .unwrap();
    r.alloc_kind(
        a.id,
        RegistrationKind::Provide(to_proto_service(&service())),
        None,
    )
    .unwrap();
    assert_eq!(
        r.field_initial_values(&service(), &[0x8002])[0]
            .payload
            .as_slice()
            .as_ptr(),
        ptr
    );
}
#[test]
fn lanes_have_independent_budgets_and_control_priority() {
    let (tx, mut rx) = runtime_channel(2);
    let data = || {
        ServerMessage::Event(Event::Notification {
            subscription: None,
            service: service(),
            event: 0x8001,
            payload: vec![0; 512 * 1024].into(),
            wire_prefix: None,
        })
    };
    tx.try_send(data()).unwrap();
    tx.try_send(data()).unwrap();
    assert!(tx.try_send(data()).is_err());
    tx.try_send(ServerMessage::Result {
        id: 9,
        result: Ok(Reply::Accepted),
    })
    .unwrap();
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 9, .. }
    ));
    let (mut control, mut data) = rx.split();
    assert!(control.try_recv().is_err());
    assert!(data.try_recv().is_ok());
}
#[test]
fn reordered_operations_are_unique_and_cancel_before_call_prevents_dispatch() {
    let r = Runtime::new(1);
    let (s, rx) = app(&r, "caller");
    invoke(
        &r,
        &s,
        2,
        Command::Cancel {
            operation: 1,
            deadline_elapsed: false,
        },
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            id: 2,
            result: Ok(Reply::Accepted)
        }
    ));
    invoke(
        &r,
        &s,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 100,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            id: 1,
            result: Err(Error {
                code: ErrorCode::Cancelled,
                ..
            })
        }
    ));
    invoke(&r, &s, 1, Command::Snapshot);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            id: 1,
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            })
        }
    ));
    for id in 3..5000 {
        invoke(
            &r,
            &s,
            id,
            Command::Cancel {
                operation: id + 1,
                deadline_elapsed: false,
            },
        );
        rx.recv().unwrap();
    }
    assert!(s.0.admission.lock().highest_seen() >= 4999);
    assert!(s.0.admission.lock().pending_cancel_count() <= 4096);
    invoke(&r, &s, 2, Command::Snapshot);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            }),
            ..
        }
    ));
}
#[test]
fn scheduler_lag_metrics_are_observed_not_inferred() {
    let r = Runtime::new(1);
    for us in [100, 10000, 11000] {
        r.observe_scheduler_lag(Duration::from_micros(us));
    }
    let value = r.snapshot();
    assert_eq!(value["scheduler"]["samples"], 3);
    assert_eq!(value["scheduler"]["max_us"], 11000);
    assert_eq!(value["scheduler"]["over_10ms"], 1);
    assert_eq!(value["network_runtime"], "async_gateway");
}
#[test]
fn session_queue_byte_budget_is_reclaimed_on_receive_and_drop() {
    let (tx, mut rx) = runtime_channel(128);
    let message = || {
        ServerMessage::Event(Event::Notification {
            subscription: None,
            service: service(),
            event: 0x8001,
            payload: vec![0; 512 * 1024].into(),
            wire_prefix: None,
        })
    };
    let mut accepted = 0;
    while tx.try_send(message()).is_ok() {
        accepted += 1;
    }
    assert!(accepted < 128);
    assert!(tx.queued_bytes() <= SESSION_QUEUE_BYTES);
    rx.try_recv().unwrap();
    assert!(tx.try_send(message()).is_ok());
    drop(rx);
    assert_eq!(tx.queued_bytes(), 0);
}
#[test]
fn local_request_failure_has_unique_terminal_and_remaining_deadline() {
    let r = Runtime::new(1);
    let (client, rx) = app(&r, "caller");
    let (handler, _hrx) = app(&r, "dummy-handler");
    let tok10 = crate::shard::encode_shard_id(10, 0);
    let tok11 = crate::shard::encode_shard_id(11, 0);
    let deadline10 = r
        .global
        .mono_from_instant(Instant::now() + Duration::from_millis(30));
    r.test_sole_shard().insert_call_for_test(
        &r.global,
        someipx_protocol::call::CentralizedCallRecord {
            token: tok10,
            caller: someipx_protocol::id::SessionId(client.0.id()),
            operation: 1,
            handler: someipx_protocol::id::SessionId(handler.0.id()),
            handler_handle: HandleId(999),
            handler_is_remote: false,
            service: to_proto_service(&service()),
            method: 1,
            access_token: None,
            field_handle: None,
            field_e2e: false,
            deadline: deadline10,
            slot: someipx_protocol::call::CallSlotState::new(
                someipx_protocol::call::CallMode::RequestResponse,
                someipx_protocol::call::SendGate::NotRequired,
                someipx_protocol::time::FineMonoTime::from_mono_time(deadline10),
                false,
            ),
        },
        PendingCallResources {
            charged_bytes: 0,
            session_memory: None,
            session_call: None,
            site: CallSite {
                progress: Default::default(),
                service: Some(service()),
                method: 1,
                handle: None,
                trace_id: 0,
                origin: RequestOrigin::Unknown,
                outbound: None,
            },
            caller: std::sync::Arc::clone(&client.0),
            handler: std::sync::Arc::clone(&handler.0),
        },
    );
    assert!(r.request_remaining(tok10).unwrap() <= Duration::from_millis(30));
    r.fail_request(
        tok10,
        Error::new(ErrorCode::Transport, "connection refused"),
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Transport,
                ..
            }),
            ..
        }
    ));
    assert!(r.request_remaining(tok10).is_none());
    r.fail_request(tok10, Error::new(ErrorCode::Transport, "late duplicate"));
    assert!(rx.try_recv().is_err());
    let deadline11 = someipx_protocol::time::MonoTime::ZERO;
    r.test_sole_shard().insert_call_for_test(
        &r.global,
        someipx_protocol::call::CentralizedCallRecord {
            token: tok11,
            caller: someipx_protocol::id::SessionId(client.0.id()),
            operation: 2,
            handler: someipx_protocol::id::SessionId(handler.0.id()),
            handler_handle: HandleId(999),
            handler_is_remote: false,
            service: to_proto_service(&service()),
            method: 1,
            access_token: None,
            field_handle: None,
            field_e2e: false,
            deadline: deadline11,
            slot: someipx_protocol::call::CallSlotState::new(
                someipx_protocol::call::CallMode::RequestResponse,
                someipx_protocol::call::SendGate::NotRequired,
                someipx_protocol::time::FineMonoTime::from_mono_time(deadline11),
                false,
            ),
        },
        PendingCallResources {
            charged_bytes: 0,
            session_memory: None,
            session_call: None,
            site: CallSite {
                progress: Default::default(),
                service: Some(service()),
                method: 1,
                handle: None,
                trace_id: 0,
                origin: RequestOrigin::Unknown,
                outbound: None,
            },
            caller: std::sync::Arc::clone(&client.0),
            handler: std::sync::Arc::clone(&handler.0),
        },
    );
    assert!(r.request_remaining(tok11).is_none());
    r.fail_request(tok11, Error::new(ErrorCode::Transport, "late failure"));
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Timeout,
                ..
            }),
            ..
        }
    ));
}
#[test]
fn snapshot_objects_are_bounded_redacted_and_track_recovery() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "provider");
    let (b, _) = app(&r, "consumer");
    let secret = b"SECRET_FIELD_PAYLOAD_NEVER_EXPORT".to_vec();
    r.execute(
        a.id,
        1,
        Command::RegisterField {
            service: service(),
            field: 1,
            getter: Some(1),
            setter: None,
            notifier: Some(0x8001),
            initial: Some(secret.into()),
            initial_wire_prefix: None,
        },
    )
    .unwrap();
    let Reply::Handle { handle } = r
        .alloc_kind(
            b.id,
            RegistrationKind::Subscribe {
                service: to_proto_service(&service()),
                events: BTreeSet::from([0x8001]),
                groups: BTreeSet::new(),
                parent_token: None,
            },
            None,
        )
        .unwrap()
    else {
        panic!()
    };
    r.discovery_status(service(), true);
    r.set_transport_ready(service(), true);
    r.network_subscription_status(&service(), &[0x8001], SubscriptionState::Active, None);
    let snapshot = r.snapshot();
    let encoded = serde_json::to_string(&snapshot).unwrap();
    assert!(!encoded.contains("SECRET_FIELD"));
    assert!(!encoded.contains("83,69,67,82,69,84"));
    assert_eq!(snapshot["objects"]["services"][0]["transport_ready"], true);
    assert_eq!(snapshot["objects"]["subscriptions"][0]["handle"], handle);
    assert_eq!(snapshot["objects"]["subscriptions"][0]["state"], "Active");
    r.discovery_status(service(), false);
    let snapshot = r.snapshot();
    assert_eq!(snapshot["objects"]["services"][0]["transport_ready"], false);
    assert_eq!(
        snapshot["objects"]["subscriptions"][0]["state"],
        "WaitingService"
    );
    r.discovery_status(service(), true);
    r.set_transport_ready(service(), true);
    assert_eq!(
        r.snapshot()["objects"]["services"][0]["transport_ready"],
        true
    );
    for i in 1..300 {
        let mut key = service();
        key.instance_id = i;
        r.discovered(key.clone(), 0, true).unwrap();
        r.discovery_status(key, true);
    }
    let snapshot = r.snapshot();
    assert_eq!(
        snapshot["objects"]["services"].as_array().unwrap().len(),
        256
    );
    assert!(snapshot["truncated"]["services"].as_u64().unwrap() > 0);
    assert!(serde_json::to_vec(&snapshot).unwrap().len() < MAX_FRAME);
    r.shutdown();
    assert_eq!(r.snapshot()["core_ready"], false);
}
#[test]
fn retired_service_and_domain_state_does_not_accumulate_history() {
    let r = Runtime::new(1);
    let (owner, rx) = app(&r, "owner");
    r.set_domain_online("still-configured", false);
    let mut previous_epoch = 0;
    for index in 0..1024 {
        let mut key = service();
        key.domain = format!("removed-{index}");
        // Unknown/withdrawn traffic must not create permanent false rows.
        r.discovery_status(key.clone(), false);
        assert!(r.test_sole_shard().registry.discovery_map().is_empty());
        r.discovered(key.clone(), 0, true).unwrap();
        r.discovery_status(key.clone(), true);
        assert_eq!(r.test_sole_shard().registry.discovery_map().len(), 1);
        let method = handle(
            r.execute(
                owner.id,
                1,
                Command::RegisterMethod {
                    service: key.clone(),
                    method: 1,
                },
            )
            .unwrap(),
        );
        let offer = handle(
            r.execute(
                owner.id,
                2,
                Command::Provide {
                    service: key.clone(),
                },
            )
            .unwrap(),
        );
        let used = handle(
            r.execute(
                owner.id,
                3,
                Command::Use {
                    service: key.clone(),
                },
            )
            .unwrap(),
        );
        let epoch = r.provider_generation(&key);
        assert_ne!(epoch, previous_epoch);
        previous_epoch = epoch;
        r.set_domain_online(&key.domain, false);
        r.execute(owner.id, 4, Command::Release { handle: offer })
            .unwrap();
        assert!(
            r.test_sole_shard()
                .registry
                .suspended_services()
                .contains(&to_proto_service(&key)),
            "temporary outage preserves an active Use"
        );
        r.execute(owner.id, 5, Command::Release { handle: method })
            .unwrap();
        r.execute(owner.id, 6, Command::Release { handle: used })
            .unwrap();
        r.discovered(key.clone(), 0, false).unwrap();
        r.discovery_status(key.clone(), false);
        r.forget_domain(&key.domain);
        assert!(r.test_sole_shard().registry.discovery_map().is_empty());
        assert!(
            r.test_sole_shard()
                .registry
                .transport_ready_map()
                .is_empty()
        );
        assert!(r.test_sole_shard().registry.found().is_empty());
        assert!(
            r.test_sole_shard()
                .registry
                .service_incarnations()
                .is_empty()
        );
        assert!(r.test_sole_shard().registry.suspended_services().is_empty());
        assert!(r.test_sole_shard().registry.live_services().is_empty());
        assert!(r.test_sole_shard().registry.service_interests().is_empty());
        assert_eq!(r.test_sole_shard().registry.offline_domains().len(), 1);
        assert!(
            r.test_sole_shard()
                .registry
                .offline_domains()
                .contains("still-configured")
        );
        assert_eq!(
            r.connections().snapshot()["interface_recovery_in_progress"],
            0
        );
        while rx.try_recv().is_ok() {}
    }
    r.forget_domain("still-configured");
    assert!(r.test_sole_shard().registry.offline_domains().is_empty());
    assert!(r.test_sole_shard().registry.registrations().is_empty());
}
#[test]
fn discovery_version_change_revokes_old_access_before_new_minor_is_visible() {
    let runtime = Runtime::new(1);
    let (provider, _provider_events) = proxy(&runtime, "remote-provider");
    let (client, _client_events) = app(&runtime, "client");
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
    runtime.discovered(service(), 1, true).unwrap();
    runtime.discovery_status(service(), true);
    let old = handle(
        runtime
            .execute(
                client.id,
                1,
                Command::AcquireService {
                    service: service(),
                    minor: 1,
                },
            )
            .unwrap(),
    );
    runtime.discovered(service(), 2, true).unwrap();
    assert_eq!(runtime.service_minor(&service()), Some(2));
    assert!(runtime.access_service(client.id, old).is_err());
    assert_eq!(
        runtime
            .execute(
                client.id,
                2,
                Command::AcquireService {
                    service: service(),
                    minor: 2
                }
            )
            .unwrap_err()
            .code,
        ErrorCode::Unavailable
    );
    // Only the caller's accepted replacement route re-enables access.
    runtime.discovery_status(service(), true);
    let new = handle(
        runtime
            .execute(
                client.id,
                3,
                Command::AcquireService {
                    service: service(),
                    minor: 2,
                },
            )
            .unwrap(),
    );
    runtime.discovered(service(), 1, false).unwrap();
    runtime.discovered(service(), 2, true).unwrap();
    assert_eq!(runtime.access_service(client.id, new).unwrap(), service());
    runtime.discovered(service(), 2, false).unwrap();
    assert!(runtime.access_service(client.id, new).is_err());
}
#[test]
fn discovery_admission_and_find_replay_share_one_bounded_current_version() {
    let runtime = Runtime::new(1);
    let (owner, events) = app(&runtime, "discovery-owner");
    let target = service();
    invoke(
        &runtime,
        &owner,
        1,
        Command::Find {
            domain: target.domain.clone(),
            service_id: target.service_id,
            instance_id: None,
            major: None,
            minor: None,
        },
    );
    assert!(matches!(events.recv(), Some(ServerMessage::Result { .. })));
    // Other admitted identities fill the shared cache without flooding this query.
    for instance in 0..MAX_DISCOVERED_SERVICES {
        let mut other = target.clone();
        other.service_id += 1;
        other.instance_id = instance as u16;
        runtime.discovered(other, 1, true).unwrap();
    }
    let error = runtime.discovered(target.clone(), 2, true).unwrap_err();
    assert_eq!(error.code, ErrorCode::ResourceExhausted);
    assert!(events.try_recv().is_err());
    assert!(
        !runtime
            .test_sole_shard()
            .registry
            .found()
            .contains_key(&to_proto_service(&target))
    );
    // A later Find cannot report a rejected announcement either.
    invoke(
        &runtime,
        &owner,
        2,
        Command::Find {
            domain: target.domain.clone(),
            service_id: target.service_id,
            instance_id: None,
            major: None,
            minor: None,
        },
    );
    assert!(matches!(events.recv(), Some(ServerMessage::Result { .. })));
    assert!(events.try_recv().is_err());
    let (released, minor) = {
        let shard = runtime.test_sole_shard();
        let (k, v) = shard.registry.found().first_key_value().unwrap();
        (from_proto_service(k), *v)
    };
    runtime.discovered(released, minor, false).unwrap();
    runtime.discovered(target.clone(), 2, true).unwrap();
    assert!(matches!(
        events.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 2,
            available: true,
            ..
        }))
    ));
    assert_eq!(runtime.discovery_capacity(), 0);
    // Updating an existing identity needs no new slot. All queries observe
    // the old version disappearing before the replacement is announced.
    runtime.discovered(target.clone(), 3, true).unwrap();
    assert!(matches!(
        events.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 2,
            available: false,
            ..
        }))
    ));
    assert!(matches!(
        events.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 3,
            available: true,
            ..
        }))
    ));
    runtime.discovered(target.clone(), 2, false).unwrap();
    runtime.discovered(target.clone(), 3, true).unwrap();
    assert!(events.try_recv().is_err());
    let (later, replay) = app(&runtime, "later-find");
    invoke(
        &runtime,
        &later,
        1,
        Command::Find {
            domain: target.domain.clone(),
            service_id: target.service_id,
            instance_id: None,
            major: None,
            minor: None,
        },
    );
    assert!(matches!(
        replay.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 3,
            available: true,
            ..
        }))
    ));
    assert!(matches!(replay.recv(), Some(ServerMessage::Result { .. })));
    assert!(replay.try_recv().is_err());
    runtime.discovered(target.clone(), 3, false).unwrap();
    assert!(matches!(
        events.recv(),
        Some(ServerMessage::Event(Event::Discovered {
            minor: 3,
            available: false,
            ..
        }))
    ));
    assert_eq!(runtime.discovery_capacity(), 1);
}
#[test]
fn wildcard_find_metadata_is_owned_and_does_not_route() {
    let r = Runtime::new(1);
    let (a, rx) = app(&r, "consumer");
    invoke(
        &r,
        &a,
        1,
        Command::Find {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: None,
            major: None,
            minor: Some(2),
        },
    );
    let ServerMessage::Result {
        result: Ok(Reply::Handle { handle }),
        ..
    } = rx.recv().unwrap()
    else {
        panic!()
    };
    assert_eq!(r.discovery_queries().len(), 1);
    let mut found = service();
    found.instance_id = 22;
    found.major = 7;
    r.discovered(found.clone(), 1, true).unwrap();
    assert!(rx.try_recv().is_err());
    r.discovered(found.clone(), 2, true).unwrap();
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Event(Event::Discovered {
            minor: 2,
            available: true,
            ..
        })
    ));
    assert!(!r.available(&found));
    invoke(&r, &a, 2, Command::Release { handle });
    rx.recv().unwrap();
    assert!(r.discovery_queries().is_empty());
    r.discovered(found, 2, false).unwrap();
    assert!(rx.try_recv().is_err());
    let doc = someipx_config::ConfigDocument::parse("observer", "schema_version=1").unwrap();
    let (tx, observer_rx) = sync_channel(4);
    let observer = r.attach_configured("observer".into(), tx, &doc).unwrap();
    invoke(
        &r,
        &observer,
        1,
        Command::Find {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: None,
            major: None,
            minor: None,
        },
    );
    assert!(matches!(
        observer_rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::NotOwner,
                ..
            }),
            ..
        }
    ));
}
#[test]
fn withdrawal_blocks_proxy_before_worker_removal() {
    let r = Runtime::new(1);
    let (remote, _) = proxy(&r, "remote-test");
    let (client, rx) = app(&r, "client");
    r.alloc_kind(
        remote.id,
        RegistrationKind::Method {
            service: to_proto_service(&service()),
            method: 1,
        },
        None,
    )
    .unwrap();
    r.alloc_kind(
        remote.id,
        RegistrationKind::Provide(to_proto_service(&service())),
        None,
    )
    .unwrap();
    r.discovery_status(service(), false);
    r.set_transport_ready(service(), true);
    assert!(!r.ready(&service()));
    assert!(!r.available(&service()));
    while rx.try_recv().is_ok() {}
    invoke(
        &r,
        &client,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Unavailable,
                ..
            }),
            ..
        }
    ));
    assert!(r.test_sole_shard().calls.is_empty());
    r.discovery_status(service(), true);
    assert!(r.available(&service()));
}
#[test]
fn centralized_calls_scale_past_old_counts_and_enforce_byte_budget() {
    let r = Runtime::new(1);
    let (a, rx) = app(&r, "a");
    let (p, _prx) = app(&r, "p");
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
    // >128 and >1024 ordinary calls must not be capped by the removed count limits.
    for seq in 1..=1025u64 {
        let token = crate::shard::encode_shard_id(seq, 0);
        let dl = r
            .global
            .mono_from_instant(Instant::now() + Duration::from_secs(10));
        r.test_sole_shard().insert_call_for_test(
            &r.global,
            someipx_protocol::call::CentralizedCallRecord {
                token,
                caller: someipx_protocol::id::SessionId(a.0.id()),
                operation: seq,
                handler: someipx_protocol::id::SessionId(p.0.id()),
                handler_handle: HandleId(1),
                handler_is_remote: false,
                service: to_proto_service(&service()),
                method: 1,
                access_token: None,
                field_handle: None,
                field_e2e: false,
                deadline: dl,
                slot: someipx_protocol::call::CallSlotState::new(
                    someipx_protocol::call::CallMode::RequestResponse,
                    someipx_protocol::call::SendGate::NotRequired,
                    someipx_protocol::time::FineMonoTime::from_mono_time(dl),
                    false,
                ),
            },
            PendingCallResources {
                charged_bytes: 0,
                session_memory: None,
                session_call: None,
                site: CallSite {
                    progress: Default::default(),
                    service: Some(service()),
                    method: 1,
                    handle: None,
                    trace_id: 0,
                    origin: RequestOrigin::Unknown,
                    outbound: None,
                },
                caller: std::sync::Arc::clone(&a.0),
                handler: std::sync::Arc::clone(&p.0),
            },
        );
    }
    assert_eq!(r.test_sole_shard().calls.len(), 1025);
    assert!(r.test_sole_shard().calls_lease.used() > 0);
    // Drain admitted count-growth proof, then simulate byte budget exhaustion.
    for seq in 1..=1025u64 {
        let token = crate::shard::encode_shard_id(seq, 0);
        assert!(r.test_sole_shard().remove_call(&r.global, token).is_some());
    }
    assert_eq!(r.test_sole_shard().calls_lease.used(), 0);
    assert_eq!(r.global.calls_quota.leased(), 0);
    r.global
        .calls_quota
        .set_leased_for_test(CENTRALIZED_CALLS_MEMORY_BYTES);
    while rx.try_recv().is_ok() {}
    invoke(
        &r,
        &a,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::ResourceExhausted,
                ..
            }),
            ..
        }
    ));
    assert!(r.test_sole_shard().calls.is_empty());
    r.global.calls_quota.set_leased_for_test(0);
    let Reply::Snapshot { value } = r.observer_snapshot(99).unwrap() else {
        panic!("snapshot");
    };
    assert_eq!(
        value["capacity"]["centralized_calls_bytes_limit"],
        CENTRALIZED_CALLS_MEMORY_BYTES
    );
    assert!(value["capacity"].get("pending_total").is_none());
    assert!(value["capacity"].get("pending_per_application").is_none());
    assert!(value["capacity"].get("resources_total").is_none());
    assert!(value["capacity"].get("resources_per_application").is_none());
    assert_eq!(
        value["capacity"]["outbound_pending_per_peer"],
        OUTBOUND_PENDING_CALLS
    );
    assert_eq!(
        value["capacity"]["callback_probe_history"],
        CALLBACK_PROBE_HISTORY
    );
}
#[test]
fn registry_scales_past_old_counts_and_enforces_byte_budget() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "a");
    let mut handles = Vec::with_capacity(4097);
    for _ in 0..4097 {
        let Reply::Handle { handle } = r
            .alloc_kind(
                a.id,
                RegistrationKind::Use(to_proto_service(&service())),
                None,
            )
            .unwrap()
        else {
            panic!("handle");
        };
        handles.push(handle);
    }
    assert_eq!(r.test_sole_shard().registry.registrations().len(), 4097);
    let used = r.test_sole_shard().registry_lease.used();
    let leased = r.global.registry_quota.leased();
    assert!(used > 0 && used < REGISTRY_MEMORY_BYTES);
    let saved_reserved = r.test_sole_shard().registry_lease.reserved();
    // Exhaust both the shard's remaining slack and the global ceiling so the next alloc fails.
    r.global
        .registry_quota
        .set_leased_for_test(REGISTRY_MEMORY_BYTES);
    let slack = saved_reserved - used;
    let mut filler = Vec::new();
    while r.test_sole_shard().registry_lease.used() + 64 <= saved_reserved {
        if let Ok(Reply::Handle { handle }) = r.alloc_kind(
            a.id,
            RegistrationKind::Use(to_proto_service(&service())),
            None,
        ) {
            filler.push(handle);
        } else {
            break;
        }
    }
    let _ = slack;
    assert_eq!(
        r.alloc_kind(
            a.id,
            RegistrationKind::Use(to_proto_service(&service())),
            None,
        )
        .unwrap_err()
        .code,
        ErrorCode::ResourceExhausted
    );
    r.global.registry_quota.set_leased_for_test(leased);
    for h in filler.into_iter().chain(handles) {
        assert!(r.remove_resource(h, "test_release"));
    }
    assert_eq!(r.test_sole_shard().registry_lease.used(), 0);
    assert_eq!(r.global.registry_quota.leased(), 0);
    // Verify disconnect also returns registry bytes to zero.
    r.alloc_kind(
        a.id,
        RegistrationKind::Use(to_proto_service(&service())),
        None,
    )
    .unwrap();
    assert!(r.test_sole_shard().registry_lease.used() > 0);
    r.disconnect(&a);
    assert_eq!(r.test_sole_shard().registry_lease.used(), 0);
    assert_eq!(r.global.registry_quota.leased(), 0);
}
#[test]
fn callback_probe_history_is_bounded_independently() {
    let r = Runtime::new(1);
    let (caller, _crx) = app(&r, "caller");
    let (tx, _hrx) = sync_channel(CALLBACK_PROBE_HISTORY + 16);
    let handler = r.attach("handler".into(), tx).unwrap();
    handler
        .0
        .require_service_tokens
        .store(true, std::sync::atomic::Ordering::Release);
    for i in 1..=(CALLBACK_PROBE_HISTORY as u64 + 5) {
        let dl = r
            .global
            .mono_from_instant(Instant::now() + Duration::from_secs(1));
        let rec = someipx_protocol::call::CentralizedCallRecord {
            token: i,
            caller: someipx_protocol::id::SessionId(caller.0.id()),
            operation: i,
            handler: someipx_protocol::id::SessionId(handler.0.id()),
            handler_handle: HandleId(1),
            handler_is_remote: false,
            service: to_proto_service(&service()),
            method: 1,
            access_token: None,
            field_handle: None,
            field_e2e: false,
            deadline: dl,
            slot: someipx_protocol::call::CallSlotState::new(
                someipx_protocol::call::CallMode::RequestResponse,
                someipx_protocol::call::SendGate::NotRequired,
                someipx_protocol::time::FineMonoTime::from_mono_time(dl),
                false,
            ),
        };
        let res = PendingCallResources {
            charged_bytes: 0,
            session_memory: None,
            session_call: None,
            site: CallSite {
                progress: Default::default(),
                service: Some(service()),
                method: 1,
                handle: None,
                trace_id: i,
                origin: RequestOrigin::Unknown,
                outbound: None,
            },
            caller: std::sync::Arc::clone(&caller.0),
            handler: std::sync::Arc::clone(&handler.0),
        };
        r.test_sole_shard().finish_call(
            &r.global,
            &rec,
            &res,
            Err(Error::new(ErrorCode::Timeout, "timeout")),
            "timeout",
        );
    }
    let probes = handler.0.callback_probes.lock();
    assert_eq!(probes.len(), CALLBACK_PROBE_HISTORY);
    assert_eq!(probes.front().copied(), Some(6));
}
#[test]
fn session_queue_distinguishes_items_bytes_oversize_and_isolates_recovery() {
    let r = Runtime::new(1);
    let (slow_tx, slow_rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let slow = r.attach("slow".into(), slow_tx).unwrap();
    let (healthy_tx, _healthy_rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let healthy = r.attach("healthy".into(), healthy_tx).unwrap();
    let small_invocation = |id| {
        ServerMessage::Event(Event::Invocation {
            timing_ns: None,
            context: Box::new(RequestContext::default()),
            token: id,
            service: service(),
            method: 1,
            payload: vec![1u8; 23].into(),
            fire_and_forget: false,
            wire_prefix: None,
        })
    };
    for i in 1..=SESSION_QUEUE_ITEMS as u64 {
        r.try_send(&slow, small_invocation(i)).unwrap();
    }
    let err = r.try_send(&slow, small_invocation(999)).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert_eq!(err.resource_cause, Some(ResourceCause::ItemsExhausted));
    assert!(slow.0.rejections.has_active());
    assert!(!healthy.0.rejections.has_active());

    // Sending to a healthy session or the slow session's control lane must not clear it.
    r.try_send(&healthy, small_invocation(1)).unwrap();
    r.try_send(
        &slow,
        ServerMessage::Result {
            id: 1,
            result: Ok(Reply::Accepted),
        },
    )
    .unwrap();
    assert!(slow.0.rejections.has_active());

    // Draining slow's data lane and succeeding clears only slow's rejection.
    let mut slow_rx = slow_rx;
    while slow_rx.try_recv().is_ok() {}
    r.try_send(&slow, small_invocation(1000)).unwrap();
    assert!(!slow.0.rejections.has_active());

    // Large payloads hit BytesExhausted; > SESSION_QUEUE_BYTES hits SingleItemTooLarge.
    let (bytes_tx, bytes_rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let bytes_app = r.attach("bytes".into(), bytes_tx).unwrap();
    let big = |n| {
        ServerMessage::Event(Event::Notification {
            subscription: None,
            service: service(),
            event: 0x8001,
            payload: vec![0u8; n].into(),
            wire_prefix: None,
        })
    };
    let mut accepted = 0;
    loop {
        match r.try_send(&bytes_app, big(512 * 1024)) {
            Ok(()) => accepted += 1,
            Err(e) => {
                assert_eq!(e.resource_cause, Some(ResourceCause::BytesExhausted));
                break;
            }
        }
    }
    assert!(accepted < SESSION_QUEUE_ITEMS);
    let oversize = r
        .try_send(&bytes_app, big(SESSION_QUEUE_BYTES + 1))
        .unwrap_err();
    assert_eq!(
        oversize.resource_cause,
        Some(ResourceCause::SingleItemTooLarge)
    );
    drop(bytes_rx);
}
#[test]
fn invocation_admission_reports_full_and_closed_without_false_ff_acceptance() {
    for remote_ff in [false, true] {
        for local_rr in [false, true] {
            if remote_ff && local_rr {
                continue;
            }
            for closed in [false, true] {
                let r = Runtime::new(1);
                let (caller, caller_rx) = app(&r, "caller");
                let (tx, provider_rx) = sync_channel(1);
                let fill = tx.clone();
                let provider = if remote_ff {
                    r.execute(caller.id, 1, Command::Use { service: service() })
                        .unwrap();
                    let period = r.used_services()[0].1;
                    r.attach_remote_proxy("provider".into(), tx, &token_doc(), period)
                        .unwrap()
                } else {
                    r.attach("provider".into(), tx).unwrap()
                };
                let method = if remote_ff { 2 } else { 1 };
                r.execute(
                    provider.id,
                    1,
                    Command::RegisterMethod {
                        service: service(),
                        method,
                    },
                )
                .unwrap();
                r.execute(provider.id, 2, Command::Provide { service: service() })
                    .unwrap();
                while provider_rx.try_recv().is_ok() {}
                while caller_rx.try_recv().is_ok() {}
                let mut provider_rx = Some(provider_rx);
                if closed {
                    drop(provider_rx.take());
                } else {
                    fill.try_send(ServerMessage::Event(Event::Notification {
                        subscription: None,
                        service: service(),
                        event: 0x8001,
                        payload: vec![7].into(),
                        wire_prefix: None,
                    }))
                    .unwrap();
                }
                let call = || Command::Call {
                    service: service(),
                    method,
                    payload: vec![1].into(),
                    timeout_ms: 5000,
                    fire_and_forget: !local_rr,
                    wire_prefix: None,
                };
                invoke(&r, &caller, 1, call());
                let expected = if closed {
                    ErrorCode::Disconnected
                } else {
                    ErrorCode::ResourceExhausted
                };
                assert!(
                    matches!(caller_rx.recv().unwrap(), ServerMessage::Result { id: 1, result: Err(Error { code, .. }) } if code == expected)
                );
                assert!(r.test_sole_shard().calls.is_empty());
                assert!(caller_rx.try_recv().is_err());
                if let Some(rx) = provider_rx.as_ref() {
                    while let Ok(message) = rx.try_recv() {
                        assert!(!matches!(
                            message,
                            ServerMessage::Event(Event::Invocation { .. })
                        ));
                    }
                }
                r.expire();
                assert_eq!(
                    r.global.sessions.read().apps.contains_key(&provider.id),
                    !closed
                );
                if !closed {
                    // Temporary backpressure rejects only this invocation.
                    // Once capacity returns the original registration works.
                    while caller_rx.try_recv().is_ok() {}
                    invoke(&r, &caller, 2, call());
                    let rx = provider_rx.as_ref().unwrap();
                    let token = loop {
                        if let ServerMessage::Event(Event::Invocation { token, .. }) =
                            rx.recv().unwrap()
                        {
                            break token;
                        }
                    };
                    if remote_ff {
                        assert!(caller_rx.try_recv().is_err());
                        r.complete_send(token, Ok(()));
                    } else if local_rr {
                        r.execute(
                            provider.id,
                            3,
                            Command::Reply {
                                confirm: true,
                                sdk_failure: None,
                                timing: None,
                                token,
                                message_type: message_type::RESPONSE,
                                return_code: return_code::OK,
                                payload: vec![2].into(),
                                wire_prefix: None,
                            },
                        )
                        .unwrap();
                    }
                    let result = caller_rx.recv().unwrap();
                    if local_rr {
                        assert!(
                            matches!(result, ServerMessage::Result { id: 2, result: Ok(Reply::Response { payload, .. }) } if payload.as_slice() == [2])
                        );
                    } else {
                        assert!(matches!(
                            result,
                            ServerMessage::Result {
                                id: 2,
                                result: Ok(Reply::Accepted)
                            }
                        ));
                    }
                    assert!(caller_rx.try_recv().is_err());
                    assert!(r.test_sole_shard().calls.is_empty());
                }
                // A failed/closed handler cannot damage another owner's
                // method or protection Event on the same service.
                let (other, other_rx) = app(&r, "other");
                r.execute(
                    other.id,
                    1,
                    Command::RegisterMethod {
                        service: service(),
                        method: 3,
                    },
                )
                .unwrap();
                let event = handle(
                    r.execute(
                        other.id,
                        2,
                        Command::RegisterEvent {
                            service: service(),
                            event: 0x8001,
                        },
                    )
                    .unwrap(),
                );
                r.execute(other.id, 3, Command::Provide { service: service() })
                    .unwrap();
                r.execute(
                    caller.id,
                    3,
                    Command::Subscribe {
                        service: service(),
                        events: vec![0x8001],
                    },
                )
                .unwrap();
                while caller_rx.try_recv().is_ok() {}
                while other_rx.try_recv().is_ok() {}
                invoke(
                    &r,
                    &caller,
                    3,
                    Command::Call {
                        service: service(),
                        method: 3,
                        payload: vec![3].into(),
                        timeout_ms: 5000,
                        fire_and_forget: true,
                        wire_prefix: None,
                    },
                );
                assert!(matches!(
                    caller_rx.recv().unwrap(),
                    ServerMessage::Result {
                        id: 3,
                        result: Ok(Reply::Accepted)
                    }
                ));
                assert!(matches!(
                    other_rx.recv().unwrap(),
                    ServerMessage::Event(Event::Invocation { method: 3, .. })
                ));
                r.execute(
                    other.id,
                    4,
                    Command::Publish {
                        handle: event,
                        payload: vec![9].into(),
                        wire_prefix: None,
                    },
                )
                .unwrap();
                assert!(
                    matches!(caller_rx.recv().unwrap(), ServerMessage::Event(Event::Notification { payload, .. }) if payload.as_slice() == [9])
                );
                assert!(r.test_sole_shard().calls.is_empty());
            }
        }
    }
}
#[test]
fn remote_ff_waits_for_local_send_result_and_has_one_terminal() {
    let r = Runtime::new(1);
    let (remote, rr) = proxy(&r, "remote-test");
    let (client, cr) = app(&r, "client");
    r.alloc_kind(
        remote.id,
        RegistrationKind::Method {
            service: to_proto_service(&service()),
            method: 1,
        },
        None,
    )
    .unwrap();
    r.alloc_kind(
        remote.id,
        RegistrationKind::Provide(to_proto_service(&service())),
        None,
    )
    .unwrap();
    for (id, outcome) in [
        (
            1,
            Err(Error::new(ErrorCode::Transport, "injected send failure")),
        ),
        (2, Ok(())),
    ] {
        invoke(
            &r,
            &client,
            id,
            Command::Call {
                service: service(),
                method: 1,
                payload: vec![].into(),
                timeout_ms: 1000,
                fire_and_forget: true,
                wire_prefix: None,
            },
        );
        assert!(cr.try_recv().is_err());
        let ServerMessage::Event(Event::Invocation { token, .. }) = rr.recv().unwrap() else {
            panic!()
        };
        let success = outcome.is_ok();
        r.complete_send(token, outcome);
        let ServerMessage::Result { result, .. } = cr.recv().unwrap() else {
            panic!()
        };
        if success {
            assert!(matches!(result, Ok(Reply::Accepted)));
        } else {
            assert!(matches!(
                result,
                Err(Error {
                    code: ErrorCode::Transport,
                    ..
                })
            ));
        }
        r.complete_send(token, Ok(()));
        assert!(cr.try_recv().is_err());
    }
}
#[test]
fn cooperative_offer_requires_all_declared_methods_and_field_initial_values() {
    let r = Runtime::new(1);
    let mut doc = token_doc();
    doc.services[0].fields.push(someipx_config::Field {
        e2e: None,
        name: Some("value".into()),
        getter: None,
        setter: None,
        notifier: Some(0x8001),
    });
    let (a, _) = app_configured(&r, "part-one", &doc);
    let (b, _) = app_configured(&r, "part-two", &doc);
    r.execute(
        a.id,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    )
    .unwrap();
    r.execute(a.id, 2, Command::Provide { service: service() })
        .unwrap();
    assert!(!r.local_available(&service()));
    assert!(r.offered_services().is_empty());
    r.execute(
        b.id,
        3,
        Command::RegisterMethod {
            service: service(),
            method: 2,
        },
    )
    .unwrap();
    r.execute(b.id, 4, Command::Provide { service: service() })
        .unwrap();
    assert!(!r.local_available(&service()));
    let field = handle(
        r.execute(
            b.id,
            5,
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: None,
                setter: None,
                notifier: Some(0x8001),
                initial: None,
                initial_wire_prefix: None,
            },
        )
        .unwrap(),
    );
    assert!(!r.local_available(&service()));
    r.execute(
        b.id,
        6,
        Command::UpdateField {
            handle: field,
            payload: vec![42].into(),
            notify: true,
            wire_prefix: None,
        },
    )
    .unwrap();
    assert!(r.local_available(&service()));
    assert_eq!(
        r.offered_services()
            .iter()
            .map(|(service, _)| service.clone())
            .collect::<Vec<_>>(),
        vec![service()]
    );
    r.disconnect(&b);
    assert!(!r.local_available(&service()));
    assert!(r.offered_services().is_empty());
}
#[test]
fn remote_proxy_cannot_complete_or_preserve_a_local_offer() {
    for field in [
        None,
        Some((Some(2), None)),
        Some((None, Some(0x8001))),
        Some((Some(2), Some(0x8001))),
    ] {
        let r = Runtime::new(1);
        let mut local_doc = token_doc();
        local_doc.services[0]
            .methods
            .retain(|method| method.id == 1 || field.is_none_or(|(getter, _)| getter.is_some()));
        for method in &mut local_doc.services[0].methods {
            method.fire_and_forget = false;
        }
        if let Some((getter, notifier)) = field {
            local_doc.services[0].fields.push(someipx_config::Field {
                e2e: None,
                name: Some("required".into()),
                getter,
                setter: None,
                notifier,
            });
        }
        local_doc.services[0].events.push(someipx_config::Event {
            e2e: None,
            id: 0x8002,
            transport: someipx_config::Transport::Udp,
            groups: vec![],
            tp_separation_time_us: None,
        });
        let mut proxy_doc = local_doc.clone();
        proxy_doc.services[0]
            .methods
            .retain(|method| method.id != 1);
        proxy_doc.services[0]
            .events
            .retain(|event| field.is_some_and(|(_, notifier)| notifier == Some(event.id)));
        let (tx, _local_rx) = sync_channel(128);
        let local = r.attach_configured("local".into(), tx, &local_doc).unwrap();
        let (user, user_rx) = app(&r, "user");
        r.execute(user.id, 1, Command::Use { service: service() })
            .unwrap();
        let period = r.used_services()[0].1;
        let (tx, _proxy_rx) = sync_channel(128);
        let proxy = r
            .attach_remote_proxy("proxy".into(), tx, &proxy_doc, period)
            .unwrap();
        r.execute(
            local.id,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 1,
            },
        )
        .unwrap();
        let publisher = handle(
            r.execute(
                local.id,
                2,
                Command::RegisterEvent {
                    service: service(),
                    event: 0x8002,
                },
            )
            .unwrap(),
        );
        r.execute(local.id, 3, Command::Provide { service: service() })
            .unwrap();
        let register = |initial| match field {
            None => Command::RegisterMethod {
                service: service(),
                method: 2,
            },
            Some((getter, notifier)) => Command::RegisterField {
                service: service(),
                field: 1,
                getter,
                setter: None,
                notifier,
                initial,
                initial_wire_prefix: None,
            },
        };
        let remote_capability = handle(
            r.execute(proxy.id, 1, register(Some(vec![77].into())))
                .unwrap(),
        );
        r.execute(proxy.id, 2, Command::Provide { service: service() })
            .unwrap();
        assert!(
            r.available(&service()),
            "remote route remains independently usable"
        );
        assert!(!r.local_available(&service()));
        assert!(r.offered_services().is_empty());
        r.execute(
            user.id,
            2,
            Command::Subscribe {
                service: service(),
                events: vec![0x8002],
            },
        )
        .unwrap();
        while user_rx.try_recv().is_ok() {}
        assert!(
            matches!(
                r.execute(
                    local.id,
                    20,
                    Command::Publish {
                        handle: publisher,
                        payload: vec![99].into(),
                        wire_prefix: None,
                    }
                ),
                Err(Error {
                    code: ErrorCode::Unavailable,
                    ..
                })
            ),
            "an independent remote route cannot enable an incomplete local publisher"
        );
        assert!(
            r.take_network_publications("local", usize::MAX, usize::MAX)
                .0
                .is_empty()
        );
        assert!(user_rx.try_recv().is_err());
        r.execute(
            proxy.id,
            3,
            Command::Release {
                handle: remote_capability,
            },
        )
        .unwrap();
        let local_capability = handle(r.execute(local.id, 4, register(None)).unwrap());
        if field.is_some() {
            assert!(
                r.offered_services().is_empty(),
                "required local current value is missing"
            );
            r.execute(
                local.id,
                5,
                Command::UpdateField {
                    handle: local_capability,
                    payload: vec![42].into(),
                    notify: false,
                    wire_prefix: None,
                },
            )
            .unwrap();
        }
        let first = r.offered_services()[0].1;
        r.execute(
            local.id,
            6,
            Command::Publish {
                handle: publisher,
                payload: vec![1].into(),
                wire_prefix: None,
            },
        )
        .unwrap();
        let queued = r
            .take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .pop()
            .unwrap();
        let initial = r.field_initial_values(&service(), &[0x8001]).pop();
        if field.is_some_and(|(_, notifier)| notifier.is_some()) {
            assert_eq!(initial.as_ref().unwrap().payload.as_slice(), &[42]);
        }
        r.execute(
            local.id,
            7,
            Command::Release {
                handle: local_capability,
            },
        )
        .unwrap();
        assert!(r.offered_services().is_empty());
        assert!(!queued.validity.is_valid());
        if let Some(initial) = initial {
            assert!(!initial.validity.is_valid());
        }
        let remote_capability = handle(
            r.execute(proxy.id, 4, register(Some(vec![88].into())))
                .unwrap(),
        );
        assert!(
            r.offered_services().is_empty(),
            "remote takeover cannot restore local Offer"
        );
        assert!(r.field_initial_values(&service(), &[0x8001]).is_empty());
        r.execute(
            proxy.id,
            5,
            Command::Release {
                handle: remote_capability,
            },
        )
        .unwrap();
        r.execute(local.id, 8, register(Some(vec![43].into())))
            .unwrap();
        assert_ne!(r.offered_services()[0].1, first);
        if field.is_some_and(|(_, notifier)| notifier.is_some()) {
            assert_eq!(
                r.field_initial_values(&service(), &[0x8001])[0]
                    .payload
                    .as_slice(),
                &[43]
            );
        }
    }
}
#[test]
fn deferred_setter_does_not_notify_a_withdrawn_cooperative_offer() {
    let r = Runtime::new(1);
    let mut doc = token_doc();
    doc.services[0].methods[1].fire_and_forget = false;
    let mut setter = doc.services[0].methods[1].clone();
    setter.id = 3;
    doc.services[0].methods.push(setter);
    doc.services[0].fields.push(someipx_config::Field {
        e2e: None,
        name: Some("value".into()),
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8001),
    });
    let (tx, method_rx) = sync_channel(128);
    let methods = r.attach_configured("methods".into(), tx, &doc).unwrap();
    let (tx, field_rx) = sync_channel(128);
    let fields = r.attach_configured("fields".into(), tx, &doc).unwrap();
    let (client, client_rx) = app(&r, "client");
    let method = match public_reply(
        &r,
        &methods,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &method_rx,
    ) {
        Reply::Handle { handle } => handle,
        _ => panic!(),
    };
    public_reply(
        &r,
        &fields,
        1,
        Command::RegisterField {
            service: service(),
            field: 1,
            getter: Some(2),
            setter: Some(3),
            notifier: Some(0x8001),
            initial: Some(vec![41].into()),
            initial_wire_prefix: None,
        },
        &field_rx,
    );
    public_reply(
        &r,
        &methods,
        2,
        Command::Provide { service: service() },
        &method_rx,
    );
    public_reply(
        &r,
        &fields,
        2,
        Command::Provide { service: service() },
        &field_rx,
    );
    public_reply(
        &r,
        &client,
        1,
        Command::Subscribe {
            service: service(),
            events: vec![0x8001],
        },
        &client_rx,
    );
    while field_rx.try_recv().is_ok() {}
    invoke(
        &r,
        &client,
        2,
        Command::Call {
            service: service(),
            method: 3,
            payload: vec![42].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let token = match field_rx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        _ => panic!(),
    };
    public_reply(
        &r,
        &methods,
        3,
        Command::Release { handle: method },
        &method_rx,
    );
    assert!(!r.local_available(&service()));
    while client_rx.try_recv().is_ok() {}
    public_reply(
        &r,
        &fields,
        3,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::RESPONSE,
            return_code: 0,
            payload: vec![42].into(),
            wire_prefix: None,
        },
        &field_rx,
    );
    let messages: Vec<_> = std::iter::from_fn(|| client_rx.try_recv().ok()).collect();
    assert!(messages.iter().any(|message| matches!(message,
            ServerMessage::Result { id: 2, result: Ok(Reply::Response { payload, .. }) }
            if payload.as_slice() == [42])));
    assert!(
        !messages
            .iter()
            .any(|message| matches!(message, ServerMessage::Event(Event::Notification { .. }))),
        "an inactive subscription must not receive the late Setter notification"
    );
    assert!(
        r.take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .is_empty()
    );
    public_reply(
        &r,
        &methods,
        4,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &method_rx,
    );
    let messages: Vec<_> = std::iter::from_fn(|| client_rx.try_recv().ok()).collect();
    let values: Vec<_> = messages
        .iter()
        .filter_map(|message| match message {
            ServerMessage::Event(Event::Notification { payload, .. }) => Some(payload.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(
        values,
        vec![&[42][..]],
        "restored offer supplies the committed current value once"
    );
}
#[test]
fn withdrawing_provider_preserves_field_value_for_reoffer() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "provider");
    let field_handle = handle(
        r.execute(
            a.id,
            10,
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: Some(1),
                setter: None,
                notifier: Some(0x8001),
                initial: Some(vec![42].into()),
                initial_wire_prefix: None,
            },
        )
        .unwrap(),
    );
    let Reply::Handle { handle } = r
        .alloc_kind(
            a.id,
            RegistrationKind::Provide(to_proto_service(&service())),
            None,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        r.field_initial_values(&service(), &[0x8001])
            .into_iter()
            .map(|p| (p.event, p.payload))
            .collect::<Vec<_>>(),
        vec![(0x8001, vec![42].into())]
    );
    invoke(&r, &a, 1, Command::Release { handle });
    assert_eq!(
        r.test_sole_shard()
            .field_payloads
            .get(&field_handle)
            .and_then(|v| v.value.as_ref())
            .map(|v| v.as_slice()),
        Some(&[42][..])
    );
    assert!(!r.available(&service()));
    invoke(&r, &a, 2, Command::Provide { service: service() });
    assert!(r.available(&service()));
    assert_eq!(
        r.field_initial_values(&service(), &[0x8001])
            .into_iter()
            .map(|p| (p.event, p.payload))
            .collect::<Vec<_>>(),
        vec![(0x8001, vec![42].into())]
    );
}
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
#[test]
fn shared_subscription_intents_preserve_consumers_and_release_each_owner() {
    let r = Runtime::new(1);
    let (a, ra) = app(&r, "first");
    let (b, rb) = app(&r, "second");
    let Reply::Handle { handle: first } = r
        .alloc_kind(
            a.id,
            RegistrationKind::Subscribe {
                service: to_proto_service(&service()),
                events: BTreeSet::from([0x8001]),
                groups: BTreeSet::new(),
                parent_token: None,
            },
            None,
        )
        .unwrap()
    else {
        panic!("subscription handle")
    };
    let Reply::Handle { handle: second } = r
        .alloc_kind(
            b.id,
            RegistrationKind::Subscribe {
                service: to_proto_service(&service()),
                events: BTreeSet::from([0x8001]),
                groups: BTreeSet::new(),
                parent_token: None,
            },
            None,
        )
        .unwrap()
    else {
        panic!("subscription handle")
    };
    let intents = r.subscription_intents();
    assert_eq!(intents.len(), 2);
    assert!(
        intents
            .iter()
            .any(|(h, s, events)| *h == first && *s == service() && events == &[0x8001])
    );
    assert!(
        intents
            .iter()
            .any(|(h, s, events)| *h == second && *s == service() && events == &[0x8001])
    );
    r.network_subscription_status(&service(), &[0x8001], SubscriptionState::Active, None);
    while ra.try_recv().is_ok() {}
    while rb.try_recv().is_ok() {}
    let recipients = std::collections::BTreeSet::from([first]);
    r.deliver_network_notification(service(), 0x8001, None, vec![42].into(), Some(&recipients));
    assert!(matches!(
        ra.try_recv().unwrap(),
        ServerMessage::Event(Event::Notification { event: 0x8001, .. })
    ));
    assert!(
        rb.try_recv().is_err(),
        "buffer replay must not duplicate an existing consumer"
    );
    r.execute(a.id, 1, Command::Release { handle: first })
        .unwrap();
    assert_eq!(
        r.subscription_intents(),
        vec![(second, service(), vec![0x8001])]
    );
    r.disconnect(&b);
    assert!(r.subscription_intents().is_empty());
}
#[test]
fn queued_network_publication_cannot_cross_a_provider_period() {
    let runtime = Runtime::new(1);
    let (provider, replies) = app(&runtime, "provider");
    let publisher = handle(Some(public_reply(
        &runtime,
        &provider,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8001,
        },
        &replies,
    )));
    let offer = handle(Some(public_reply(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
        &replies,
    )));
    public_reply(
        &runtime,
        &provider,
        3,
        Command::Publish {
            handle: publisher,
            payload: vec![7].into(),
            wire_prefix: None,
        },
        &replies,
    );
    assert!(
        runtime
            .take_network_publications("other", usize::MAX, usize::MAX)
            .0
            .is_empty()
    );
    // Keep an old record outside the queue to verify the final consumption
    // check too, not just eager removal at withdrawal.
    let old = runtime
        .test_sole_shard()
        .network_publications
        .pop("local")
        .unwrap();
    public_reply(
        &runtime,
        &provider,
        4,
        Command::Release { handle: offer },
        &replies,
    );
    assert!(
        runtime
            .test_sole_shard()
            .registry
            .provider_periods()
            .is_empty()
    );
    public_reply(
        &runtime,
        &provider,
        5,
        Command::Provide { service: service() },
        &replies,
    );
    runtime.test_sole_shard().network_publications.push(old);
    assert!(
        runtime
            .take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .is_empty()
    );
    public_reply(
        &runtime,
        &provider,
        6,
        Command::Publish {
            handle: publisher,
            payload: vec![9].into(),
            wire_prefix: None,
        },
        &replies,
    );
    let current = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].payload.as_slice(), &[9]);
}
#[test]
fn cooperative_publication_epochs_follow_each_owner_not_the_whole_service() {
    let runtime = Runtime::new(1);
    let (first, first_rx) = app(&runtime, "first-provider");
    let (second, second_rx) = app(&runtime, "second-provider");
    let first_event = handle(Some(public_reply(
        &runtime,
        &first,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8001,
        },
        &first_rx,
    )));
    let second_event = handle(Some(public_reply(
        &runtime,
        &second,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8002,
        },
        &second_rx,
    )));
    let offer = handle(Some(public_reply(
        &runtime,
        &first,
        2,
        Command::Provide { service: service() },
        &first_rx,
    )));
    let additional = handle(Some(public_reply(
        &runtime,
        &first,
        3,
        Command::Provide { service: service() },
        &first_rx,
    )));
    public_reply(
        &runtime,
        &second,
        2,
        Command::Provide { service: service() },
        &second_rx,
    );
    let service_epoch = runtime.provider_generation(&service());
    public_reply(
        &runtime,
        &first,
        4,
        Command::Publish {
            handle: first_event,
            payload: vec![1].into(),
            wire_prefix: None,
        },
        &first_rx,
    );
    public_reply(
        &runtime,
        &second,
        3,
        Command::Publish {
            handle: second_event,
            payload: vec![2].into(),
            wire_prefix: None,
        },
        &second_rx,
    );
    public_reply(
        &runtime,
        &first,
        5,
        Command::Release { handle: offer },
        &first_rx,
    );
    assert_eq!(
        runtime
            .take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .len(),
        2,
        "another Provide reference keeps the same owner period alive"
    );
    public_reply(
        &runtime,
        &first,
        6,
        Command::Publish {
            handle: first_event,
            payload: vec![3].into(),
            wire_prefix: None,
        },
        &first_rx,
    );
    public_reply(
        &runtime,
        &second,
        4,
        Command::Publish {
            handle: second_event,
            payload: vec![4].into(),
            wire_prefix: None,
        },
        &second_rx,
    );
    public_reply(
        &runtime,
        &first,
        7,
        Command::Release { handle: additional },
        &first_rx,
    );
    public_reply(
        &runtime,
        &first,
        8,
        Command::Provide { service: service() },
        &first_rx,
    );
    assert_eq!(
        runtime.provider_generation(&service()),
        service_epoch,
        "the other provider keeps the service instance alive"
    );
    public_reply(
        &runtime,
        &first,
        9,
        Command::Publish {
            handle: first_event,
            payload: vec![5].into(),
            wire_prefix: None,
        },
        &first_rx,
    );
    let current = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(
        current
            .iter()
            .map(|publication| publication.payload.as_slice())
            .collect::<Vec<_>>(),
        vec![&[4][..], &[5][..]]
    );
    public_reply(
        &runtime,
        &first,
        10,
        Command::Publish {
            handle: first_event,
            payload: vec![6].into(),
            wire_prefix: None,
        },
        &first_rx,
    );
    public_reply(
        &runtime,
        &second,
        5,
        Command::Publish {
            handle: second_event,
            payload: vec![7].into(),
            wire_prefix: None,
        },
        &second_rx,
    );
    runtime.disconnect(&first);
    let current = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].payload.as_slice(), &[7]);
    assert_eq!(
        runtime.test_sole_shard().registry.provider_periods().len(),
        1
    );
}
#[test]
fn releasing_the_last_use_reclaims_subscription_state_without_touching_another_application() {
    let runtime = Runtime::new(1);
    let (provider, provider_replies) = app(&runtime, "provider");
    public_reply(
        &runtime,
        &provider,
        1,
        Command::RegisterField {
            service: service(),
            field: 1,
            getter: None,
            setter: None,
            notifier: Some(32769),
            initial: Some(vec![42].into()),
            initial_wire_prefix: None,
        },
        &provider_replies,
    );
    public_reply(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
        &provider_replies,
    );
    let (other, other_replies) = app(&runtime, "other");
    let other_sub = handle(Some(public_reply(
        &runtime,
        &other,
        1,
        Command::Subscribe {
            service: service(),
            events: vec![32769],
        },
        &other_replies,
    )));
    let (consumer, replies) = app(&runtime, "consumer");
    for cycle in 0..64 {
        let usage = handle(Some(public_reply(
            &runtime,
            &consumer,
            cycle * 3 + 1,
            Command::Use { service: service() },
            &replies,
        )));
        let subscription = handle(Some(public_reply(
            &runtime,
            &consumer,
            cycle * 3 + 2,
            Command::Subscribe {
                service: service(),
                events: vec![32769],
            },
            &replies,
        )));
        assert_eq!(
            runtime
                .test_sole_shard()
                .registry
                .local_subscription_periods()
                .len(),
            2
        );
        public_reply(
            &runtime,
            &consumer,
            cycle * 3 + 3,
            Command::Release { handle: usage },
            &replies,
        );
        assert!(
            !runtime
                .test_sole_shard()
                .registry
                .registrations()
                .contains_key(&HandleId(subscription))
        );
        assert!(
            runtime
                .test_sole_shard()
                .registry
                .subscription_status(HandleId(subscription))
                .is_none()
        );
        assert!(
            !runtime
                .test_sole_shard()
                .registry
                .local_subscription_periods()
                .contains_key(&HandleId(subscription))
        );
        assert!(
            runtime
                .test_sole_shard()
                .registry
                .network_active_events(HandleId(subscription))
                .is_none()
        );
        assert!(
            !runtime
                .test_sole_shard()
                .registry
                .access_children()
                .contains_key(&HandleId(subscription))
        );
        assert_eq!(
            runtime
                .test_sole_shard()
                .registry
                .local_subscription_periods()
                .len(),
            1
        );
        assert_eq!(
            runtime
                .test_sole_shard()
                .registry
                .subscription_status(HandleId(other_sub)),
            Some(SubscriptionStatus::Active)
        );
    }
    runtime.disconnect(&other);
    assert!(
        runtime
            .test_sole_shard()
            .registry
            .local_subscription_periods()
            .is_empty()
    );
}
#[test]
fn a_waiting_local_subscription_receives_field_initial_when_its_provider_becomes_ready() {
    for readiness in 0..4 {
        let document = someipx_config::ConfigDocument::parse(
            "local-initial",
            r#"schema_version=1
[[domains]]
name="local"
interface="lo0"
address="127.0.0.1"
[[services]]
domain="local"
service_id=4660
instance_id=1
major=1
udp_port=30001
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services.fields]]
name="value"
getter=1
setter=2
notifier=32769
"#,
        )
        .unwrap();
        let runtime = Runtime::new(1);
        let (tx, provider_replies) = sync_channel(64);
        let provider = runtime
            .attach_configured("provider".into(), tx, &document)
            .unwrap();
        let (tx, consumer_replies) = sync_channel(64);
        let consumer = runtime
            .attach_configured("consumer".into(), tx, &document)
            .unwrap();
        let register = |initial| Command::RegisterField {
            service: service(),
            field: 1,
            getter: Some(1),
            setter: Some(2),
            notifier: Some(32769),
            initial,
            initial_wire_prefix: None,
        };
        let mut field = None;
        if readiness != 1 {
            field = Some(handle(Some(public_reply(
                &runtime,
                &provider,
                1,
                register((readiness == 0).then(|| vec![42].into())),
                &provider_replies,
            ))));
        }
        if readiness != 0 {
            public_reply(
                &runtime,
                &provider,
                2,
                Command::Provide { service: service() },
                &provider_replies,
            );
        }
        let Reply::Handle {
            handle: subscription,
        } = public_reply(
            &runtime,
            &consumer,
            1,
            Command::Subscribe {
                service: service(),
                events: vec![32769],
            },
            &consumer_replies,
        )
        else {
            panic!()
        };
        while consumer_replies.try_recv().is_ok() {}
        match readiness {
            0 => {
                public_reply(
                    &runtime,
                    &provider,
                    2,
                    Command::Provide { service: service() },
                    &provider_replies,
                );
            }
            1 => {
                public_reply(
                    &runtime,
                    &provider,
                    3,
                    register(Some(vec![42].into())),
                    &provider_replies,
                );
            }
            _ => {
                public_reply(
                    &runtime,
                    &provider,
                    3,
                    Command::UpdateField {
                        handle: field.unwrap(),
                        payload: vec![42].into(),
                        notify: readiness == 3,
                        wire_prefix: None,
                    },
                    &provider_replies,
                );
            }
        }
        let received: Vec<_> = std::iter::from_fn(|| consumer_replies.try_recv().ok()).collect();
        let active=received.iter().position(|message|matches!(message,ServerMessage::Event(Event::Subscription{handle,state:SubscriptionState::Active}) if *handle==subscription)).expect("subscription becomes active");
        let values: Vec<_> = received
            .iter()
            .enumerate()
            .filter_map(|(index, message)| match message {
                ServerMessage::Event(Event::Notification {
                    event: 32769,
                    payload,
                    ..
                }) => Some((index, payload.as_slice())),
                _ => None,
            })
            .collect();
        assert_eq!(
            values
                .iter()
                .map(|(_, payload)| *payload)
                .collect::<Vec<_>>(),
            vec![&[42][..]],
            "readiness path {readiness}: {received:?}"
        );
        assert!(
            active < values[0].0,
            "initial value follows activation, never before it"
        );
        runtime.notify_service(&service());
        assert!(
            !std::iter::from_fn(|| consumer_replies.try_recv().ok())
                .any(|message| matches!(message, ServerMessage::Event(Event::Notification { .. }))),
            "unchanged provider state is not a new subscription"
        );
        let original_period = runtime
            .test_sole_shard()
            .registry
            .local_subscription_periods()[&HandleId(subscription)];
        let offer = runtime
            .test_sole_shard()
            .registry
            .registrations()
            .iter()
            .find(|(_, reg)| {
                reg.owner.0 == provider.id && matches!(reg.kind, RegistrationKind::Provide(_))
            })
            .unwrap()
            .0
            .0;
        let field = runtime
            .test_sole_shard()
            .registry
            .registrations()
            .iter()
            .find(|(_, reg)| {
                reg.owner.0 == provider.id && matches!(reg.kind, RegistrationKind::Field { .. })
            })
            .unwrap()
            .0
            .0;
        public_reply(
            &runtime,
            &provider,
            10,
            Command::Release { handle: offer },
            &provider_replies,
        );
        public_reply(
            &runtime,
            &provider,
            11,
            Command::UpdateField {
                handle: field,
                payload: vec![99].into(),
                notify: false,
                wire_prefix: None,
            },
            &provider_replies,
        );
        while consumer_replies.try_recv().is_ok() {}
        public_reply(
            &runtime,
            &provider,
            12,
            Command::Provide { service: service() },
            &provider_replies,
        );
        assert_ne!(
            runtime
                .test_sole_shard()
                .registry
                .local_subscription_periods()[&HandleId(subscription)],
            original_period
        );
        let replay: Vec<_> = std::iter::from_fn(|| consumer_replies.try_recv().ok())
            .filter_map(|message| match message {
                ServerMessage::Event(Event::Notification { payload, .. }) => {
                    Some(payload.as_slice().to_vec())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            replay,
            vec![vec![99]],
            "the new providing period sends the retained current value exactly once"
        );
    }
}
#[test]
fn queued_field_notifications_are_bound_to_the_registration_and_release_payloads() {
    let runtime = Runtime::new(1);
    let (provider, replies) = app(&runtime, "field-provider");
    let field_command = |initial| Command::RegisterField {
        service: service(),
        field: 1,
        getter: Some(1),
        setter: Some(2),
        notifier: Some(0x8001),
        initial: Some(vec![initial].into()),
        initial_wire_prefix: None,
    };
    let first = handle(Some(public_reply(
        &runtime,
        &provider,
        1,
        field_command(42),
        &replies,
    )));
    public_reply(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
        &replies,
    );
    public_reply(
        &runtime,
        &provider,
        3,
        Command::UpdateField {
            handle: first,
            payload: vec![7].into(),
            notify: true,
            wire_prefix: None,
        },
        &replies,
    );
    assert_eq!(runtime.test_sole_shard().network_publications.items, 1);
    public_reply(
        &runtime,
        &provider,
        4,
        Command::Release { handle: first },
        &replies,
    );
    assert!(runtime.test_sole_shard().network_publications.items == 0);
    assert_eq!(provider.0.retained_payloads.used(), 0);
    let second = handle(Some(public_reply(
        &runtime,
        &provider,
        5,
        field_command(9),
        &replies,
    )));
    public_reply(
        &runtime,
        &provider,
        6,
        Command::UpdateField {
            handle: second,
            payload: vec![12].into(),
            notify: true,
            wire_prefix: None,
        },
        &replies,
    );
    let current = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].payload.as_slice(), &[12]);
    drop(current);
    // A successful delayed Setter reply enters the same lifecycle-bound
    // publication queue, and must also be retired with its Field.
    let (caller, caller_rx) = app(&runtime, "caller");
    invoke(
        &runtime,
        &caller,
        1,
        Command::Call {
            service: service(),
            method: 2,
            payload: vec![19].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let token = match replies.try_recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        _ => panic!("setter invocation"),
    };
    public_reply(
        &runtime,
        &provider,
        7,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![19].into(),
            wire_prefix: None,
        },
        &replies,
    );
    assert!(matches!(
        caller_rx.try_recv().unwrap(),
        ServerMessage::Result {
            result: Ok(Reply::Response { .. }),
            ..
        }
    ));
    assert_eq!(runtime.test_sole_shard().network_publications.items, 1);
    public_reply(
        &runtime,
        &provider,
        8,
        Command::Release { handle: second },
        &replies,
    );
    public_reply(&runtime, &provider, 9, field_command(20), &replies);
    assert!(
        runtime
            .take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .is_empty()
    );
    assert_eq!(provider.0.retained_payloads.used(), 1 + 128);
}
#[test]
fn local_offer_period_tracks_capabilities_not_proxy_membership_value_updates_or_offline() {
    let runtime = Runtime::new(1);
    let mut document = token_doc();
    document.services[0].methods.retain(|method| method.id == 1);
    document.services[0].fields.push(someipx_config::Field {
        e2e: None,
        name: Some("value".into()),
        getter: None,
        setter: None,
        notifier: Some(0x8001),
    });
    document.services[0].events.push(someipx_config::Event {
        e2e: None,
        id: 0x8002,
        transport: someipx_config::Transport::Udp,
        groups: vec![1],
        tp_separation_time_us: None,
    });
    let (tx, results) = sync_channel(64);
    let owner = runtime
        .attach_configured("local-provider".into(), tx, &document)
        .unwrap();
    let method = handle(Some(public_reply(
        &runtime,
        &owner,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &results,
    )));
    let offer = handle(Some(public_reply(
        &runtime,
        &owner,
        2,
        Command::Provide { service: service() },
        &results,
    )));
    assert!(runtime.offered_services().is_empty());
    let field_command = |initial| Command::RegisterField {
        service: service(),
        field: 1,
        getter: None,
        setter: None,
        notifier: Some(0x8001),
        initial,
        initial_wire_prefix: None,
    };
    let field = handle(Some(public_reply(
        &runtime,
        &owner,
        3,
        field_command(None),
        &results,
    )));
    assert!(runtime.offered_services().is_empty());
    public_reply(
        &runtime,
        &owner,
        4,
        Command::UpdateField {
            handle: field,
            payload: vec![42].into(),
            notify: true,
            wire_prefix: None,
        },
        &results,
    );
    let first = runtime.offered_services()[0].1;
    let old_publication = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0
        .pop()
        .unwrap();
    let old_initial = runtime
        .field_initial_values(&service(), &[0x8001])
        .pop()
        .unwrap();
    assert!(old_publication.validity.is_valid());
    let (interest, _interest_rx) = app(&runtime, "remote-interest");
    runtime
        .execute(interest.id, 1, Command::Use { service: service() })
        .unwrap();
    let period = runtime.used_services()[0].1;
    let (tx, proxy_results) = sync_channel(64);
    let proxy = runtime
        .attach_remote_proxy("proxy".into(), tx, &document, period)
        .unwrap();
    public_reply(
        &runtime,
        &proxy,
        1,
        Command::Provide { service: service() },
        &proxy_results,
    );
    let aggregate = runtime.provider_generation(&service());
    let (tx, member_results) = sync_channel(64);
    let member = runtime
        .attach_configured("member".into(), tx, &document)
        .unwrap();
    public_reply(
        &runtime,
        &member,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8002,
        },
        &member_results,
    );
    public_reply(
        &runtime,
        &member,
        2,
        Command::Provide { service: service() },
        &member_results,
    );
    runtime.set_domain_online("local", false);
    runtime.set_domain_online("local", true);
    public_reply(
        &runtime,
        &owner,
        5,
        Command::UpdateField {
            handle: field,
            payload: vec![43].into(),
            notify: true,
            wire_prefix: None,
        },
        &results,
    );
    assert_eq!(runtime.offered_services(), vec![(service(), first)]);
    assert!(old_initial.validity.is_valid());
    public_reply(
        &runtime,
        &owner,
        6,
        Command::Release { handle: field },
        &results,
    );
    assert!(runtime.offered_services().is_empty());
    assert!(
        runtime
            .field_initial_values(&service(), &[0x8001])
            .is_empty()
    );
    assert!(!old_publication.validity.is_valid());
    assert!(!old_initial.validity.is_valid());
    public_reply(
        &runtime,
        &owner,
        7,
        field_command(Some(vec![44].into())),
        &results,
    );
    let second = runtime.offered_services()[0].1;
    assert_ne!(first, second);
    let still_registered_field_initial = runtime
        .field_initial_values(&service(), &[0x8001])
        .pop()
        .unwrap();
    public_reply(
        &runtime,
        &owner,
        8,
        Command::Release { handle: method },
        &results,
    );
    assert!(runtime.offered_services().is_empty());
    assert!(
        !still_registered_field_initial.validity.is_valid(),
        "an unrelated required Method ends the old Field send period too"
    );
    public_reply(
        &runtime,
        &owner,
        9,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &results,
    );
    let third = runtime.offered_services()[0].1;
    assert_ne!(second, third);
    public_reply(
        &runtime,
        &owner,
        10,
        Command::Release { handle: offer },
        &results,
    );
    assert!(runtime.offered_services().is_empty());
    assert_eq!(
        runtime.provider_generation(&service()),
        aggregate,
        "aggregate token period still has other declarations"
    );
    public_reply(
        &runtime,
        &owner,
        11,
        Command::Provide { service: service() },
        &results,
    );
    let fourth = runtime.offered_services()[0].1;
    assert_ne!(third, fourth);
    runtime.disconnect(&member);
    assert_eq!(runtime.offered_services(), vec![(service(), fourth)]);
    runtime.disconnect(&owner);
    assert!(runtime.test_sole_shard().registry.local_offers().is_empty());
    assert_eq!(runtime.provider_generation(&service()), aggregate);
    runtime.disconnect(&proxy);
    assert!(runtime.test_sole_shard().registry.local_offers().is_empty());
    assert!(runtime.test_sole_shard().publication_lifetimes.is_empty());
}
#[test]
fn public_commands_reject_reserved_identifiers_without_allocating_resources_or_calls() {
    let runtime = Runtime::new(1);
    let (session, replies) = app(&runtime, "reserved-identifiers");
    let mut commands = Vec::new();
    for method in [0, 0x7fff, 0x8000, 0xffff] {
        commands.extend([
            Command::RegisterMethod {
                service: service(),
                method,
            },
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: Some(method),
                setter: None,
                notifier: None,
                initial: Some(vec![42].into()),
                initial_wire_prefix: None,
            },
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: None,
                setter: Some(method),
                notifier: None,
                initial: None,
                initial_wire_prefix: None,
            },
            Command::Call {
                service: service(),
                method,
                payload: Payload::new(),
                timeout_ms: 1000,
                fire_and_forget: false,
                wire_prefix: None,
            },
            Command::CallWithToken {
                handle: 0,
                method,
                payload: Payload::new(),
                timeout_ms: 1000,
                wire_prefix: None,
            },
        ]);
    }
    for event in [0, 0x7fff, 0x8000, 0xffff] {
        commands.extend([
            Command::RegisterEvent {
                service: service(),
                event,
            },
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: None,
                setter: None,
                notifier: Some(event),
                initial: Some(vec![42].into()),
                initial_wire_prefix: None,
            },
            Command::Subscribe {
                service: service(),
                events: vec![event],
            },
            Command::SubscribeWithToken {
                handle: 0,
                events: vec![event],
            },
        ]);
    }
    for (operation, command) in commands.into_iter().enumerate() {
        invoke(&runtime, &session, operation as u64 + 1, command);
        assert!(matches!(
            replies.try_recv().unwrap(),
            ServerMessage::Result {
                result: Err(Error {
                    code: ErrorCode::InvalidConfig,
                    ..
                }),
                ..
            }
        ));
    }
    assert!(
        runtime
            .test_sole_shard()
            .registry
            .registrations()
            .is_empty()
    );
    assert!(runtime.test_sole_shard().calls.is_empty());
    assert_eq!(session.0.retained_payloads.used(), 0);
    for (id, method) in [(100, 1), (101, 0x7ffe)] {
        public_reply(
            &runtime,
            &session,
            id,
            Command::RegisterMethod {
                service: service(),
                method,
            },
            &replies,
        );
    }
    for (id, event) in [(102, 0x8001), (103, 0xfffe)] {
        public_reply(
            &runtime,
            &session,
            id,
            Command::RegisterEvent {
                service: service(),
                event,
            },
            &replies,
        );
    }
    assert_eq!(runtime.test_sole_shard().registry.registrations().len(), 4);
    let (field_owner, field_replies) = app(&runtime, "boundary-field");
    let mut second = service();
    second.instance_id = 2;
    public_reply(
        &runtime,
        &field_owner,
        1,
        Command::RegisterField {
            service: second,
            field: 1,
            getter: Some(1),
            setter: Some(0x7ffe),
            notifier: Some(0xfffe),
            initial: Some(vec![42].into()),
            initial_wire_prefix: None,
        },
        &field_replies,
    );
}
#[test]
fn application_names_do_not_select_internal_roles_or_hide_local_field_capabilities() {
    for name in [
        "remote-field-provider",
        "sd-field-provider",
        "network-field-provider",
        "secure-field-provider",
    ] {
        let runtime = Runtime::new(1);
        let mut document = token_doc();
        document.services[0].methods.retain(|method| method.id == 1);
        document.services[0].fields.push(someipx_config::Field {
            e2e: None,
            name: Some("value".into()),
            getter: Some(1),
            setter: None,
            notifier: Some(0x8001),
        });
        let (tx, provider_rx) = sync_channel(32);
        let provider = runtime
            .attach_configured(name.into(), tx, &document)
            .unwrap();
        public_reply(
            &runtime,
            &provider,
            1,
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: Some(1),
                setter: None,
                notifier: Some(0x8001),
                initial: Some(vec![42].into()),
                initial_wire_prefix: None,
            },
            &provider_rx,
        );
        public_reply(
            &runtime,
            &provider,
            2,
            Command::Provide { service: service() },
            &provider_rx,
        );
        assert!(runtime.local_available(&service()), "{name}");
        assert_eq!(
            runtime
                .offered_services()
                .iter()
                .map(|(service, _)| service.clone())
                .collect::<Vec<_>>(),
            vec![service()]
        );
        let (caller, caller_rx) = app(&runtime, "consumer");
        assert!(
            matches!(public_reply(&runtime, &caller, 1, Command::Call { service: service(), method: 1, payload: Payload::new(), timeout_ms: 100, fire_and_forget: false , wire_prefix: None}, &caller_rx), Reply::Response { payload, .. } if payload.as_slice()==[42])
        );
        runtime.disconnect(&provider);
        assert!(!runtime.local_available(&service()));
        let (consumer, consumer_rx) = app(&runtime, name);
        public_reply(
            &runtime,
            &consumer,
            1,
            Command::Subscribe {
                service: service(),
                events: vec![0x8001],
            },
            &consumer_rx,
        );
        assert_eq!(runtime.subscription_intents().len(), 1, "{name}");
    }
}
#[test]
fn proxy_role_is_explicit_and_does_not_reserve_a_user_application_name() {
    let runtime = Runtime::new(1);
    let (local, _local_rx) = app(&runtime, "same-user-name");
    runtime
        .execute(local.id, 1, Command::Use { service: service() })
        .unwrap();
    let period = runtime.used_services()[0].1;
    let (tx, _rx) = sync_channel(32);
    let remote = runtime
        .attach_remote_proxy("same-user-name".into(), tx, &token_doc(), period)
        .unwrap();
    assert_eq!(local.0.role, AppRole::Local);
    assert_eq!(remote.0.role, AppRole::RemoteProxy);
    let (tx, _rx) = sync_channel(32);
    runtime
        .attach_remote_proxy(
            format!("remote-{}", "domain".repeat(24)),
            tx,
            &token_doc(),
            period,
        )
        .unwrap();
    let (tx, _) = sync_channel(32);
    assert_eq!(
        runtime
            .attach("same-user-name".into(), tx)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
}
#[test]
fn proxy_provide_and_ack_order_preserve_each_group_state_and_shared_alternative() {
    for provide_before_ack in [false, true] {
        let runtime = Runtime::new(1);
        let (consumer, consumer_rx) = app(&runtime, "consumer");
        let mut handles = Vec::new();
        for (id, event) in [(1, 0x8001), (2, 0x8002), (3, 0x8003)] {
            handles.push(handle(Some(public_reply(
                &runtime,
                &consumer,
                id,
                Command::Subscribe {
                    service: service(),
                    events: vec![event],
                },
                &consumer_rx,
            ))));
        }
        let (proxy, proxy_rx) = proxy(&runtime, "remote-state-proxy");
        public_reply(
            &runtime,
            &proxy,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 1,
            },
            &proxy_rx,
        );
        runtime.network_subscription_status(
            &service(),
            &[0x8001, 0x8002, 0x8003],
            SubscriptionState::PendingAck,
            None,
        );
        if provide_before_ack {
            public_reply(
                &runtime,
                &proxy,
                2,
                Command::Provide { service: service() },
                &proxy_rx,
            );
        }
        // Group 1 confirms both its exclusive Event and the Event also in
        // group 2. The latter group's failed local multicast bind must not
        // replace either confirmed subscription with WaitingService.
        runtime.network_subscription_status(
            &service(),
            &[0x8001, 0x8003],
            SubscriptionState::Active,
            None,
        );
        if !provide_before_ack {
            public_reply(
                &runtime,
                &proxy,
                2,
                Command::Provide { service: service() },
                &proxy_rx,
            );
        }
        runtime.network_subscription_status(
            &service(),
            &[0x8002],
            SubscriptionState::Rejected,
            None,
        );
        public_reply(
            &runtime,
            &proxy,
            3,
            Command::Provide { service: service() },
            &proxy_rx,
        );
        let mut history: HashMap<u64, Vec<SubscriptionState>> = HashMap::new();
        while let Ok(message) = consumer_rx.try_recv() {
            if let ServerMessage::Event(Event::Subscription { handle, state }) = message {
                history.entry(handle).or_default().push(state);
            }
        }
        assert_eq!(
            history[&handles[0]],
            vec![SubscriptionState::PendingAck, SubscriptionState::Active]
        );
        assert_eq!(
            history[&handles[1]],
            vec![SubscriptionState::PendingAck, SubscriptionState::Rejected]
        );
        assert_eq!(
            history[&handles[2]],
            vec![SubscriptionState::PendingAck, SubscriptionState::Active]
        );
        for (id, expected) in handles.iter().zip([
            SubscriptionStatus::Active,
            SubscriptionStatus::Rejected,
            SubscriptionStatus::Active,
        ]) {
            assert_eq!(
                runtime
                    .test_sole_shard()
                    .registry
                    .subscription_status(HandleId(*id)),
                Some(expected)
            );
        }
    }
}
#[test]
fn local_provide_projection_reports_real_withdrawal_without_duplicate_active() {
    let runtime = Runtime::new(1);
    let (consumer, consumer_rx) = app(&runtime, "consumer");
    public_reply(
        &runtime,
        &consumer,
        1,
        Command::Subscribe {
            service: service(),
            events: vec![0x8001],
        },
        &consumer_rx,
    );
    let (provider, provider_rx) = app(&runtime, "provider");
    public_reply(
        &runtime,
        &provider,
        1,
        Command::RegisterEvent {
            service: service(),
            event: 0x8001,
        },
        &provider_rx,
    );
    let offer = handle(Some(public_reply(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
        &provider_rx,
    )));
    let duplicate = handle(Some(public_reply(
        &runtime,
        &provider,
        3,
        Command::Provide { service: service() },
        &provider_rx,
    )));
    public_reply(
        &runtime,
        &provider,
        4,
        Command::Release { handle: offer },
        &provider_rx,
    );
    public_reply(
        &runtime,
        &provider,
        5,
        Command::Release { handle: duplicate },
        &provider_rx,
    );
    let mut states = Vec::new();
    while let Ok(message) = consumer_rx.try_recv() {
        if let ServerMessage::Event(Event::Subscription { state, .. }) = message {
            states.push(state);
        }
    }
    assert_eq!(
        states,
        vec![SubscriptionState::Active, SubscriptionState::WaitingService]
    );
}
#[test]
fn shared_network_subscription_status_is_scoped_and_projected_once() {
    let runtime = Runtime::new(1);
    let (first, first_rx) = app(&runtime, "first");
    let (second, second_rx) = app(&runtime, "second");
    let first_handle = handle(Some(
        runtime
            .alloc_kind(
                first.id,
                RegistrationKind::Subscribe {
                    service: to_proto_service(&service()),
                    events: BTreeSet::from([0x8001]),
                    groups: BTreeSet::new(),
                    parent_token: None,
                },
                None,
            )
            .unwrap(),
    ));
    runtime
        .alloc_kind(
            second.id,
            RegistrationKind::Subscribe {
                service: to_proto_service(&service()),
                events: BTreeSet::from([0x8001]),
                groups: BTreeSet::new(),
                parent_token: None,
            },
            None,
        )
        .unwrap();
    let selected = std::collections::BTreeSet::from([first_handle]);
    runtime.network_subscription_status(
        &service(),
        &[0x8001],
        SubscriptionState::Active,
        Some(&selected),
    );
    assert!(matches!(
        first_rx.try_recv().unwrap(),
        ServerMessage::Event(Event::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
    assert!(second_rx.try_recv().is_err());
    runtime.network_subscription_status(
        &service(),
        &[0x8001],
        SubscriptionState::Active,
        Some(&selected),
    );
    assert!(
        first_rx.try_recv().is_err(),
        "projection must not flood unchanged status"
    );
    runtime.deliver_network_notification(service(), 0x8001, None, vec![1].into(), None);
    assert!(matches!(
        first_rx.try_recv().unwrap(),
        ServerMessage::Event(Event::Notification { .. })
    ));
    assert!(second_rx.try_recv().is_err());
    runtime.network_subscription_status(&service(), &[0x8001], SubscriptionState::Active, None);
    assert!(first_rx.try_recv().is_err());
    assert!(matches!(
        second_rx.try_recv().unwrap(),
        ServerMessage::Event(Event::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
}
#[test]
fn remote_notifications_require_matching_ack_and_queue_is_bounded() {
    let r = Runtime::new(1);
    let (a, rx) = app(&r, "consumer");
    r.alloc_kind(
        a.id,
        RegistrationKind::Subscribe {
            service: to_proto_service(&service()),
            events: BTreeSet::from([0x8001, 0x8002]),
            groups: BTreeSet::new(),
            parent_token: None,
        },
        None,
    )
    .unwrap();
    r.network_subscription_status(&service(), &[0x8001], SubscriptionState::Active, None);
    while rx.try_recv().is_ok() {}
    r.deliver_network_notification(service(), 0x8002, None, vec![1].into(), None);
    assert!(rx.try_recv().is_err());
    r.deliver_network_notification(service(), 0x8001, None, vec![1].into(), None);
    assert!(matches!(
        rx.recv().unwrap(),
        ServerMessage::Event(Event::Notification { event: 0x8001, .. })
    ));
    let (p, _) = app(&r, "provider");
    let publisher = handle(Some(
        r.alloc_kind(
            p.id,
            RegistrationKind::Event {
                service: to_proto_service(&service()),
                event: 0x8001,
            },
            None,
        )
        .unwrap(),
    ));
    r.alloc_kind(
        p.id,
        RegistrationKind::Provide(to_proto_service(&service())),
        None,
    )
    .unwrap();
    for _ in 0..4100 {
        r.publish(
            publisher,
            &service(),
            0x8001,
            None,
            vec![].into(),
            true,
            &[],
        );
    }
    assert_eq!(
        r.take_network_publications("other", usize::MAX, usize::MAX)
            .0
            .len(),
        0
    );
    assert_eq!(
        r.take_network_publications("local", usize::MAX, usize::MAX)
            .0
            .len(),
        4096
    );
}
#[test]
fn exclusive_owner_and_disconnect_isolation() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "a");
    let (b, rb) = app(&r, "b");
    invoke(
        &r,
        &a,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    invoke(
        &r,
        &b,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    assert!(matches!(
        rb.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Conflict,
                ..
            }),
            ..
        }
    ));
    r.disconnect(&a);
    invoke(
        &r,
        &b,
        2,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    assert!(matches!(
        rb.recv().unwrap(),
        ServerMessage::Result {
            result: Ok(Reply::Handle { .. }),
            ..
        }
    ));
}
#[test]
fn shutdown_finishes_pending_before_closed_and_rejects_new_work() {
    let runtime = Runtime::new(1);
    let (provider, provider_rx) = app(&runtime, "provider");
    let (caller, caller_rx) = app(&runtime, "caller");
    invoke(
        &runtime,
        &provider,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    invoke(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
    );
    while provider_rx.try_recv().is_ok() {}
    while caller_rx.try_recv().is_ok() {}
    invoke(
        &runtime,
        &caller,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: b"private".as_slice().into(),
            timeout_ms: 60000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert_eq!(runtime.test_sole_shard().calls.len(), 1);
    runtime.shutdown();
    let mut terminals = 0;
    let mut closed = false;
    while let Ok(message) = caller_rx.try_recv() {
        match message {
            ServerMessage::Result {
                id: 1,
                result: Err(error),
            } => {
                assert!(!closed);
                assert_eq!(error.code, ErrorCode::Disconnected);
                terminals += 1;
            }
            ServerMessage::Event(Event::Closed { .. }) => closed = true,
            _ => {}
        }
    }
    assert_eq!(terminals, 1);
    assert!(closed);
    runtime.shutdown();
    assert!(caller_rx.try_recv().is_err());
    assert!(
        runtime.global.sessions.read().apps.is_empty()
            && runtime
                .test_sole_shard()
                .registry
                .registrations()
                .is_empty()
            && runtime.test_sole_shard().calls.is_empty()
    );
    assert_eq!(runtime.snapshot()["core_ready"], false);
    let (tx, _) = runtime_channel(8);
    assert_eq!(
        runtime.attach("late".into(), tx).unwrap_err().code,
        ErrorCode::Disconnected
    );
}
#[test]
fn internal_return_codes_cannot_complete_a_business_reply() {
    let r = Runtime::new(1);
    let (provider, events) = app(&r, "provider");
    let (caller, results) = app(&r, "caller");
    r.execute(
        provider.id,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    )
    .unwrap();
    r.execute(provider.id, 2, Command::Provide { service: service() })
        .unwrap();
    r.execute(
        caller.id,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    )
    .unwrap();
    let token = loop {
        if let ServerMessage::Event(Event::Invocation { token, .. }) = events.recv().unwrap() {
            break token;
        }
    };
    for message_type in [message_type::RESPONSE, message_type::ERROR] {
        for return_code in [return_code::NOT_REACHABLE, return_code::TIMEOUT] {
            let error = r
                .execute(
                    provider.id,
                    3,
                    Command::Reply {
                        confirm: true,
                        sdk_failure: None,
                        timing: None,
                        token,
                        message_type,
                        return_code,
                        payload: vec![].into(),
                        wire_prefix: None,
                    },
                )
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidMessage);
            assert!(r.test_sole_shard().calls.get(token).is_some());
        }
    }
    r.execute(
        provider.id,
        4,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::ERROR,
            return_code: return_code::NOT_READY,
            payload: vec![].into(),
            wire_prefix: None,
        },
    )
    .unwrap();
    let mut completions = 0;
    while let Ok(message) = results.try_recv() {
        if let ServerMessage::Result {
            result: Ok(Reply::Response { return_code, .. }),
            ..
        } = message
        {
            assert_eq!(return_code, return_code::NOT_READY);
            completions += 1;
        }
    }
    assert_eq!(completions, 1);
    assert!(r.test_sole_shard().calls.get(token).is_none());
}
#[test]
fn implicit_reply_only_omits_its_own_success_acknowledgement() {
    let r = Runtime::new(1);
    let (a, ra) = app(&r, "provider");
    let (b, rb) = app(&r, "client");
    public_reply(
        &r,
        &a,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &ra,
    );
    public_reply(&r, &a, 2, Command::Provide { service: service() }, &ra);
    while ra.try_recv().is_ok() {}
    while rb.try_recv().is_ok() {}
    invoke(
        &r,
        &b,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![1].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Event(Event::Invocation { token, .. }) = ra.try_recv().unwrap() else {
        panic!("missing invocation")
    };
    let reply = || Command::Reply {
        confirm: false,
        sdk_failure: None,
        timing: None,
        token,
        message_type: message_type::RESPONSE,
        return_code: 0,
        payload: vec![1].into(),
        wire_prefix: None,
    };
    invoke(&r, &a, 3, reply());
    assert!(
        matches!(rb.try_recv(),Ok(ServerMessage::Result{id:1,result:Ok(Reply::Response{payload,..})}) if payload.as_slice()==[1])
    );
    assert!(ra.try_recv().is_err());
    invoke(&r, &a, 4, reply());
    assert!(matches!(
        ra.try_recv(),
        Ok(ServerMessage::Result {
            id: 4,
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            })
        })
    ));
    assert!(rb.try_recv().is_err());
}
#[test]
fn timeout_is_unique_and_old_reply_rejected() {
    let r = Runtime::new(1);
    let (a, ra) = app(&r, "a");
    let (b, rb) = app(&r, "b");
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
    while ra.try_recv().is_ok() {}
    while rb.try_recv().is_ok() {}
    invoke(
        &r,
        &b,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let token = match ra.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        _ => panic!(),
    };
    r.set_call_deadline(token, Instant::now());
    r.expire();
    assert!(matches!(
        rb.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Timeout,
                ..
            }),
            ..
        }
    ));
    invoke(
        &r,
        &a,
        3,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![].into(),
            wire_prefix: None,
        },
    );
    assert!(rb.try_recv().is_err());
    assert!(matches!(
        ra.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            }),
            ..
        }
    ));
}
#[test]
fn slow_receiver_is_evicted() {
    let r = Runtime::new(1);
    let (tx, _rx) = sync_channel(1);
    let a = r.attach("slow".into(), tx).unwrap();
    invoke(&r, &a, 1, Command::Snapshot);
    invoke(&r, &a, 2, Command::Snapshot);
    r.expire();
    assert!(!r.global.sessions.read().apps.contains_key(&a.id));
}
#[test]
fn new_session_rejects_old_generation() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "a");
    r.disconnect(&a);
    let (b, rb) = app(&r, "a");
    r.handle(
        &b,
        Request {
            id: 1,
            session: Some(*a),
            command: Command::Snapshot,
        },
    );
    assert!(matches!(
        rb.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            }),
            ..
        }
    ));
}
#[test]
fn client_id_prefix_ranges_exhaust_without_reuse_across_overlapping_changes() {
    let mut ids = someipx_protocol::outbound::ClientIdLedger::new();
    let now = someipx_protocol::time::MonoTime::from_micros(1_000);
    let alloc = |ids: &mut someipx_protocol::outbound::ClientIdLedger,
                 p: someipx_config::ClientIdPrefix| {
        let (first, last) = p.bounds().unwrap();
        ids.allocate_at(first, last, now)
    };
    let prefix = someipx_config::ClientIdPrefix {
        value: 0x1234,
        bits: 15,
    };
    assert_eq!(alloc(&mut ids, prefix).unwrap(), 0x2468);
    assert_eq!(alloc(&mut ids, prefix).unwrap(), 0x2469);
    assert_eq!(
        alloc(&mut ids, prefix),
        Err(someipx_protocol::outbound::ClientIdError::Exhausted)
    );
    let broader = someipx_config::ClientIdPrefix {
        value: 0x91a,
        bits: 14,
    };
    assert_eq!(alloc(&mut ids, broader).unwrap(), 0x246a);
    assert_eq!(alloc(&mut ids, broader).unwrap(), 0x246b);
    assert!(
        alloc(&mut ids, prefix).is_err(),
        "restoring a prefix cannot restore consumed identifiers"
    );
    assert_eq!(
        alloc(&mut ids, someipx_config::ClientIdPrefix::default()).unwrap(),
        1
    );
    assert!(
        alloc(
            &mut ids,
            someipx_config::ClientIdPrefix { value: 0, bits: 15 }
        )
        .is_err(),
        "CID zero is not allocated"
    );
    let byte = someipx_config::ClientIdPrefix {
        value: 0x56,
        bits: 8,
    };
    for expected in 0x5600..=0x56ff {
        assert_eq!(alloc(&mut ids, byte).unwrap(), expected);
    }
    assert!(alloc(&mut ids, byte).is_err());
}

#[test]
fn call_validates_wire_prefix_scope_and_client_id_ownership() {
    let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let prov_doc = someipx_config::ConfigDocument::parse(
        "prov.toml",
        &format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\n\
            [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[services.methods]]\nid = 2\ntransport = 'tcp'\n\
            e2e = {{ profile = 'p04m', data_id = 2, min_data_length = 128, max_data_length = 256, max_delta_counter = 2, {sm} }}\n\
            [[services.methods]]\nid = 3\ntransport = 'tcp'\n\
            e2e = {{ profile = 'p04', data_id = 3, min_data_length = 160, max_data_length = 256, max_delta_counter = 2, {sm} }}\n"
        ),
    )
    .unwrap();
    let cons_doc = someipx_config::ConfigDocument::parse(
        "cons.toml",
        &format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
            [[remote_services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\n\
            [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[remote_services.methods]]\nid = 2\ntransport = 'tcp'\n\
            e2e = {{ profile = 'p04m', data_id = 2, min_data_length = 128, max_data_length = 256, max_delta_counter = 2, source_id = 7, {sm} }}\n\
            [[remote_services.methods]]\nid = 3\ntransport = 'tcp'\n\
            e2e = {{ profile = 'p04', data_id = 3, min_data_length = 160, max_data_length = 256, max_delta_counter = 2, {sm} }}\n"
        ),
    )
    .unwrap();
    let r = Runtime::new(90);
    let (ptx, _prx) = sync_channel(32);
    let (ctx, _crx) = sync_channel(32);
    let prov = r.attach_configured("prov".into(), ptx, &prov_doc).unwrap();
    let cons = r.attach_configured("cons".into(), ctx, &cons_doc).unwrap();
    let svc = service();
    for m in [1, 2, 3] {
        r.execute(
            prov.id,
            u64::from(m),
            Command::RegisterMethod {
                service: svc.clone(),
                method: m,
            },
        )
        .unwrap();
    }
    r.execute(
        prov.id,
        4,
        Command::Provide {
            service: svc.clone(),
        },
    )
    .unwrap();
    let (_, e2e_ids) = (cons.local_client_id(), cons.e2e_client_ids());
    let lease = e2e_ids["local"];
    let forged = lease.wrapping_add(1).max(1);
    let make_prefix = |cid: u16| {
        let b = cid.to_be_bytes();
        [b[0], b[1], 0, 1, 1, 1, 0, 0]
    };

    // 1) Non-E2E method rejects wire_prefix.
    assert_eq!(
        r.execute(
            cons.id,
            10,
            Command::Call {
                service: svc.clone(),
                method: 1,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: Some(make_prefix(lease)),
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    // 2) Method Profile rejects wire_prefix.
    assert_eq!(
        r.execute(
            cons.id,
            11,
            Command::Call {
                service: svc.clone(),
                method: 2,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: Some(make_prefix(lease)),
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    // 3) Ordinary Profile rejects missing wire_prefix.
    assert_eq!(
        r.execute(
            cons.id,
            12,
            Command::Call {
                service: svc.clone(),
                method: 3,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: None,
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    // 4) Ordinary Profile rejects forged client_id.
    assert_eq!(
        r.execute(
            cons.id,
            13,
            Command::Call {
                service: svc.clone(),
                method: 3,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: Some(make_prefix(forged)),
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    // 5) Pure-local caller without domain e2e lease must use its local_client_id.
    let (ltx, _lrx) = sync_channel(32);
    let pure_local = r.attach("pure-local".into(), ltx).unwrap();
    let (local_cid, local_e2e) = (pure_local.local_client_id(), pure_local.e2e_client_ids());
    assert!(local_e2e.is_empty());
    assert_eq!(
        r.execute(
            pure_local.id,
            14,
            Command::Call {
                service: svc.clone(),
                method: 3,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: Some(make_prefix(local_cid.wrapping_add(1).max(1))),
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    r.execute(
        pure_local.id,
        15,
        Command::Call {
            service: svc.clone(),
            method: 3,
            payload: Payload::new(),
            timeout_ms: 100,
            fire_and_forget: false,
            wire_prefix: Some(make_prefix(local_cid)),
        },
    )
    .unwrap();
    // 6) TCP Ordinary Profile lease is recycled on disconnect; UDP lease stays reserved.
    let tcp_narrow = format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'tcp-d'\ninterface = 'lo'\naddress = '127.0.0.1'\nclient_id_prefix = {{ value = 0x6a31, bits = 15 }}\n\
        [[remote_services]]\ndomain = 'tcp-d'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\n\
        [[remote_services.methods]]\nid = 3\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04', data_id = 3, min_data_length = 160, max_data_length = 256, max_delta_counter = 2, {sm} }}\n"
    );
    let tcp_doc = someipx_config::ConfigDocument::parse("tcp-d.toml", &tcp_narrow).unwrap();
    let (ttx, _trx) = sync_channel(32);
    let t1 = r
        .attach_configured("t1".into(), ttx.clone(), &tcp_doc)
        .unwrap();
    let t1_cid = (t1.local_client_id(), t1.e2e_client_ids()).1["tcp-d"];
    r.disconnect(&t1);
    let t2 = r.attach_configured("t2".into(), ttx, &tcp_doc).unwrap();
    assert_eq!(
        (t2.local_client_id(), t2.e2e_client_ids()).1["tcp-d"],
        t1_cid
    );
    r.disconnect(&t2);

    let udp_narrow = tcp_narrow.replace("'tcp'", "'udp'");
    let udp_doc = someipx_config::ConfigDocument::parse("udp-d.toml", &udp_narrow).unwrap();
    let (utx, _urx) = sync_channel(32);
    let u1 = r
        .attach_configured("u1".into(), utx.clone(), &udp_doc)
        .unwrap();
    let u1_cid = (u1.local_client_id(), u1.e2e_client_ids()).1["tcp-d"];
    r.disconnect(&u1);
    let u2 = r.attach_configured("u2".into(), utx, &udp_doc).unwrap();
    assert_ne!(
        (u2.local_client_id(), u2.e2e_client_ids()).1["tcp-d"],
        u1_cid
    );
    r.disconnect(&u2);
}

#[test]
fn network_sessions_use_independent_quota_and_do_not_exhaust_local_apps() {
    let r = Runtime::new(77);
    let mut net_sessions = Vec::new();
    for i in 0..MAX_NETWORK_SESSIONS {
        let (tx, rx) = sync_channel(4);
        let session = r.attach_network(format!("network-async-{i}"), tx).unwrap();
        net_sessions.push((session, rx));
    }
    // Network quota is now full.
    let (extra_tx, _extra_rx) = sync_channel(4);
    assert_eq!(
        r.attach_network("network-overflow".into(), extra_tx)
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    // All MAX_SESSIONS local application slots must still be exclusively available.
    let local_apps: Vec<_> = (0..MAX_SESSIONS)
        .map(|i| app(&r, &format!("local-{i}")))
        .collect();
    let (local_overflow_tx, _local_overflow_rx) = sync_channel(4);
    assert_eq!(
        r.attach("local-overflow".into(), local_overflow_tx)
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    let Reply::Snapshot { value } = r.observer_snapshot(1).unwrap() else {
        panic!("expected snapshot");
    };
    assert_eq!(value["applications"], MAX_SESSIONS);
    assert_eq!(value["network_sessions"], MAX_NETWORK_SESSIONS);
    assert_eq!(
        value["capacity"]["sessions_total_including_internal"],
        MAX_SESSIONS
    );
    assert_eq!(
        value["capacity"]["network_sessions_limit"],
        MAX_NETWORK_SESSIONS
    );
    assert_eq!(
        value["truncated"]["network_sessions"],
        MAX_NETWORK_SESSIONS.saturating_sub(DIAGNOSTIC_OBJECTS)
    );
    for (session, _rx) in net_sessions {
        r.disconnect(&session);
    }
    for (session, _rx) in local_apps {
        r.disconnect(&session);
    }
    let Reply::Snapshot { value } = r.observer_snapshot(2).unwrap() else {
        panic!("expected snapshot");
    };
    assert_eq!(value["applications"], 0);
    assert_eq!(value["network_sessions"], 0);

    // Network ingress sessions can dispatch inbound calls to local providers without failing
    // RemoteProxy interest checks.
    let (provider, prx) = app(&r, "local-provider");
    let svc = service();
    invoke(
        &r,
        &provider,
        1,
        Command::Provide {
            service: svc.clone(),
        },
    );
    invoke(
        &r,
        &provider,
        2,
        Command::RegisterMethod {
            service: svc.clone(),
            method: 1,
        },
    );
    while prx.try_recv().is_ok() {}
    let (ntx, nrx) = sync_channel(8);
    let ingress = r.attach_network("network-async-call".into(), ntx).unwrap();
    r.handle_inbound(
        &ingress,
        Request {
            id: 1,
            session: Some(*ingress),
            command: Command::Call {
                service: svc.clone(),
                method: 1,
                payload: Payload::from(b"ping".as_slice()),
                timeout_ms: 1000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        },
        RequestOrigin::Network {
            transport: RequestTransport::Udp,
            peer: "127.0.0.1:40000".parse().unwrap(),
            client_id: 1,
            session_id: 1,
        },
        None,
    );
    let token = match prx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected Invocation, got {other:?}"),
    };
    invoke(
        &r,
        &provider,
        3,
        Command::Reply {
            token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: Payload::from(b"pong".as_slice()),
            wire_prefix: None,
            confirm: false,
            sdk_failure: None,
            timing: None,
        },
    );
    assert!(matches!(
        nrx.recv().unwrap(),
        ServerMessage::Result {
            id: 1,
            result: Ok(Reply::Response { payload, .. }),
        } if payload.as_slice() == b"pong"
    ));
}

#[test]
fn expire_deadline_heap_handles_out_of_order_deadlines_and_lazy_compaction() {
    let r = Runtime::new(88);
    let (provider, prx) = app(&r, "provider");
    let (caller, crx) = app(&r, "caller");
    let svc = service();
    invoke(
        &r,
        &provider,
        1,
        Command::Provide {
            service: svc.clone(),
        },
    );
    invoke(
        &r,
        &provider,
        2,
        Command::RegisterMethod {
            service: svc.clone(),
            method: 1,
        },
    );
    while prx.try_recv().is_ok() {}
    while crx.try_recv().is_ok() {}

    // Submit a long-lived call followed by a short-lived call.
    invoke(
        &r,
        &caller,
        1,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let long_token = match prx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("unexpected {other:?}"),
    };
    invoke(
        &r,
        &caller,
        2,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 50,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let short_token = match prx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("unexpected {other:?}"),
    };
    let short_deadline_mono = r.test_sole_shard().calls.get(short_token).unwrap().deadline;
    let long_deadline_mono = r.test_sole_shard().calls.get(long_token).unwrap().deadline;
    assert!(short_deadline_mono < long_deadline_mono);
    let short_deadline = r.global.origin + Duration::from_micros(short_deadline_mono.as_micros());
    let long_deadline = r.global.origin + Duration::from_micros(long_deadline_mono.as_micros());

    // Expiring just before short_deadline expires neither call.
    r.expire_at(short_deadline - Duration::from_millis(1));
    assert_eq!(r.test_sole_shard().calls.len(), 2);

    // Expiring at short_deadline expires only the shorter call despite later insertion order.
    r.expire_at(short_deadline);
    assert!(r.test_sole_shard().calls.get(short_token).is_none());
    assert!(r.test_sole_shard().calls.get(long_token).is_some());
    assert!(matches!(
        crx.recv().unwrap(),
        ServerMessage::Result {
            id: 2,
            result: Err(Error {
                code: ErrorCode::Timeout,
                ..
            })
        }
    ));

    // Churn 400 completed calls while the long call stays active to verify lazy compaction.
    for op in 3..403u64 {
        invoke(
            &r,
            &caller,
            op,
            Command::Call {
                service: svc.clone(),
                method: 1,
                payload: Payload::new(),
                timeout_ms: 5000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        );
        let tok = match prx.recv().unwrap() {
            ServerMessage::Event(Event::Invocation { token, .. }) => token,
            other => panic!("unexpected {other:?}"),
        };
        invoke(
            &r,
            &provider,
            op + 10,
            Command::Reply {
                token: tok,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: Payload::new(),
                wire_prefix: None,
                confirm: false,
                sdk_failure: None,
                timing: None,
            },
        );
        let _ = crx.recv().unwrap();
    }
    assert_eq!(r.test_sole_shard().calls.len(), 1);
    assert!(
        r.test_sole_shard().calls.deadline_heap_len() <= 256,
        "stale heap entries should compact: {}",
        r.test_sole_shard().calls.deadline_heap_len()
    );

    // Finally expire the long call and verify the deadline heap drains cleanly.
    r.expire_at(long_deadline);
    assert!(r.test_sole_shard().calls.is_empty());
    assert_eq!(r.test_sole_shard().calls.deadline_heap_len(), 0);
}

#[test]
fn snapshot_concurrency_bound_applies_to_app_sessions_and_tracks_service_counts() {
    let r = Runtime::new(99);
    let (provider, prx) = app(&r, "provider");
    let (consumer, crx) = app(&r, "consumer");
    let svc = service();
    invoke(
        &r,
        &provider,
        1,
        Command::Provide {
            service: svc.clone(),
        },
    );
    invoke(
        &r,
        &consumer,
        1,
        Command::Use {
            service: svc.clone(),
        },
    );
    while prx.try_recv().is_ok() {}
    while crx.try_recv().is_ok() {}

    // Oversized diagnostics are pre-truncated when set, not re-serialized per snapshot.
    let huge = "x".repeat(DIAGNOSTIC_BYTES + 1024);
    r.update_diagnostics(serde_json::json!({"blob": huge}));

    // Fill all APP_SNAPSHOT_SLOTS with unread app-session snapshots in flight.
    for op in 2..(2 + APP_SNAPSHOT_SLOTS as u64) {
        invoke(&r, &consumer, op, Command::Snapshot);
    }
    // Next app-session snapshot must be rejected as busy, while the reserved
    // observer snapshot pool remains isolated and still succeeds.
    let overflow_op = 2 + APP_SNAPSHOT_SLOTS as u64;
    invoke(&r, &consumer, overflow_op, Command::Snapshot);
    assert!(r.observer_snapshot(1).is_ok());

    // Drain the queued snapshots: the first APP_SNAPSHOT_SLOTS succeed and include accurate counts.
    for op in 2..(2 + APP_SNAPSHOT_SLOTS as u64) {
        let ServerMessage::Result { id, result } = crx.recv().unwrap() else {
            panic!("expected snapshot result");
        };
        assert_eq!(id, op);
        let Reply::Snapshot { value } = result.unwrap() else {
            panic!("expected Reply::Snapshot");
        };
        assert_eq!(value["diagnostics"]["truncated"], true);
        let services = value["objects"]["services"].as_array().unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0]["providers"], 1);
        assert_eq!(services[0]["uses"], 1);
    }
    // The overflow snapshot received ResourceExhausted.
    let ServerMessage::Result { id, result } = crx.recv().unwrap() else {
        panic!("expected overflow result");
    };
    assert_eq!(id, overflow_op);
    assert_eq!(result.unwrap_err().code, ErrorCode::ResourceExhausted);

    // Once queued snapshots are drained, permits are released and another app snapshot succeeds.
    let recovery_op = overflow_op + 1;
    invoke(&r, &consumer, recovery_op, Command::Snapshot);
    let ServerMessage::Result { id, result } = crx.recv().unwrap() else {
        panic!("expected recovery snapshot result");
    };
    assert_eq!(id, recovery_op);
    assert!(matches!(result.unwrap(), Reply::Snapshot { .. }));
}

#[test]
fn take_network_publications_drains_in_bounded_batches_and_notifies_backlog() {
    let r = Runtime::new(101);
    let (provider, prx) = app(&r, "provider");
    let svc = service();
    invoke(
        &r,
        &provider,
        1,
        Command::Provide {
            service: svc.clone(),
        },
    );
    let _ = prx.recv();
    let Reply::Handle { handle } = public_reply(
        &r,
        &provider,
        2,
        Command::RegisterEvent {
            service: svc.clone(),
            event: 0x8001,
        },
        &prx,
    ) else {
        panic!("expected Registered");
    };
    let wake = r.network_publication_wakeup("local");
    let total = NETWORK_PUBLICATION_BATCH + 5;
    for i in 0..total {
        invoke(
            &r,
            &provider,
            3 + i as u64,
            Command::Publish {
                handle,
                payload: Payload::from(vec![i as u8]),
                wire_prefix: None,
            },
        );
        let _ = prx.recv();
    }
    let (first_batch, has_more) = r.take_network_publications(
        "local",
        NETWORK_PUBLICATION_BATCH,
        NETWORK_PUBLICATION_BATCH_BYTES,
    );
    assert_eq!(first_batch.len(), NETWORK_PUBLICATION_BATCH);
    assert!(has_more);
    // Backlog remains, so a wakeup permit must have been signaled.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_millis(50), wake.notified())
            .await
            .expect("backlog wakeup must be signaled");
    });
    let (second_batch, has_more) = r.take_network_publications(
        "local",
        NETWORK_PUBLICATION_BATCH,
        NETWORK_PUBLICATION_BATCH_BYTES,
    );
    assert_eq!(second_batch.len(), 5);
    assert!(!has_more);
    assert!(
        r.take_network_publications(
            "local",
            NETWORK_PUBLICATION_BATCH,
            NETWORK_PUBLICATION_BATCH_BYTES,
        )
        .0
        .is_empty()
    );
}

#[test]
fn domain_pause_and_resume_isolate_sibling_domains_and_survive_interface_flaps() {
    let r = Runtime::new(1);
    let (ptx, _prx) = runtime_channel(16);
    let (ctx, _crx) = runtime_channel(16);
    let provider = r.attach("provider".into(), ptx).unwrap();
    let consumer = r.attach("consumer".into(), ctx).unwrap();
    let svc_a = ServiceKey {
        domain: "dom_a".into(),
        service_id: 0x2001,
        instance_id: 1,
        major: 1,
    };
    let svc_b = ServiceKey {
        domain: "dom_b".into(),
        service_id: 0x2002,
        instance_id: 1,
        major: 1,
    };
    for (op, svc) in [(1, &svc_a), (2, &svc_b)] {
        invoke(
            &r,
            &provider,
            op * 10,
            Command::RegisterMethod {
                service: svc.clone(),
                method: 1,
            },
        );
        invoke(
            &r,
            &provider,
            op * 10 + 1,
            Command::Provide {
                service: svc.clone(),
            },
        );
        invoke(
            &r,
            &consumer,
            op * 10,
            Command::Use {
                service: svc.clone(),
            },
        );
    }
    assert!(r.ready(&svc_a));
    assert!(r.ready(&svc_b));

    let mut pause_rx = r.domain_pause_changes_for_shard(r.shard_for_domain("dom_a"));
    assert!(r.pause_domain("dom_a"));
    assert!(!r.pause_domain("dom_a")); // idempotent
    assert!(pause_rx.has_changed().unwrap());
    pause_rx.borrow_and_update();

    assert!(r.is_domain_paused("dom_a"));
    assert!(!r.is_domain_paused("dom_b"));
    assert!(!r.ready(&svc_a));
    assert!(r.ready(&svc_b));

    let snap = r.snapshot();
    assert_eq!(
        snap["objects"]["paused_domains"],
        serde_json::json!(["dom_a"])
    );

    // Interface flap while paused must NOT prematurely restore dom_a.
    r.set_domain_online("dom_a", false);
    r.set_domain_online("dom_a", true);
    assert!(r.is_domain_paused("dom_a"));
    assert!(!r.ready(&svc_a));
    assert!(r.ready(&svc_b));

    // Resuming while physically offline keeps dom_a unavailable until online arrives.
    r.set_domain_online("dom_a", false);
    assert!(r.resume_domain("dom_a").0);
    assert!(!r.is_domain_paused("dom_a"));
    assert!(!r.ready(&svc_a));
    r.set_domain_online("dom_a", true);
    assert!(r.ready(&svc_a));
    assert!(r.ready(&svc_b));
}

#[test]
fn attached_app_session_cannot_run_admin_commands_and_authorize_admin_passes_peer_identity() {
    struct DenyAdmin(std::sync::Arc<parking_lot::Mutex<Option<u32>>>);
    impl Authorizer for DenyAdmin {
        fn authorize(
            &self,
            command: &Command,
            context: &AuthorizationContext<'_>,
        ) -> Result<(), Error> {
            if matches!(
                command,
                Command::PauseDomain { .. } | Command::ReloadSecurity
            ) {
                *self.0.lock() = context.peer_identity.map(|p| p.uid);
                return Err(Error::new(ErrorCode::NotOwner, "policy denied admin"));
            }
            Ok(())
        }
    }
    let seen_uid = std::sync::Arc::new(parking_lot::Mutex::new(None));
    let r = Runtime::new(1);
    r.set_authorizer(Box::new(DenyAdmin(seen_uid.clone())));
    let (tx, mut rx) = runtime_channel(8);
    let app = r.attach("app".into(), tx).unwrap();
    for (id, cmd) in [
        (1, Command::ReloadSecurity),
        (
            2,
            Command::PauseDomain {
                domain: "local".into(),
            },
        ),
        (
            3,
            Command::ResumeDomain {
                domain: "local".into(),
            },
        ),
    ] {
        invoke(&r, &app, id, cmd);
        let ServerMessage::Result {
            result: Err(err), ..
        } = rx.try_recv().unwrap()
        else {
            panic!("expected NotOwner for admin command {id}");
        };
        assert_eq!(err.code, ErrorCode::NotOwner);
    }

    let peer = someipx_ipc::local_auth::PeerIdentity {
        uid: 4242,
        gid: 4242,
        pid: Some(99),
        instance_token: None,
    };
    let err = r
        .authorize_admin(
            7,
            &Command::PauseDomain {
                domain: "dom_a".into(),
            },
            &peer,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotOwner);
    assert_eq!(*seen_uid.lock(), Some(4242));
}

#[test]
fn per_session_pending_calls_and_memory_quotas_isolate_noisy_neighbor_and_zero_on_release() {
    let runtime = Runtime::with_config(
        901,
        crate::RuntimeConfig {
            worker_count: 1,
            max_sessions: 4,
            calls_quota_bytes: 64 * 1024,
            max_session_memory_bytes: 4096,
            max_session_pending_calls: 2,
            ..crate::RuntimeConfig::default()
        },
    );
    let (ptx, prx) = sync_channel(64);
    let (atx, arx) = sync_channel(64);
    let (btx, brx) = sync_channel(64);
    let (xtx, _xrx) = sync_channel(16);
    let (ytx, _yrx) = sync_channel(16);

    let prov = runtime.attach("provider".into(), ptx).unwrap();
    let app_a = runtime.attach("app-a".into(), atx).unwrap();
    let app_b = runtime.attach("app-b".into(), btx).unwrap();
    let extra = runtime.attach("extra".into(), xtx).unwrap();
    // 5th local session exceeds configured max_sessions = 4.
    assert_eq!(
        runtime.attach("overflow".into(), ytx).unwrap_err().code,
        ErrorCode::ResourceExhausted
    );
    runtime.disconnect(&extra);

    // Provider registers method 1 and event 0x8001 and provides service on domain "local".
    let svc = service();
    invoke(
        &runtime,
        &prov,
        1,
        Command::RegisterMethod {
            service: svc.clone(),
            method: 1,
        },
    );
    let _ = prx.try_recv().unwrap();
    invoke(
        &runtime,
        &prov,
        2,
        Command::RegisterEvent {
            service: svc.clone(),
            event: 0x8001,
        },
    );
    let ServerMessage::Result {
        result: Ok(Reply::Handle { handle: ev_a_pub }),
        ..
    } = prx.try_recv().unwrap()
    else {
        panic!("expected event handle");
    };
    invoke(
        &runtime,
        &prov,
        3,
        Command::Provide {
            service: svc.clone(),
        },
    );
    while prx.try_recv().is_ok() {}
    while arx.try_recv().is_ok() {}
    while brx.try_recv().is_ok() {}

    // App A fills its max_session_pending_calls = 2.
    for op in 1..=2u64 {
        invoke(
            &runtime,
            &app_a,
            op,
            Command::Call {
                service: svc.clone(),
                method: 1,
                payload: vec![1u8; 64].into(),
                timeout_ms: 5000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        );
    }
    let mut tokens_a = Vec::new();
    for _ in 0..2 {
        let ServerMessage::Event(Event::Invocation { token, .. }) = prx.try_recv().unwrap() else {
            panic!("expected invocation from app-a");
        };
        tokens_a.push(token);
    }
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 2);

    // 3rd call from App A is rejected with ResourceExhausted.
    invoke(
        &runtime,
        &app_a,
        3,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![1u8; 64].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 3,
        result: Err(err),
    } = arx.try_recv().unwrap()
    else {
        panic!("expected ResourceExhausted for app-a 3rd call");
    };
    assert_eq!(err.code, ErrorCode::ResourceExhausted);

    // Sibling App B on the SAME shard succeeds cleanly!
    invoke(
        &runtime,
        &app_b,
        1,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![2u8; 64].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Event(Event::Invocation { token: token_b, .. }) = prx.try_recv().unwrap()
    else {
        panic!("expected invocation from app-b");
    };
    invoke(
        &runtime,
        &prov,
        10,
        Command::Reply {
            token: token_b,
            message_type: message_type::RESPONSE,
            return_code: 0,
            payload: b"ok-b".to_vec().into(),
            confirm: false,
            sdk_failure: None,
            timing: None,
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 1,
        result: Ok(Reply::Response { payload, .. }),
    } = brx.try_recv().unwrap()
    else {
        panic!("expected response for app-b");
    };
    assert_eq!(payload.as_slice(), b"ok-b");
    assert_eq!(app_b.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_b.0.session_quota.memory_used(), 0);

    // Complete App A's 2 calls -> quota returns to exact 0.
    for (idx, token) in tokens_a.into_iter().enumerate() {
        invoke(
            &runtime,
            &prov,
            20 + idx as u64,
            Command::Reply {
                token,
                message_type: message_type::RESPONSE,
                return_code: 0,
                payload: vec![].into(),
                confirm: false,
                sdk_failure: None,
                timing: None,
                wire_prefix: None,
            },
        );
        let _ = arx.try_recv().unwrap();
    }
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_a.0.session_quota.memory_used(), 0);

    // App A fills max_session_memory_bytes = 4096 with one 3000-byte pending call,
    // so a second 2000-byte call from App A is rejected while App B still succeeds.
    invoke(
        &runtime,
        &app_a,
        30,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xaa; 3000].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let _ = prx.try_recv().unwrap();
    invoke(
        &runtime,
        &app_a,
        31,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xbb; 2000].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 31,
        result: Err(err),
    } = arx.try_recv().unwrap()
    else {
        panic!("expected memory ResourceExhausted for app-a");
    };
    assert_eq!(err.code, ErrorCode::ResourceExhausted);

    // App B can still issue a 3000-byte call on the same shard!
    invoke(
        &runtime,
        &app_b,
        32,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xcc; 3000].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Event(Event::Invocation {
        token: token_b2, ..
    }) = prx.try_recv().unwrap()
    else {
        panic!("expected invocation from app-b under app-a memory pressure");
    };
    invoke(
        &runtime,
        &prov,
        33,
        Command::Reply {
            token: token_b2,
            message_type: message_type::RESPONSE,
            return_code: 0,
            payload: vec![].into(),
            confirm: false,
            sdk_failure: None,
            timing: None,
            wire_prefix: None,
        },
    );
    let _ = brx.try_recv().unwrap();

    // Provider publishing oversized event (> 4096) or exhausting its session memory is rejected cleanly,
    // and draining publications releases the session's byte quota to 0.
    invoke(
        &runtime,
        &prov,
        40,
        Command::Publish {
            handle: ev_a_pub,
            payload: vec![0xdd; 3000].into(),
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 40,
        result: Ok(Reply::Accepted),
    } = prx.try_recv().unwrap()
    else {
        panic!("first publish should succeed");
    };
    assert_eq!(prov.0.session_quota.memory_used(), 3000);
    invoke(
        &runtime,
        &prov,
        41,
        Command::Publish {
            handle: ev_a_pub,
            payload: vec![0xee; 2000].into(),
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 41,
        result: Err(pub_err),
    } = prx.try_recv().unwrap()
    else {
        panic!("second publish should hit per-session memory limit");
    };
    assert_eq!(pub_err.code, ErrorCode::ResourceExhausted);
    let drained = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(drained.len(), 1);
    drop(drained);
    assert_eq!(prov.0.session_quota.memory_used(), 0);

    // Disconnecting App A with an in-flight pending call zeroes its quota cleanly.
    runtime.disconnect(&app_a);
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_a.0.session_quota.memory_used(), 0);
    runtime.disconnect(&app_b);
    runtime.disconnect(&prov);
    assert_eq!(runtime.global.calls_quota.leased(), 0);
}

#[test]
fn global_centralized_memory_bounds_multi_session_calls_and_publications_and_cross_shard_field_plus_call()
 {
    // Part 1: Multi-session sum of centralized call payloads + queued network
    // publications must strictly obey global `centralized_memory_bytes` (`calls_quota_bytes`).
    let runtime = Arc::new(Runtime::with_config(
        902,
        RuntimeConfig {
            worker_count: 2,
            max_sessions: 16,
            registry_quota_bytes: 64 * 1024,
            calls_quota_bytes: 8 * 1024, // 8 KiB global centralized ceiling
            max_session_memory_bytes: 6 * 1024, // 6 KiB per-session ceiling
            max_session_pending_calls: 32,
            quota_chunk_bytes: 1024,
            clock: None,
        },
    ));
    let (prov, prx) = app(&runtime, "prov");
    let (app_a, rx_a) = app(&runtime, "app-a");
    let (app_b, rx_b) = app(&runtime, "app-b");

    let accept_handle =
        |rt: &Runtime, session: &SessionHandle, rx: &Receiver, id: u64, cmd: Command| -> u64 {
            invoke(rt, session, id, cmd);
            loop {
                match rx.try_recv().unwrap() {
                    ServerMessage::Result {
                        id: got,
                        result: Ok(Reply::Handle { handle }),
                    } if got == id => return handle,
                    ServerMessage::Event(_) => continue,
                    other => panic!("expected Handle for id={id}, got {other:?}"),
                }
            }
        };

    let svc = service();
    let _mh = accept_handle(
        &runtime,
        &prov,
        &prx,
        1,
        Command::RegisterMethod {
            service: svc.clone(),
            method: 1,
        },
    );
    let ev_pub = accept_handle(
        &runtime,
        &prov,
        &prx,
        2,
        Command::RegisterEvent {
            service: svc.clone(),
            event: 0x8001,
        },
    );
    let _ph = accept_handle(
        &runtime,
        &prov,
        &prx,
        3,
        Command::Provide {
            service: svc.clone(),
        },
    );
    let _ua = accept_handle(
        &runtime,
        &app_a,
        &rx_a,
        1,
        Command::Use {
            service: svc.clone(),
        },
    );
    let _ub = accept_handle(
        &runtime,
        &app_b,
        &rx_b,
        1,
        Command::Use {
            service: svc.clone(),
        },
    );
    while prx.try_recv().is_ok() {}
    while rx_a.try_recv().is_ok() {}
    while rx_b.try_recv().is_ok() {}

    // App A holds 3.5 KiB call payload (well within its 6 KiB per-session limit).
    invoke(
        &runtime,
        &app_a,
        10,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xaa; 3500].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let _inv_a = match prx.try_recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected invocation from app_a, got {other:?}"),
    };

    // App B holds another 3.5 KiB call payload (total ~7.5 KiB including metadata, still <= 8 KiB).
    invoke(
        &runtime,
        &app_b,
        11,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xbb; 3500].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let _inv_b = match prx.try_recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected invocation from app_b, got {other:?}"),
    };

    // Provider publishing a 2 KiB event now MUST exceed global 8 KiB ceiling
    // even though provider's own per-session usage is 0!
    invoke(
        &runtime,
        &prov,
        20,
        Command::Publish {
            handle: ev_pub,
            payload: vec![0xcc; 2048].into(),
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 20,
        result: Err(pub_err),
    } = prx.try_recv().unwrap()
    else {
        panic!("expected global centralized_memory_bytes rejection for publish");
    };
    assert_eq!(pub_err.code, ErrorCode::ResourceExhausted);
    assert_eq!(
        prov.0.session_quota.memory_used(),
        0,
        "rejected publish must roll back per-session reservation immediately"
    );

    // Another 2 KiB call from App B must also hit the global 8 KiB ceiling.
    invoke(
        &runtime,
        &app_b,
        12,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xdd; 2048].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 12,
        result: Err(call_err),
    } = rx_b.try_recv().unwrap()
    else {
        panic!("expected global centralized_memory_bytes rejection for second call");
    };
    assert_eq!(call_err.code, ErrorCode::ResourceExhausted);

    // Verify RuntimeInspection invariants hold with active calls + zero leaks on cleanup.
    let mid = runtime.inspect();
    assert_eq!(
        mid.calls_quota.total_shard_used_bytes,
        mid.calls_quota.exact_live_charged_bytes
    );
    assert_eq!(
        mid.calls_quota.global_leased_bytes,
        mid.calls_quota.total_shard_reserved_bytes
    );
    assert!(mid.calls_quota.global_leased_bytes <= mid.calls_quota.limit_bytes);

    // Disconnect App A -> frees its 3.5 KiB -> now provider's 2 KiB publish succeeds!
    runtime.disconnect(&app_a);
    invoke(
        &runtime,
        &prov,
        21,
        Command::Publish {
            handle: ev_pub,
            payload: vec![0xcc; 2048].into(),
            wire_prefix: None,
        },
    );
    assert!(matches!(
        prx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 21,
            result: Ok(Reply::Accepted)
        }
    ));
    let mid_pub = runtime.inspect();
    assert_eq!(
        mid_pub.calls_quota.total_shard_used_bytes,
        mid_pub.calls_quota.exact_live_charged_bytes
    );
    let drained = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(drained.len(), 1);
    drop(drained);
    runtime.disconnect(&app_b);
    runtime.disconnect(&prov);
    let clean = runtime.inspect();
    assert_eq!(clean.calls_quota.global_leased_bytes, 0);
    assert_eq!(clean.calls_quota.total_shard_used_bytes, 0);
    assert_eq!(clean.calls_quota.exact_live_charged_bytes, 0);

    // Part 2: Cross-shard concurrent Field retain + Centralized Call on ONE local
    // session must NEVER exceed `max_session_memory_bytes` (single atomic ByteBudget, zero TOCTOU).
    let rt_cross = Arc::new(Runtime::with_config(
        903,
        RuntimeConfig {
            worker_count: 4,
            max_sessions: 16,
            registry_quota_bytes: 256 * 1024,
            calls_quota_bytes: 256 * 1024,
            max_session_memory_bytes: 4096, // 4 KiB strict per-session ceiling
            max_session_pending_calls: 64,
            quota_chunk_bytes: 4096,
            clock: None,
        },
    ));
    // Find two domains that deterministically map to distinct shards.
    let dom_a = "dom_a";
    let shard_a = rt_cross.shard_for_domain(dom_a);
    let dom_b = (0..64)
        .map(|i| format!("dom_b_{i}"))
        .find(|d| rt_cross.shard_for_domain(d) != shard_a)
        .expect("distinct shard domain");
    let svc_a = ServiceKey {
        domain: dom_a.into(),
        service_id: 0x3100,
        instance_id: 1,
        major: 1,
    };
    let svc_b = ServiceKey {
        domain: dom_b.clone(),
        service_id: 0x3200,
        instance_id: 1,
        major: 1,
    };
    let (dual, dual_rx) = app(&rt_cross, "dual-shard-app");
    let (peer_prov, peer_rx) = app(&rt_cross, "peer-prov");
    let field_h = accept_handle(
        &rt_cross,
        &dual,
        &dual_rx,
        1,
        Command::RegisterField {
            service: svc_a.clone(),
            field: 1,
            getter: Some(1),
            setter: None,
            notifier: None,
            initial: Some(vec![].into()),
            initial_wire_prefix: None,
        },
    );
    let _p_a = accept_handle(
        &rt_cross,
        &dual,
        &dual_rx,
        2,
        Command::Provide { service: svc_a },
    );
    let _m_b = accept_handle(
        &rt_cross,
        &peer_prov,
        &peer_rx,
        1,
        Command::RegisterMethod {
            service: svc_b.clone(),
            method: 1,
        },
    );
    let _p_b = accept_handle(
        &rt_cross,
        &peer_prov,
        &peer_rx,
        2,
        Command::Provide {
            service: svc_b.clone(),
        },
    );
    let _u_b = accept_handle(
        &rt_cross,
        &dual,
        &dual_rx,
        3,
        Command::Use {
            service: svc_b.clone(),
        },
    );
    while dual_rx.try_recv().is_ok() {}
    while peer_rx.try_recv().is_ok() {}

    // Hammer concurrent Field updates (on shard A) and Centralized Calls (on shard B)
    // for the SAME session `dual`, each requesting 2500 bytes (> 4096 / 2), so at most
    // ONE can ever be admitted simultaneously and `memory_used()` must NEVER exceed 4096.
    let rt1 = Arc::clone(&rt_cross);
    let dual1 = dual.clone();
    let rt2 = Arc::clone(&rt_cross);
    let dual2 = dual.clone();
    let svc_b2 = svc_b.clone();
    let max_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let max1 = Arc::clone(&max_seen);
    let max2 = Arc::clone(&max_seen);

    let t_field = std::thread::spawn(move || {
        for i in 100u64..180 {
            invoke(
                &rt1,
                &dual1,
                i,
                Command::UpdateField {
                    handle: field_h,
                    payload: vec![0x11; 2500].into(),
                    notify: false,
                    wire_prefix: None,
                },
            );
            max1.fetch_max(
                dual1.0.session_quota.memory_used(),
                std::sync::atomic::Ordering::Relaxed,
            );
            // Reset to empty to churn the budget against concurrent Calls.
            invoke(
                &rt1,
                &dual1,
                i + 1000,
                Command::UpdateField {
                    handle: field_h,
                    payload: vec![].into(),
                    notify: false,
                    wire_prefix: None,
                },
            );
        }
    });
    let t_call = std::thread::spawn(move || {
        for i in 2000u64..2080 {
            invoke(
                &rt2,
                &dual2,
                i,
                Command::Call {
                    service: svc_b2.clone(),
                    method: 1,
                    payload: vec![0x22; 2500].into(),
                    timeout_ms: 5000,
                    fire_and_forget: false,
                    wire_prefix: None,
                },
            );
            max2.fetch_max(
                dual2.0.session_quota.memory_used(),
                std::sync::atomic::Ordering::Relaxed,
            );
            while let Ok(ServerMessage::Event(Event::Invocation { token, .. })) = peer_rx.try_recv()
            {
                let _ = rt2.handle(
                    &peer_prov,
                    Request {
                        id: token,
                        session: Some(peer_prov.session()),
                        command: Command::Reply {
                            confirm: false,
                            sdk_failure: None,
                            timing: None,
                            token,
                            message_type: message_type::RESPONSE,
                            return_code: return_code::OK,
                            payload: vec![].into(),
                            wire_prefix: None,
                        },
                    },
                );
            }
        }
    });
    t_field.join().unwrap();
    t_call.join().unwrap();

    assert!(
        max_seen.load(std::sync::atomic::Ordering::Relaxed) <= 4096,
        "unified atomic per-session ByteBudget must never exceed 4096 across concurrent shards, saw {}",
        max_seen.load(std::sync::atomic::Ordering::Relaxed)
    );
    rt_cross.disconnect(&dual);
    assert_eq!(dual.0.session_quota.memory_used(), 0);
    assert_eq!(dual.0.session_quota.pending_calls_used(), 0);
}

#[test]
fn field_registration_single_authoritative_validation_and_budget_preservation() {
    let cfg = RuntimeConfig {
        max_session_memory_bytes: 320,
        ..Default::default()
    };
    let runtime = Runtime::with_config(1, cfg);
    let (tx, mut rx) = runtime_channel(64);
    let app = runtime.attach("field-validator".into(), tx).unwrap();
    let s1 = ServiceKey {
        domain: "dom-a".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };
    let s2 = ServiceKey {
        domain: "dom-b".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };

    // Empty capability -> InvalidConfig (even with oversized payload, validation wins before budget).
    invoke(
        &runtime,
        &app,
        1,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: None,
            setter: None,
            notifier: None,
            initial: Some(vec![0u8; 512].into()),
            initial_wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 1,
        result: Err(e),
    } = rx.try_recv().unwrap()
    else {
        panic!("expected InvalidConfig");
    };
    assert_eq!(e.code, ErrorCode::InvalidConfig);

    // Getter == Setter -> Conflict.
    invoke(
        &runtime,
        &app,
        2,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(5),
            setter: Some(5),
            notifier: None,
            initial: Some(vec![1u8; 8].into()),
            initial_wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 2,
        result: Err(e),
    } = rx.try_recv().unwrap()
    else {
        panic!("expected Conflict");
    };
    assert_eq!(e.code, ErrorCode::Conflict);

    // Register ordinary method 10 and event 0x8010 -> Field colliding with either fails with Conflict.
    invoke(
        &runtime,
        &app,
        3,
        Command::RegisterMethod {
            service: s1.clone(),
            method: 10,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 3,
            result: Ok(Reply::Handle { .. })
        }
    ));
    invoke(
        &runtime,
        &app,
        4,
        Command::RegisterEvent {
            service: s1.clone(),
            event: 0x8010,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 4,
            result: Ok(Reply::Handle { .. })
        }
    ));
    invoke(
        &runtime,
        &app,
        5,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(10),
            setter: None,
            notifier: None,
            initial: Some(vec![1u8; 8].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 5, result: Err(e) } if e.code == ErrorCode::Conflict
    ));
    invoke(
        &runtime,
        &app,
        6,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: None,
            setter: None,
            notifier: Some(0x8010),
            initial: Some(vec![1u8; 8].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 6, result: Err(e) } if e.code == ErrorCode::Conflict
    ));

    // Valid Field exceeding retained_field_bytes fails cleanly with ResourceExhausted and leaks nothing.
    invoke(
        &runtime,
        &app,
        7,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(20),
            setter: Some(21),
            notifier: Some(0x8020),
            initial: Some(vec![9u8; 512].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 7, result: Err(e) } if e.code == ErrorCode::ResourceExhausted
    ));

    // Same Field with fitting payload now succeeds (proving prior failure left zero stale ownership).
    invoke(
        &runtime,
        &app,
        8,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(20),
            setter: Some(21),
            notifier: Some(0x8020),
            initial: Some(vec![42u8; 16].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 8,
            result: Ok(Reply::Handle { .. })
        }
    ));

    // Duplicate Field ID on s1 -> Conflict; identical identifiers on s2 -> Ok!
    invoke(
        &runtime,
        &app,
        9,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(30),
            setter: None,
            notifier: None,
            initial: Some(vec![1u8; 8].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 9, result: Err(e) } if e.code == ErrorCode::Conflict
    ));
    invoke(
        &runtime,
        &app,
        10,
        Command::RegisterField {
            service: s2,
            field: 1,
            getter: Some(20),
            setter: Some(21),
            notifier: Some(0x8020),
            initial: Some(vec![7u8; 16].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 10,
            result: Ok(Reply::Handle { .. })
        }
    ));

    runtime.disconnect(&app);
    assert_eq!(app.0.session_quota.memory_used(), 0);
}

#[test]
fn subscription_group_set_is_budgeted_before_admission_and_reclaimed_on_release_and_disconnect() {
    let groups_1024: Vec<u16> = (1..=1024).collect();
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let make_doc = |groups: &[u16]| {
        let cfg = format!(
            "schema_version=1\n[[domains]]\nname=\"secure\"\ninterface=\"{iface}\"\naddress=\"127.0.0.1\"\n[[remote_services]]\naddress=\"127.0.0.1\"\ndomain=\"secure\"\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30280\nttl_seconds=60\ngroups={groups:?}\n[[remote_services.events]]\nid=32769\ntransport=\"udp\"\ngroups={groups:?}\n"
        );
        someipx_config::ConfigDocument::parse("test", &cfg).unwrap()
    };
    let svc = ServiceKey {
        domain: "secure".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };

    // 1. Small registry quota (1024 B) MUST reject a first-command Subscribe spanning 1024 groups
    // without mutating demand periods or leaking registry bytes.
    let doc_many = make_doc(&groups_1024);
    let tight = Runtime::with_config(
        1,
        RuntimeConfig {
            registry_quota_bytes: 1024,
            quota_chunk_bytes: 128,
            ..RuntimeConfig::default()
        },
    );
    let (tx, mut rx) = crate::runtime_channel(32);
    let s = tight
        .attach_configured("tight".into(), tx, &doc_many)
        .unwrap();
    tight.handle(
        &s,
        Request {
            id: 1,
            session: Some(s.session()),
            command: Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 1,
            result: Err(Error {
                code: ErrorCode::ResourceExhausted,
                resource_cause: Some(ResourceCause::SingleItemTooLarge),
                ..
            }),
            ..
        }
    ));
    assert!(tight.service_group_demand_periods(&svc).is_empty());
    let Reply::Snapshot { value } = tight.observer_snapshot(1).unwrap() else {
        panic!()
    };
    assert_eq!(value["capacity"]["registry_bytes_used"].as_u64(), Some(0));
    tight.disconnect(&s);
    assert!(tight.service_group_demand_periods(&svc).is_empty());

    // 2. Compare per-subscription registry byte charge for 1 group vs 1024 groups and
    // verify exact symmetric return to baseline on release and disconnect.
    let measure = |groups: &[u16]| -> u64 {
        let doc = make_doc(groups);
        let rt = Runtime::new(1);
        let (tx, mut rx) = crate::runtime_channel(64);
        let s = rt.attach_configured("budget".into(), tx, &doc).unwrap();
        let used = || {
            let Reply::Snapshot { value } = rt.observer_snapshot(1).unwrap() else {
                panic!()
            };
            value["capacity"]["registry_bytes_used"].as_u64().unwrap()
        };
        let before = used();
        let mut handles = Vec::new();
        for seq in 1..=4u64 {
            rt.handle(
                &s,
                Request {
                    id: seq,
                    session: Some(s.session()),
                    command: Command::Subscribe {
                        service: svc.clone(),
                        events: vec![32769],
                    },
                },
            );
            while let Ok(msg) = rx.try_recv() {
                if let ServerMessage::Result {
                    id,
                    result: Ok(Reply::Handle { handle }),
                } = msg
                    && id == seq
                {
                    handles.push(handle);
                }
            }
        }
        assert_eq!(handles.len(), 4);
        assert_eq!(rt.service_group_demand_periods(&svc).len(), groups.len());
        let during = used();
        // Release 3 handles explicitly, disconnect the 4th.
        for (idx, h) in handles.iter().take(3).enumerate() {
            rt.handle(
                &s,
                Request {
                    id: 100 + idx as u64,
                    session: Some(s.session()),
                    command: Command::Release { handle: *h },
                },
            );
        }
        assert_eq!(rt.service_group_demand_periods(&svc).len(), groups.len());
        rt.disconnect(&s);
        assert_eq!(used(), before);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        during - before
    };

    let charge_1 = measure(&[1]);
    let charge_1024 = measure(&groups_1024);
    assert!(
        charge_1024 > charge_1,
        "1024-group subscriptions ({charge_1024}) must charge strictly more than 1-group ({charge_1})"
    );
}

#[test]
fn effective_config_expansion_shared_index_budget_and_local_to_remote_transition() {
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let make_doc = |groups: &[u16]| -> someipx_config::ConfigDocument {
        let cfg = format!(
            r#"schema_version=1
[[domains]]
name="secure"
interface="{iface}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="secure"
service_id=4660
instance_id=1
major=1
udp_port=30280
ttl_seconds=60
groups={groups:?}
[[remote_services.events]]
id=32769
transport="udp"
groups={groups:?}
"#
        );
        someipx_config::ConfigDocument::parse("test", &cfg).unwrap()
    };
    let make_effective = |groups: &[u16]| -> someipx_config::EffectiveConfig {
        let mut store = someipx_config::ConfigStore::new();
        if !groups.is_empty() {
            store.attach("cfg", vec![make_doc(groups)]).unwrap();
        }
        store.effective().clone()
    };
    let svc = ServiceKey {
        domain: "secure".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };
    let invoke_handle = |rt: &Runtime,
                         s: &SessionHandle,
                         rx: &mut crate::RuntimeReceiver,
                         id: u64,
                         command: Command|
     -> Result<u64, Error> {
        rt.handle(
            s,
            Request {
                id,
                session: Some(s.session()),
                command,
            },
        );
        while let Ok(msg) = rx.try_recv() {
            if let ServerMessage::Result { id: rid, result } = msg
                && rid == id
            {
                return match result {
                    Ok(Reply::Handle { handle }) => Ok(handle),
                    Ok(other) => panic!("unexpected reply: {other:?}"),
                    Err(e) => Err(e),
                };
            }
        }
        panic!("missing reply for {id}")
    };
    let invoke_ok = |rt: &Runtime,
                     s: &SessionHandle,
                     rx: &mut crate::RuntimeReceiver,
                     id: u64,
                     command: Command| {
        rt.handle(
            s,
            Request {
                id,
                session: Some(s.session()),
                command,
            },
        );
        while let Ok(msg) = rx.try_recv() {
            if let ServerMessage::Result { id: rid, result } = msg
                && rid == id
            {
                result.unwrap();
                return;
            }
        }
        panic!("missing reply for {id}")
    };
    let used = |rt: &Runtime| -> u64 {
        let Reply::Snapshot { value } = rt.observer_snapshot(1).unwrap() else {
            panic!()
        };
        value["capacity"]["registry_bytes_used"].as_u64().unwrap()
    };

    // 1. 8 KiB budget admits 1-group subscription cleanly and rejects 128- and 1024-group subscriptions.
    for count in [1u16, 128, 1024] {
        let groups: Vec<u16> = (1..=count).collect();
        let doc = make_doc(&groups);
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 8192,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let (tx, mut rx) = crate::runtime_channel(32);
        let s = rt.attach_configured("app".into(), tx, &doc).unwrap();
        let _use_h = invoke_handle(
            &rt,
            &s,
            &mut rx,
            1,
            Command::Use {
                service: svc.clone(),
            },
        )
        .unwrap();
        let base = used(&rt);
        let res = invoke_handle(
            &rt,
            &s,
            &mut rx,
            2,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        );
        if count == 1 {
            let h = res.unwrap();
            assert_eq!(rt.service_group_demand_periods(&svc).len(), 1);
            assert!(used(&rt) > base);
            invoke_ok(&rt, &s, &mut rx, 3, Command::Release { handle: h });
            assert_eq!(used(&rt), base);
            assert!(rt.service_group_demand_periods(&svc).is_empty());
        } else {
            assert!(matches!(
                res,
                Err(Error {
                    code: ErrorCode::ResourceExhausted,
                    resource_cause: Some(ResourceCause::SingleItemTooLarge),
                    ..
                })
            ));
            assert_eq!(used(&rt), base);
            assert!(rt.service_group_demand_periods(&svc).is_empty());
        }
        rt.disconnect(&s);
        assert_eq!(used(&rt), 0);
    }

    // 2. Late effective config expansion hitting 8 KiB budget keeps handle & billing consistent.
    {
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 8192,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let (tx, mut rx) = crate::runtime_channel(32);
        let s = rt.attach("unconfigured".into(), tx).unwrap();
        let h = invoke_handle(
            &rt,
            &s,
            &mut rx,
            1,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap();
        let before_expand = used(&rt);
        assert!(rt.service_group_demand_periods(&svc).is_empty());

        let huge_groups: Vec<u16> = (1..=1024).collect();
        let err = rt
            .sync_effective_event_groups(&make_effective(&huge_groups))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceExhausted);
        assert_eq!(used(&rt), before_expand);
        assert!(rt.service_group_demand_periods(&svc).is_empty());

        // Small contract expansion succeeds, then replacement preserves group 1, then removal reclaims all.
        rt.sync_effective_event_groups(&make_effective(&[1, 2]))
            .unwrap();
        let p1 = rt.service_group_demand_periods(&svc)[&1];
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 2);
        assert!(used(&rt) > before_expand);

        rt.sync_effective_event_groups(&make_effective(&[1, 3]))
            .unwrap();
        let periods_after_replace = rt.service_group_demand_periods(&svc);
        assert_eq!(periods_after_replace.get(&1), Some(&p1));
        assert!(!periods_after_replace.contains_key(&2));
        assert!(periods_after_replace.contains_key(&3));

        rt.sync_effective_event_groups(&make_effective(&[]))
            .unwrap();
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        assert_eq!(used(&rt), before_expand);

        invoke_ok(&rt, &s, &mut rx, 2, Command::Release { handle: h });
        assert_eq!(used(&rt), 0);
        rt.disconnect(&s);
    }

    // 3. Shared group demand index budget is owned by group lifecycle (not bound to 1st subscriber)
    // and survives releasing the 1st subscriber before disconnecting the 2nd.
    {
        let groups: Vec<u16> = (1..=128).collect();
        let doc = make_doc(&groups);
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 256 * 1024,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let (tx1, mut rx1) = crate::runtime_channel(32);
        let (tx2, mut rx2) = crate::runtime_channel(32);
        let s1 = rt.attach_configured("c1".into(), tx1, &doc).unwrap();
        let s2 = rt.attach_configured("c2".into(), tx2, &doc).unwrap();
        let h1 = invoke_handle(
            &rt,
            &s1,
            &mut rx1,
            1,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap();
        let after_first = used(&rt);
        let periods_first = rt.service_group_demand_periods(&svc);
        assert_eq!(periods_first.len(), 128);

        let h2 = invoke_handle(
            &rt,
            &s2,
            &mut rx2,
            1,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap();
        let after_second = used(&rt);
        let second_handle_only = after_second - after_first;
        // Second subscriber pays only its own handle metadata + BTreeSet<u16>, NOT a duplicate shared index!
        assert!(second_handle_only < after_first);

        // Release 1st subscriber FIRST -> only 1st handle metadata is freed; shared index & periods remain intact!
        invoke_ok(&rt, &s1, &mut rx1, 2, Command::Release { handle: h1 });
        assert_eq!(used(&rt), after_first);
        assert_eq!(rt.service_group_demand_periods(&svc), periods_first);

        // Disconnect 2nd subscriber -> both 2nd handle and shared index are reclaimed cleanly.
        let _ = h2;
        rt.disconnect(&s2);
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        rt.disconnect(&s1);
    }

    // 4. Local-to-remote transition assigns EventgroupDemandPeriods inline without extra quota consumption.
    {
        let groups: Vec<u16> = (1..=64).collect();
        let doc = make_doc(&groups);
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 256 * 1024,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let (ptx, mut prx) = crate::runtime_channel(32);
        let (ctx, mut crx) = crate::runtime_channel(32);
        let prov = rt.attach("provider".into(), ptx).unwrap();
        let cons = rt.attach_configured("consumer".into(), ctx, &doc).unwrap();
        let provide_h = invoke_handle(
            &rt,
            &prov,
            &mut prx,
            1,
            Command::Provide {
                service: svc.clone(),
            },
        )
        .unwrap();
        let _event_h = invoke_handle(
            &rt,
            &prov,
            &mut prx,
            2,
            Command::RegisterEvent {
                service: svc.clone(),
                event: 32769,
            },
        )
        .unwrap();
        let sub_h = invoke_handle(
            &rt,
            &cons,
            &mut crx,
            1,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap();
        // Locally offered -> no remote demand periods yet, but group demand index is already budgeted.
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        let used_with_provider = used(&rt);

        // Provider withdraws -> service becomes remote and all 64 groups receive fresh periods with zero extra charge.
        invoke_ok(
            &rt,
            &prov,
            &mut prx,
            3,
            Command::Release { handle: provide_h },
        );
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 64);
        assert!(used(&rt) < used_with_provider);

        invoke_ok(&rt, &cons, &mut crx, 2, Command::Release { handle: sub_h });
        rt.disconnect(&prov);
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        rt.disconnect(&cons);
    }
}

#[test]
fn partial_effective_config_expansion_isolates_rejected_consumer_and_recovers_after_capacity_frees()
{
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let groups: Vec<u16> = (1..=80).collect();
    let cfg = format!(
        r#"schema_version=1
[[domains]]
name="secure"
interface="{iface}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="secure"
service_id=4660
instance_id=1
major=1
udp_port=30280
ttl_seconds=60
groups={groups:?}
[[remote_services.events]]
id=32769
transport="udp"
groups={groups:?}
"#
    );
    let doc = someipx_config::ConfigDocument::parse("test", &cfg).unwrap();
    let mut store = someipx_config::ConfigStore::new();
    store.attach("cfg", vec![doc]).unwrap();
    let effective = store.effective().clone();
    let svc = ServiceKey {
        domain: "secure".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };
    let used = |rt: &Runtime| -> u64 {
        let Reply::Snapshot { value } = rt.observer_snapshot(1).unwrap() else {
            panic!()
        };
        value["capacity"]["registry_bytes_used"].as_u64().unwrap()
    };

    // 1. Tight 8 KiB budget: first app expands (80 groups), second app is budget-rejected,
    // receives Rejected (never Active or Notification), and recovers after first app releases.
    {
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 8192,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let mut apps = Vec::new();
        for name in ["one", "two"] {
            let (tx, mut rx) = crate::runtime_channel(32);
            let s = rt.attach(name.into(), tx).unwrap();
            let mut sub = 0;
            for (id, cmd) in [
                (
                    1,
                    Command::Use {
                        service: svc.clone(),
                    },
                ),
                (
                    2,
                    Command::Subscribe {
                        service: svc.clone(),
                        events: vec![32769],
                    },
                ),
            ] {
                rt.handle(
                    &s,
                    Request {
                        id,
                        session: Some(s.session()),
                        command: cmd,
                    },
                );
                while let Ok(m) = rx.try_recv() {
                    if let ServerMessage::Result {
                        id: 2,
                        result: Ok(Reply::Handle { handle }),
                    } = m
                    {
                        sub = handle;
                    }
                }
            }
            apps.push((s, rx, sub));
        }
        let err = rt.sync_effective_event_groups(&effective).unwrap_err();
        assert!(rt.global.registry_quota.rejections.has_active());
        assert!(!rt.global.calls_quota.rejections.has_active());
        assert_eq!(err.code, ErrorCode::ResourceExhausted);
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 80);

        let intents: std::collections::BTreeSet<u64> = rt
            .subscription_intents()
            .into_iter()
            .filter(|(_, s, evs)| s == &svc && evs.contains(&32769))
            .map(|(h, _, _)| h)
            .collect();
        assert_eq!(intents, std::collections::BTreeSet::from([apps[0].2]));

        rt.network_subscription_status(&svc, &[32769], SubscriptionState::Active, Some(&intents));
        rt.deliver_network_notification(svc.clone(), 32769, None, vec![42].into(), None);

        let drain_events = |rx: &mut crate::RuntimeReceiver| -> (Vec<SubscriptionState>, usize) {
            let mut states = Vec::new();
            let mut notifs = 0;
            while let Ok(m) = rx.try_recv() {
                match m {
                    ServerMessage::Event(Event::Subscription { state, .. }) => states.push(state),
                    ServerMessage::Event(Event::Notification { .. }) => notifs += 1,
                    _ => {}
                }
            }
            (states, notifs)
        };
        let (s1, n1) = drain_events(&mut apps[0].1);
        let (s2, n2) = drain_events(&mut apps[1].1);
        assert!(s1.contains(&SubscriptionState::Active));
        assert_eq!(n1, 1);
        assert_eq!(s2, vec![SubscriptionState::Rejected]);
        assert_eq!(n2, 0);

        // Release app 1 -> demand drops to 0 and frees registry budget; re-syncing effective
        // config cleanly recovers app 2 (Rejected -> WaitingService -> Active + Notification).
        let h1 = apps[0].2;
        rt.handle(
            &apps[0].0,
            Request {
                id: 3,
                session: Some(apps[0].0.session()),
                command: Command::Release { handle: h1 },
            },
        );
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        rt.sync_effective_event_groups(&effective).unwrap();
        assert!(!rt.global.registry_quota.rejections.has_active());
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 80);
        let recovered_intents: std::collections::BTreeSet<u64> = rt
            .subscription_intents()
            .into_iter()
            .filter(|(_, s, evs)| s == &svc && evs.contains(&32769))
            .map(|(h, _, _)| h)
            .collect();
        assert_eq!(
            recovered_intents,
            std::collections::BTreeSet::from([apps[1].2])
        );
        rt.network_subscription_status(
            &svc,
            &[32769],
            SubscriptionState::Active,
            Some(&recovered_intents),
        );
        rt.deliver_network_notification(svc.clone(), 32769, None, vec![99].into(), None);
        let (s2_rec, n2_rec) = drain_events(&mut apps[1].1);
        assert!(s2_rec.contains(&SubscriptionState::WaitingService));
        assert!(s2_rec.contains(&SubscriptionState::Active));
        assert_eq!(n2_rec, 1);

        for (s, _, _) in apps {
            rt.disconnect(&s);
        }
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
    }

    // 2. Ample 16 KiB budget: both consumers expand, both receive Active + Notification,
    // and releasing consumer 1 preserves all 80 demand periods and consumer 2 delivery.
    {
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 16384,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let mut apps = Vec::new();
        for name in ["one", "two"] {
            let (tx, mut rx) = crate::runtime_channel(32);
            let s = rt.attach(name.into(), tx).unwrap();
            let mut sub = 0;
            for (id, cmd) in [
                (
                    1,
                    Command::Use {
                        service: svc.clone(),
                    },
                ),
                (
                    2,
                    Command::Subscribe {
                        service: svc.clone(),
                        events: vec![32769],
                    },
                ),
            ] {
                rt.handle(
                    &s,
                    Request {
                        id,
                        session: Some(s.session()),
                        command: cmd,
                    },
                );
                while let Ok(m) = rx.try_recv() {
                    if let ServerMessage::Result {
                        id: 2,
                        result: Ok(Reply::Handle { handle }),
                    } = m
                    {
                        sub = handle;
                    }
                }
            }
            apps.push((s, rx, sub));
        }
        rt.sync_effective_event_groups(&effective).unwrap();
        let periods = rt.service_group_demand_periods(&svc);
        assert_eq!(periods.len(), 80);
        let intents: std::collections::BTreeSet<u64> = rt
            .subscription_intents()
            .into_iter()
            .filter(|(_, s, evs)| s == &svc && evs.contains(&32769))
            .map(|(h, _, _)| h)
            .collect();
        assert_eq!(
            intents,
            std::collections::BTreeSet::from([apps[0].2, apps[1].2])
        );
        rt.network_subscription_status(&svc, &[32769], SubscriptionState::Active, Some(&intents));
        rt.deliver_network_notification(svc.clone(), 32769, None, vec![42].into(), None);
        for (_, rx, _) in &mut apps {
            let mut got = 0;
            while let Ok(m) = rx.try_recv() {
                if matches!(m, ServerMessage::Event(Event::Notification { .. })) {
                    got += 1;
                }
            }
            assert_eq!(got, 1);
        }
        // Release consumer 1 -> periods unchanged, consumer 2 continues receiving notifications!
        let h1 = apps[0].2;
        rt.handle(
            &apps[0].0,
            Request {
                id: 3,
                session: Some(apps[0].0.session()),
                command: Command::Release { handle: h1 },
            },
        );
        assert_eq!(rt.service_group_demand_periods(&svc), periods);
        rt.deliver_network_notification(svc.clone(), 32769, None, vec![77].into(), None);
        let mut got2 = 0;
        while let Ok(m) = apps[1].1.try_recv() {
            if matches!(m, ServerMessage::Event(Event::Notification { .. })) {
                got2 += 1;
            }
        }
        assert_eq!(got2, 1);

        for (s, _, _) in apps {
            rt.disconnect(&s);
        }
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
    }
}
