use super::*;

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
    assert_eq!(r.test_sole_shard().registry.service_interests().count(), 1);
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
    assert!(
        r.test_sole_shard()
            .registry
            .service_interests()
            .next()
            .is_none()
    );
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
        assert!(
            r.test_sole_shard()
                .registry
                .service_interests()
                .next()
                .is_none()
        );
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
