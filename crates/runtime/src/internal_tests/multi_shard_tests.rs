use super::*;
use crate::global::QUOTA_CHUNK_BYTES;
use std::collections::HashSet;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct SyncReceiver(std::sync::Mutex<RuntimeReceiver>);
impl SyncReceiver {
    fn recv(&self) -> Option<ServerMessage> {
        self.0.lock().unwrap().blocking_recv()
    }
    fn try_recv(&self) -> Result<ServerMessage, tokio::sync::mpsc::error::TryRecvError> {
        self.0.lock().unwrap().try_recv()
    }
}

fn channel(n: usize) -> (RuntimeSender, SyncReceiver) {
    let (tx, rx) = runtime_channel(n);
    (tx, SyncReceiver(std::sync::Mutex::new(rx)))
}

fn distinct_shard_domains(shards: usize) -> Vec<String> {
    let mut chosen = vec![None; shards];
    for i in 0..10_000 {
        let candidate = format!("shard-dom-{i}");
        let idx = someipx_config::domain_worker(&candidate, shards);
        if chosen[idx].is_none() {
            chosen[idx] = Some(candidate);
            if chosen.iter().all(Option::is_some) {
                return chosen.into_iter().map(Option::unwrap).collect();
            }
        }
    }
    panic!("could not find distinct domain names for {shards} shards");
}

fn svc(domain: &str, service_id: u16) -> ServiceKey {
    ServiceKey {
        domain: domain.to_owned(),
        service_id,
        instance_id: 1,
        major: 1,
    }
}

fn send_cmd(r: &Runtime, s: &SessionHandle, id: u64, command: Command) {
    let plans = r.handle(
        s,
        Request {
            id,
            session: Some(**s),
            command,
        },
    );
    for plan in plans {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
}

fn cmd_ok(r: &Runtime, s: &SessionHandle, rx: &SyncReceiver, id: u64, command: Command) -> Reply {
    send_cmd(r, s, id, command);
    loop {
        match rx.recv().expect("expected ServerMessage::Result") {
            ServerMessage::Result { id: actual, result } if actual == id => {
                return result.expect("command must succeed");
            }
            _ => {}
        }
    }
}

#[test]
fn four_shards_concurrent_rr_and_events_scale_with_shard_encoded_handles() {
    let runtime = Arc::new(Runtime::with_shards(77, 4));
    assert_eq!(runtime.shard_count(), 4);
    let domains = distinct_shard_domains(4);

    let mut providers = Vec::new();
    let mut subscribers = Vec::new();
    for (shard_idx, domain) in domains.iter().enumerate() {
        assert_eq!(runtime.shard_for_domain(domain), shard_idx);
        let key = svc(domain, 0x4100 + shard_idx as u16);

        let (ptx, prx) = channel(256);
        let provider = runtime
            .attach(format!("provider-{shard_idx}"), ptx)
            .unwrap();
        let Reply::Handle { handle: m_handle } = cmd_ok(
            &runtime,
            &provider,
            &prx,
            1,
            Command::RegisterMethod {
                service: key.clone(),
                method: 1,
            },
        ) else {
            panic!("method handle");
        };
        assert_eq!(crate::shard::decode_shard_id(m_handle, 4), Some(shard_idx));

        let Reply::Handle { handle: ev_handle } = cmd_ok(
            &runtime,
            &provider,
            &prx,
            2,
            Command::RegisterEvent {
                service: key.clone(),
                event: 0x8001,
            },
        ) else {
            panic!("event handle");
        };
        assert_eq!(crate::shard::decode_shard_id(ev_handle, 4), Some(shard_idx));

        let Reply::Handle { handle: p_handle } = cmd_ok(
            &runtime,
            &provider,
            &prx,
            3,
            Command::Provide {
                service: key.clone(),
            },
        ) else {
            panic!("provide handle");
        };
        assert_eq!(crate::shard::decode_shard_id(p_handle, 4), Some(shard_idx));
        providers.push((shard_idx, key.clone(), provider, Arc::new(prx), ev_handle));

        // Attach 2 subscribers per domain so local fanout exercises centralized multi-subscriber delivery.
        let mut shard_subs = Vec::new();
        for sub_idx in 0..2 {
            let (stx, srx) = channel(512);
            let sub = runtime
                .attach(format!("sub-{shard_idx}-{sub_idx}"), stx)
                .unwrap();
            let _ = cmd_ok(
                &runtime,
                &sub,
                &srx,
                1,
                Command::Use {
                    service: key.clone(),
                },
            );
            let _ = cmd_ok(
                &runtime,
                &sub,
                &srx,
                2,
                Command::Subscribe {
                    service: key.clone(),
                    events: vec![0x8001],
                },
            );
            while srx.try_recv().is_ok() {}
            shard_subs.push((sub, srx));
        }
        subscribers.push((shard_idx, shard_subs));
    }

    let stop_providers = Arc::new(AtomicBool::new(false));
    let mut provider_threads = Vec::new();
    let mut publisher_handles = Vec::new();
    for (shard_idx, key, provider, prx, ev_handle) in providers {
        let seq_counter = Arc::new(std::sync::atomic::AtomicU64::new(10));
        publisher_handles.push((
            shard_idx,
            key,
            provider.clone(),
            prx.clone(),
            ev_handle,
            Arc::clone(&seq_counter),
        ));
        let r = Arc::clone(&runtime);
        let stop = Arc::clone(&stop_providers);
        provider_threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                match prx.try_recv() {
                    Ok(ServerMessage::Event(Event::Invocation { token, payload, .. })) => {
                        assert_eq!(crate::shard::decode_shard_id(token, 4), Some(shard_idx));
                        let op = seq_counter.fetch_add(1, Ordering::Relaxed);
                        send_cmd(
                            &r,
                            &provider,
                            op,
                            Command::Reply {
                                token,
                                message_type: message_type::RESPONSE,
                                return_code: return_code::OK,
                                payload,
                                wire_prefix: None,
                                confirm: false,
                                sdk_failure: None,
                                timing: None,
                            },
                        );
                    }
                    Ok(_) => {}
                    Err(_) => std::thread::yield_now(),
                }
            }
        }));
    }

    // 8 caller threads (2 per shard) + 4 event publisher threads run simultaneously.
    let barrier = Arc::new(Barrier::new(12));
    let mut worker_threads = Vec::new();
    let calls_per_client = 250u64;
    let events_per_domain = 150u64;

    for client_idx in 0..8usize {
        let shard_idx = client_idx % 4;
        let domain_name = domains[shard_idx].clone();
        let service_id = 0x4100 + shard_idx as u16;
        let key = svc(&domain_name, service_id);
        let caller_doc = someipx_config::ConfigDocument::parse(
            "caller.toml",
            &format!(
                "schema_version = 1\n[[domains]]\nname = '{domain_name}'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = '{domain_name}'\nservice_id = {service_id}\ninstance_id = 1\nmajor = 1\n[[remote_services.methods]]\nid = 1\ntransport = 'udp'\n"
            ),
        )
        .unwrap();
        let r = Arc::clone(&runtime);
        let b = Arc::clone(&barrier);
        worker_threads.push(std::thread::spawn(move || {
            let (ctx, crx) = channel(128);
            let caller = r
                .attach_configured(format!("caller-{client_idx}"), ctx, &caller_doc)
                .unwrap();
            let Reply::Handle { handle: token } = cmd_ok(
                &r,
                &caller,
                &crx,
                1,
                Command::AcquireService {
                    service: key.clone(),
                    minor: 0,
                },
            ) else {
                panic!("token");
            };
            assert_eq!(crate::shard::decode_shard_id(token, 4), Some(shard_idx));
            b.wait();
            for i in 0..calls_per_client {
                let op = 10 + i;
                let expected = (client_idx as u8).wrapping_add(i as u8);
                let Reply::Response {
                    return_code: rc,
                    payload,
                    ..
                } = cmd_ok(
                    &r,
                    &caller,
                    &crx,
                    op,
                    Command::CallWithToken {
                        handle: token,
                        method: 1,
                        payload: Payload::from(vec![expected; 32]),
                        timeout_ms: 2000,
                        wire_prefix: None,
                    },
                )
                else {
                    panic!("expected Response");
                };
                assert_eq!(rc, return_code::OK);
                assert_eq!(payload.as_slice(), &[expected; 32]);
            }
            r.disconnect(&caller);
        }));
    }

    for (_shard_idx, _key, provider, _prx, ev_handle, seq_counter) in &publisher_handles {
        let r = Arc::clone(&runtime);
        let b = Arc::clone(&barrier);
        let p = provider.clone();
        let h = *ev_handle;
        let seq = Arc::clone(seq_counter);
        worker_threads.push(std::thread::spawn(move || {
            b.wait();
            for i in 0..events_per_domain {
                let op = seq.fetch_add(1, Ordering::Relaxed);
                send_cmd(
                    &r,
                    &p,
                    op,
                    Command::Publish {
                        handle: h,
                        payload: Payload::from(vec![i as u8; 16]),
                        wire_prefix: None,
                    },
                );
            }
        }));
    }

    for t in worker_threads {
        t.join().unwrap();
    }
    stop_providers.store(true, Ordering::Release);
    for t in provider_threads {
        t.join().unwrap();
    }

    for (_shard_idx, shard_subs) in subscribers {
        for (sub, srx) in shard_subs {
            let mut notifications = 0u64;
            while let Ok(msg) = srx.try_recv() {
                if matches!(msg, ServerMessage::Event(Event::Notification { .. })) {
                    notifications += 1;
                }
            }
            assert_eq!(notifications, events_per_domain);
            runtime.disconnect(&sub);
        }
    }

    let snap = runtime.snapshot();
    let lock_shards = snap["diagnostics"]["runtime_lock"]["shards"]
        .as_array()
        .expect("per-shard lock telemetry");
    assert_eq!(lock_shards.len(), 4);
    for (s, entry) in lock_shards.iter().enumerate() {
        assert_eq!(entry["shard"], s);
        assert!(
            entry["lock_calls"].as_u64().unwrap() >= 500,
            "shard {s} must process its domain traffic: {entry}"
        );
    }

    for (_shard_idx, _key, provider, _prx, _ev_handle, _seq) in publisher_handles {
        runtime.disconnect(&provider);
    }

    let final_snap = runtime.snapshot();
    assert_eq!(final_snap["applications"], 0);
    assert_eq!(final_snap["resources"], 0);
    assert_eq!(final_snap["pending_calls"], 0);
    for s in 0..4 {
        let shard = runtime.test_shard(s);
        assert!(shard.resources.is_empty());
        assert!(shard.calls.is_empty());
    }
}

#[test]
fn multi_domain_app_concurrent_call_cancel_and_disconnect_uphold_single_outcome_and_dekker_cleanup()
{
    let runtime = Arc::new(Runtime::with_shards(88, 4));
    let domains = distinct_shard_domains(4);

    for round in 0..16u64 {
        let mut providers = Vec::new();
        for (s, domain) in domains.iter().enumerate() {
            let key = svc(domain, 0x5100 + s as u16);
            let (ptx, prx) = channel(256);
            let provider = runtime.attach(format!("p-{round}-{s}"), ptx).unwrap();
            let _ = cmd_ok(
                &runtime,
                &provider,
                &prx,
                1,
                Command::RegisterMethod {
                    service: key.clone(),
                    method: 1,
                },
            );
            let _ = cmd_ok(
                &runtime,
                &provider,
                &prx,
                2,
                Command::Provide {
                    service: key.clone(),
                },
            );
            providers.push((s, key, provider, Arc::new(prx)));
        }

        let (ctx, crx) = channel(512);
        let multi_caller = runtime
            .attach(format!("multi-caller-{round}"), ctx)
            .unwrap();

        // Register resources across all 4 shards on the single multi-domain session.
        for (s, domain) in domains.iter().enumerate() {
            let key = svc(domain, 0x5100 + s as u16);
            send_cmd(
                &runtime,
                &multi_caller,
                1 + s as u64,
                Command::Use { service: key },
            );
        }

        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();

        // 4 provider threads randomly reply to half the invocations so the other half race Cancel/Disconnect.
        for (_s, _key, provider, prx) in &providers {
            let r = Arc::clone(&runtime);
            let p = provider.clone();
            let rx = Arc::clone(prx);
            let st = Arc::clone(&stop);
            threads.push(std::thread::spawn(move || {
                let mut seq = 10u64;
                while !st.load(Ordering::Acquire) {
                    if let Ok(ServerMessage::Event(Event::Invocation { token, .. })) = rx.try_recv()
                    {
                        if token % 2 == 0 {
                            send_cmd(
                                &r,
                                &p,
                                seq,
                                Command::Reply {
                                    token,
                                    message_type: message_type::RESPONSE,
                                    return_code: return_code::OK,
                                    payload: Payload::from(b"ok".as_slice()),
                                    wire_prefix: None,
                                    confirm: false,
                                    sdk_failure: None,
                                    timing: None,
                                },
                            );
                            seq += 1;
                        }
                    } else {
                        std::thread::yield_now();
                    }
                }
            }));
        }

        // Data-lane caller thread + Control-lane canceller thread + Disconnect thread racing on `multi_caller`.
        let barrier = Arc::new(Barrier::new(3));
        let call_ops: Vec<u64> = (100..220).collect();

        {
            let r = Arc::clone(&runtime);
            let c = multi_caller.clone();
            let b = Arc::clone(&barrier);
            let doms = domains.clone();
            let ops = call_ops.clone();
            threads.push(std::thread::spawn(move || {
                b.wait();
                for op in ops {
                    let s = (op as usize) % 4;
                    let key = svc(&doms[s], 0x5100 + s as u16);
                    send_cmd(
                        &r,
                        &c,
                        op,
                        Command::Call {
                            service: key,
                            method: 1,
                            payload: Payload::from(b"req".as_slice()),
                            timeout_ms: 1000,
                            fire_and_forget: false,
                            wire_prefix: None,
                        },
                    );
                }
            }));
        }
        {
            let r = Arc::clone(&runtime);
            let c = multi_caller.clone();
            let b = Arc::clone(&barrier);
            let ops = call_ops.clone();
            threads.push(std::thread::spawn(move || {
                b.wait();
                for (idx, op) in ops.into_iter().enumerate() {
                    send_cmd(
                        &r,
                        &c,
                        1000 + idx as u64,
                        Command::Cancel {
                            operation: op,
                            deadline_elapsed: idx % 2 == 0,
                        },
                    );
                }
            }));
        }
        {
            let r = Arc::clone(&runtime);
            let c = multi_caller.clone();
            let b = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                b.wait();
                std::thread::sleep(Duration::from_micros(250));
                r.disconnect(&c);
            }));
        }

        // Wait for caller/canceller/disconnect threads (last 3).
        for t in threads.split_off(4) {
            t.join().unwrap();
        }
        runtime.disconnect(&multi_caller);
        stop.store(true, Ordering::Release);
        for t in threads {
            t.join().unwrap();
        }

        // Single-outcome invariant: no operation ID may ever receive more than one Result!
        let mut seen_results = HashSet::new();
        while let Ok(msg) = crx.try_recv() {
            if let ServerMessage::Result { id, .. } = msg {
                assert!(
                    seen_results.insert(id),
                    "duplicate terminal result delivered for operation {id} in round {round}"
                );
            }
        }
        assert!(
            multi_caller.0.admission.lock().in_flight_ops.is_empty(),
            "all in-flight call entries must be cleared after disconnect"
        );

        for (_s, _key, provider, _prx) in providers {
            runtime.disconnect(&provider);
        }

        // Dekker zero-leak invariant across all 4 shards:
        for s in 0..4 {
            let shard = runtime.test_shard(s);
            assert!(
                shard.resources.is_empty(),
                "leaked resources on shard {s} in round {round}"
            );
            assert!(
                shard.calls.is_empty(),
                "leaked calls on shard {s} in round {round}"
            );
            assert!(
                shard.direct.grants.is_empty(),
                "leaked direct grants on shard {s} in round {round}"
            );
        }
        assert_eq!(runtime.global.registry_quota.leased(), 0);
        assert_eq!(runtime.global.calls_quota.leased(), 0);
    }
}

#[cfg(unix)]
#[test]
fn concurrent_set_authorizer_revokes_inflight_unlocked_direct_attachment_without_leaking_fds() {
    struct ToggleDirectPolicy(Arc<AtomicBool>);
    impl Authorizer for ToggleDirectPolicy {
        fn authorize(
            &self,
            _command: &Command,
            _context: &AuthorizationContext<'_>,
        ) -> Result<(), Error> {
            Ok(())
        }
        fn authorize_direct(&self, _context: &DirectGrantContext<'_>) -> Result<(), Error> {
            if self.0.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(Error::new(ErrorCode::NotOwner, "direct grant revoked"))
            }
        }
    }

    let runtime = Arc::new(Runtime::with_shards(99, 4));
    let domains = distinct_shard_domains(4);
    let allow_direct = Arc::new(AtomicBool::new(true));
    runtime.set_authorizer(Box::new(ToggleDirectPolicy(Arc::clone(&allow_direct))));

    let key = svc(&domains[2], 0x6200);
    let provider_doc = someipx_config::ConfigDocument::parse(
        "direct-provider.toml",
        &format!(
            "schema_version = 1\n[[domains]]\nname = '{}'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[services]]\ndomain = '{}'\nservice_id = {}\ninstance_id = 1\nmajor = 1\nminor = 0\n[[services.methods]]\nid = 1\ntransport = 'tcp'\n",
            domains[2], domains[2], 0x6200
        ),
    )
    .unwrap();
    let caller_doc = someipx_config::ConfigDocument::parse(
        "direct-caller.toml",
        &format!(
            "schema_version = 1\n[[domains]]\nname = '{}'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = '{}'\nservice_id = {}\ninstance_id = 1\nmajor = 1\nminor = 0\n[[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n",
            domains[2], domains[2], 0x6200
        ),
    )
    .unwrap();
    let peer_identity = {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        someipx_ipc::local_auth::unix_peer_identity(&a).unwrap()
    };

    let (ptx, prx) = channel(64);
    let provider = runtime
        .attach_configured("direct-provider".into(), ptx, &provider_doc)
        .unwrap();
    runtime.set_peer_identity(&provider, peer_identity.clone());
    let _ = cmd_ok(
        &runtime,
        &provider,
        &prx,
        1,
        Command::RegisterMethod {
            service: key.clone(),
            method: 1,
        },
    );
    let _ = cmd_ok(
        &runtime,
        &provider,
        &prx,
        2,
        Command::Provide {
            service: key.clone(),
        },
    );
    while prx.try_recv().is_ok() {}

    let (ctx, crx) = channel(64);
    let caller = runtime
        .attach_configured("direct-caller".into(), ctx, &caller_doc)
        .unwrap();
    runtime.set_peer_identity(&caller, peer_identity);

    // Step 1: Obtain unlocked `Vec<DirectAttachment>` plans from `Runtime::handle` WITHOUT finishing them yet.
    let plans = runtime.handle(
        &caller,
        Request {
            id: 1,
            session: Some(*caller),
            command: Command::AcquireService {
                service: key.clone(),
                minor: 0,
            },
        },
    );
    assert_eq!(plans.len(), 1, "expected direct attachment plan on shard 2");

    // Step 2: Before `finish_direct_attachment` runs, replace the Authorizer on another thread to deny direct!
    allow_direct.store(false, Ordering::Release);
    {
        let r = Arc::clone(&runtime);
        let flag = Arc::clone(&allow_direct);
        std::thread::spawn(move || {
            r.set_authorizer(Box::new(ToggleDirectPolicy(flag)));
        })
        .join()
        .unwrap();
    }

    // Step 3: Now execute socketpair creation and `finish_direct_attachment` — must observe revocation and NOT emit DirectAttach!
    for plan in plans {
        let pair = plan.socket_pair();
        runtime.finish_direct_attachment(plan, pair);
    }

    while let Ok(msg) = crx.try_recv() {
        assert!(
            !matches!(msg, ServerMessage::Event(Event::DirectAttach { .. })),
            "revoked in-flight direct plan must never deliver DirectAttach to caller: {msg:?}"
        );
    }
    while let Ok(msg) = prx.try_recv() {
        assert!(
            !matches!(msg, ServerMessage::Event(Event::DirectAttach { .. })),
            "revoked in-flight direct plan must never deliver DirectAttach to provider: {msg:?}"
        );
    }
    let snap = runtime.snapshot();
    assert_eq!(snap["direct"]["active_grants"], 0);
    assert!(runtime.test_shard(2).direct.grants.is_empty());

    runtime.disconnect(&caller);
    runtime.disconnect(&provider);
}

#[test]
fn concurrent_pause_and_resume_on_one_shard_never_disturb_or_wake_other_shards() {
    let runtime = Arc::new(Runtime::with_shards(105, 4));
    let domains = distinct_shard_domains(4);

    let pause_watches: Vec<_> = (0..4)
        .map(|s| runtime.domain_pause_changes_for_shard(s))
        .collect();

    let mut providers = Vec::new();
    for (s, dom) in domains.iter().enumerate() {
        let key = svc(dom, 0x7100 + s as u16);
        let (ptx, prx) = channel(128);
        let p = runtime.attach(format!("prov-{s}"), ptx).unwrap();
        let _ = cmd_ok(
            &runtime,
            &p,
            &prx,
            1,
            Command::RegisterMethod {
                service: key.clone(),
                method: 1,
            },
        );
        let _ = cmd_ok(
            &runtime,
            &p,
            &prx,
            2,
            Command::Provide {
                service: key.clone(),
            },
        );
        providers.push((s, key, p, Arc::new(prx)));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut responder_threads = Vec::new();
    for (s, _key, p, prx) in &providers {
        if *s == 0 {
            continue;
        }
        let r = Arc::clone(&runtime);
        let prov = p.clone();
        let rx = Arc::clone(prx);
        let st = Arc::clone(&stop);
        responder_threads.push(std::thread::spawn(move || {
            let mut seq = 10u64;
            while !st.load(Ordering::Acquire) {
                if let Ok(ServerMessage::Event(Event::Invocation { token, payload, .. })) =
                    rx.try_recv()
                {
                    send_cmd(
                        &r,
                        &prov,
                        seq,
                        Command::Reply {
                            token,
                            message_type: message_type::RESPONSE,
                            return_code: return_code::OK,
                            payload,
                            wire_prefix: None,
                            confirm: false,
                            sdk_failure: None,
                            timing: None,
                        },
                    );
                    seq += 1;
                } else {
                    std::thread::yield_now();
                }
            }
        }));
    }

    let barrier = Arc::new(Barrier::new(4));
    let mut test_threads = Vec::new();

    // Shard 0 thread flaps PauseDomain / ResumeDomain 50 times.
    {
        let r = Arc::clone(&runtime);
        let b = Arc::clone(&barrier);
        let dom0 = domains[0].clone();
        test_threads.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..50 {
                let (changed, _sd_watch) = r.pause_domain_and_watch_sd(&dom0);
                assert!(changed);
                assert!(r.is_domain_paused(&dom0));
                let (resumed, plans) = r.resume_domain(&dom0);
                assert!(resumed);
                for plan in plans {
                    let pair = plan.socket_pair();
                    r.finish_direct_attachment(plan, pair);
                }
                assert!(!r.is_domain_paused(&dom0));
            }
        }));
    }

    // Shards 1, 2, 3 execute uninterrupted RR calls concurrently with Shard 0 flapping.
    for (s, dom) in domains.iter().enumerate().take(4).skip(1) {
        let r = Arc::clone(&runtime);
        let b = Arc::clone(&barrier);
        let key = svc(dom, 0x7100 + s as u16);
        test_threads.push(std::thread::spawn(move || {
            let (ctx, crx) = channel(64);
            let caller = r.attach(format!("iso-caller-{s}"), ctx).unwrap();
            let _ = cmd_ok(
                &r,
                &caller,
                &crx,
                1,
                Command::Use {
                    service: key.clone(),
                },
            );
            b.wait();
            for i in 0..200u64 {
                let Reply::Response {
                    return_code: rc, ..
                } = cmd_ok(
                    &r,
                    &caller,
                    &crx,
                    10 + i,
                    Command::Call {
                        service: key.clone(),
                        method: 1,
                        payload: Payload::from(b"iso".as_slice()),
                        timeout_ms: 2000,
                        fire_and_forget: false,
                        wire_prefix: None,
                    },
                )
                else {
                    panic!("expected Response on sibling shard {s}");
                };
                assert_eq!(rc, return_code::OK);
            }
            r.disconnect(&caller);
        }));
    }

    for t in test_threads {
        t.join().unwrap();
    }
    stop.store(true, Ordering::Release);
    for t in responder_threads {
        t.join().unwrap();
    }

    // Shard 0's pause watch changed, while Shards 1, 2, 3 experienced ZERO spurious pause wakeups!
    assert!(pause_watches[0].has_changed().unwrap());
    for (s, watch) in pause_watches.iter().enumerate().skip(1) {
        assert!(
            !watch.has_changed().unwrap(),
            "shard {s} pause watch must not wake when shard 0 pauses/resumes"
        );
    }

    for (_s, _key, p, _prx) in providers {
        runtime.disconnect(&p);
    }
}

#[test]
fn concurrent_snapshots_during_four_shard_churn_remain_consistent_without_deadlock() {
    let runtime = Arc::new(Runtime::with_shards(111, 4));
    let domains = distinct_shard_domains(4);
    let stop = Arc::new(AtomicBool::new(false));
    let snapshots_taken = Arc::new(AtomicUsize::new(0));

    let mut churn_threads = Vec::new();
    {
        let r = Arc::clone(&runtime);
        let st = Arc::clone(&stop);
        churn_threads.push(std::thread::spawn(move || {
            while !st.load(Ordering::Acquire) {
                r.drain_failed_sessions();
                std::thread::sleep(Duration::from_millis(2));
            }
            r.drain_failed_sessions();
        }));
    }
    for (s, domain_name) in domains.iter().enumerate().take(4) {
        let r = Arc::clone(&runtime);
        let dom = domain_name.clone();
        let st = Arc::clone(&stop);
        churn_threads.push(std::thread::spawn(move || {
            let wait_reply = |rx: &SyncReceiver, id: u64| -> bool {
                loop {
                    match rx.recv() {
                        Some(ServerMessage::Result { id: actual, result }) if actual == id => {
                            let _ = result;
                            return true;
                        }
                        Some(_) => {}
                        None => return false,
                    }
                }
            };
            let mut round = 0u64;
            while !st.load(Ordering::Acquire) {
                let (tx, rx) = channel(SESSION_QUEUE_ITEMS);
                let session = r.attach(format!("churn-{s}-{round}"), tx).unwrap();
                let key = svc(&dom, 0x8100 + (round as u16 % 8));
                send_cmd(
                    &r,
                    &session,
                    1,
                    Command::Provide {
                        service: key.clone(),
                    },
                );
                if wait_reply(&rx, 1) {
                    send_cmd(&r, &session, 2, Command::Use { service: key });
                    let _ = wait_reply(&rx, 2);
                }
                r.expire_shard(s);
                r.disconnect(&session);
                round += 1;
            }
        }));
    }

    let mut snapshot_threads = Vec::new();
    for obs in 0..3usize {
        let r = Arc::clone(&runtime);
        let count = Arc::clone(&snapshots_taken);
        snapshot_threads.push(std::thread::spawn(move || {
            for i in 0..40u64 {
                match r.observer_snapshot(1000 * (obs as u64 + 1) + i) {
                    Ok(Reply::Snapshot { value }) => {
                        let rl = &value["diagnostics"]["runtime_lock"];
                        let shards = rl["shards"].as_array().expect("shards array");
                        assert_eq!(shards.len(), 4);
                        assert!(rl["lock_calls"].is_u64());
                        assert!(rl["lock_contended"].is_u64());
                        assert!(rl["lock_wait_ns"].is_u64());
                        assert!(rl["lock_hold_ns"].is_u64());
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(other) => panic!("unexpected reply {other:?}"),
                    Err(err) => {
                        assert_eq!(err.code, ErrorCode::ResourceExhausted);
                        std::thread::yield_now();
                    }
                }
            }
        }));
    }

    for t in snapshot_threads {
        t.join().unwrap();
    }
    stop.store(true, Ordering::Release);
    for t in churn_threads {
        t.join().unwrap();
    }
    assert!(snapshots_taken.load(Ordering::Relaxed) >= 40);
    let final_snap = runtime.snapshot();
    assert_eq!(final_snap["applications"], 0);
    assert_eq!(final_snap["resources"], 0);
}

#[test]
fn sharded_quota_exact_fallback_and_publication_queue_domain_flood_isolation() {
    // Part A: ShardedQuota falls back to exact `needed` bytes when < QUOTA_CHUNK_BYTES remains globally.
    let quota = crate::global::ShardedQuota::new(200 * 1024, QUOTA_CHUNK_BYTES);
    let mut lease0 = crate::global::QuotaLease::default();
    let mut lease1 = crate::global::QuotaLease::default();
    let mut lease2 = crate::global::QuotaLease::default();
    let mut lease3 = crate::global::QuotaLease::default();

    // Shards 0, 1, 2 each lease one 64 KiB chunk (192 KiB total leased, leaving 8 KiB < 64 KiB chunk!).
    assert!(lease0.try_acquire(&quota, 1024));
    assert!(lease1.try_acquire(&quota, 1024));
    assert!(lease2.try_acquire(&quota, 1024));
    assert_eq!(quota.leased(), 3 * QUOTA_CHUNK_BYTES); // 192 KiB leased, 8 KiB remaining

    // Shard 3 needs 6 KiB (< 8 KiB remaining, < 64 KiB chunk) — must succeed via exact `needed` fallback!
    assert!(
        lease3.try_acquire(&quota, 6 * 1024),
        "near-ceiling request within remaining global quota must not false-OOM"
    );
    assert_eq!(lease3.reserved(), 6 * 1024);
    assert_eq!(quota.leased(), 198 * 1024);

    // Requesting 3 KiB more on Shard 3 exceeds the remaining 2 KiB and must accurately fail.
    assert!(!lease3.try_acquire(&quota, 3 * 1024));

    lease0.release(&quota, 1024);
    lease1.release(&quota, 1024);
    lease2.release(&quota, 1024);
    lease3.release(&quota, 6 * 1024);
    assert_eq!(quota.leased(), 0);

    // Part B: Two domains sharing a single shard (`W = 1`) — flooding Domain A cannot starve Domain B
    // AND `Event::Gap` is delivered strictly to Domain A's overflowing publisher, never to Domain B!
    let runtime = Runtime::new(123);
    let key_a = svc("dom_a", 0x9001);
    let key_b = svc("dom_b", 0x9002);

    let (atx, arx) = channel(4096);
    let pub_a = runtime.attach("pub-a".into(), atx).unwrap();
    let Reply::Handle { handle: ev_a } = cmd_ok(
        &runtime,
        &pub_a,
        &arx,
        1,
        Command::RegisterEvent {
            service: key_a.clone(),
            event: 0x8001,
        },
    ) else {
        panic!("ev_a");
    };
    let _ = cmd_ok(
        &runtime,
        &pub_a,
        &arx,
        2,
        Command::Provide {
            service: key_a.clone(),
        },
    );

    let (btx, brx) = channel(512);
    let pub_b = runtime.attach("pub-b".into(), btx).unwrap();
    let Reply::Handle { handle: ev_b } = cmd_ok(
        &runtime,
        &pub_b,
        &brx,
        1,
        Command::RegisterEvent {
            service: key_b.clone(),
            event: 0x8001,
        },
    ) else {
        panic!("ev_b");
    };
    let _ = cmd_ok(
        &runtime,
        &pub_b,
        &brx,
        2,
        Command::Provide {
            service: key_b.clone(),
        },
    );
    while arx.try_recv().is_ok() {}
    while brx.try_recv().is_ok() {}

    // Domain A floods 2,500 network publications without draining.
    for i in 0..2500u64 {
        send_cmd(
            &runtime,
            &pub_a,
            10 + i,
            Command::Publish {
                handle: ev_a,
                payload: Payload::from(vec![1u8; 8]),
                wire_prefix: None,
            },
        );
        while let Ok(msg) = arx.try_recv() {
            if matches!(msg, ServerMessage::Result { .. }) {
                break;
            }
        }
    }

    // Domain B publishes 100 events on the exact same shard and must have 100% admission and ZERO Event::Gap!
    for i in 0..100u64 {
        let _ = cmd_ok(
            &runtime,
            &pub_b,
            &brx,
            10 + i,
            Command::Publish {
                handle: ev_b,
                payload: Payload::from(vec![2u8; 8]),
                wire_prefix: None,
            },
        );
    }
    while let Ok(msg) = brx.try_recv() {
        assert!(
            !matches!(msg, ServerMessage::Event(Event::Gap { .. })),
            "healthy sibling domain publisher must never receive Event::Gap from flooding domain: {msg:?}"
        );
    }

    let taken_b = runtime.take_network_publications("dom_b", usize::MAX);
    assert_eq!(
        taken_b.len(),
        100,
        "sibling domain B must retain guaranteed queue headroom despite domain A flood"
    );
    let taken_a = runtime.take_network_publications("dom_a", usize::MAX);
    assert_eq!(taken_a.len(), 2048);

    runtime.disconnect(&pub_a);
    runtime.disconnect(&pub_b);
}
