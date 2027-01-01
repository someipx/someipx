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
        assert!(shard.registry.registrations().is_empty());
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
            multi_caller
                .0
                .admission
                .lock()
                .in_flight_ops_iter()
                .next()
                .is_none(),
            "all in-flight call entries must be cleared after disconnect"
        );

        for (_s, _key, provider, _prx) in providers {
            runtime.disconnect(&provider);
        }

        // Dekker zero-leak invariant across all 4 shards:
        for s in 0..4 {
            let shard = runtime.test_shard(s);
            assert!(
                shard.registry.registrations().is_empty(),
                "leaked resources on shard {s} in round {round}"
            );
            assert!(
                shard.calls.is_empty(),
                "leaked calls on shard {s} in round {round}"
            );
            assert_eq!(
                shard.direct.grant_count(),
                0,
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
    assert_eq!(runtime.test_shard(2).direct.grant_count(), 0);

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
                let (changed, _sd_watch) = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap()
                    .block_on(r.pause_domain_and_watch_sd(dom0.clone()))
                    .unwrap();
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
    let quota = crate::global::ShardedQuota::new(
        someipx_observability::resource::ResourceKind::DaemonCentralizedCalls,
        200 * 1024,
        QUOTA_CHUNK_BYTES,
    );
    let mut lease0 = crate::global::QuotaLease::default();
    let mut lease1 = crate::global::QuotaLease::default();
    let mut lease2 = crate::global::QuotaLease::default();
    let mut lease3 = crate::global::QuotaLease::default();

    // Shards 0, 1, 2 each lease one 64 KiB chunk (192 KiB total leased, leaving 8 KiB < 64 KiB chunk!).
    assert!(
        lease0
            .try_acquire(&quota, 1024, format_args!("test"))
            .is_ok()
    );
    assert!(
        lease1
            .try_acquire(&quota, 1024, format_args!("test"))
            .is_ok()
    );
    assert!(
        lease2
            .try_acquire(&quota, 1024, format_args!("test"))
            .is_ok()
    );
    assert_eq!(quota.leased(), 3 * QUOTA_CHUNK_BYTES); // 192 KiB leased, 8 KiB remaining

    // Shard 3 needs 6 KiB (< 8 KiB remaining, < 64 KiB chunk) — must succeed via exact `needed` fallback!
    assert!(
        lease3
            .try_acquire(&quota, 6 * 1024, format_args!("test"))
            .is_ok(),
        "near-ceiling request within remaining global quota must not false-OOM"
    );
    assert_eq!(lease3.reserved(), 6 * 1024);
    assert_eq!(quota.leased(), 198 * 1024);

    // Requesting 3 KiB more on Shard 3 exceeds the remaining 2 KiB and must accurately fail.
    assert!(
        lease3
            .try_acquire(&quota, 3 * 1024, format_args!("test"))
            .is_err()
    );

    lease0.release(&quota, 1024);
    lease1.release(&quota, 1024);
    lease2.release(&quota, 1024);
    lease3.release(&quota, 6 * 1024);
    assert_eq!(quota.leased(), 0);

    // Part B: Two domains sharing a single shard (`W = 1`) — flooding Domain A cannot starve Domain B
    // AND `Event::Gap` is delivered strictly to Domain A's overflowing publisher, never to Domain B!
    let runtime = Runtime::new(123);
    let (pub_a, arx, ev_a) = publisher(&runtime, "dom_a", 0x9001);
    let (pub_b, brx, ev_b) = publisher(&runtime, "dom_b", 0x9002);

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

    let (taken_b, more_b) = runtime.take_network_publications("dom_b", usize::MAX, usize::MAX);
    assert!(!more_b);
    assert_eq!(
        taken_b.len(),
        100,
        "sibling domain B must retain guaranteed queue headroom despite domain A flood"
    );
    let (taken_a, more_a) = runtime.take_network_publications("dom_a", usize::MAX, usize::MAX);
    assert!(!more_a);
    assert_eq!(taken_a.len(), 2048);

    runtime.disconnect(&pub_a);
    runtime.disconnect(&pub_b);
}

#[test]
fn sharded_quota_exact_borrow_800b_512b_boundary_and_over_release_protection() {
    use crate::global::{QuotaLease, SessionQuota, ShardedQuota};
    use someipx_wire::ByteBudget;

    // Exact Codex boundary test: limit = 800 B, chunk = 512 B.
    let quota = ShardedQuota::new(
        someipx_observability::resource::ResourceKind::DaemonCentralizedCalls,
        800,
        512,
    );
    let mut shard1 = QuotaLease::default();
    let mut shard2 = QuotaLease::default();

    // Shard 1 acquires 400 B -> borrows full 512 B chunk; global remaining = 288 B.
    assert!(
        shard1
            .try_acquire(&quota, 400, format_args!("test"))
            .is_ok()
    );
    assert_eq!(shard1.used(), 400);
    assert_eq!(shard1.reserved(), 512);
    assert_eq!(quota.leased(), 512);

    // Shard 2 acquires 256 B -> global remaining (288 B) < chunk (512 B) -> exact borrow 256 B.
    assert!(
        shard2
            .try_acquire(&quota, 256, format_args!("test"))
            .is_ok()
    );
    assert_eq!(shard2.used(), 256);
    assert_eq!(shard2.reserved(), 256);
    assert_eq!(quota.leased(), 768);

    // Shard 2 requests 33 B (> 32 B remaining) -> must fail without mutating state.
    assert!(
        shard2
            .try_acquire(&quota, 33, format_args!("test"))
            .is_err()
    );
    assert_eq!(shard2.used(), 256);
    assert_eq!(shard2.reserved(), 256);
    assert_eq!(quota.leased(), 768);

    // Shard 2 requests 32 B (== 32 B remaining) -> must succeed via exact borrow.
    assert!(shard2.try_acquire(&quota, 32, format_args!("test")).is_ok());
    assert_eq!(shard2.used(), 288);
    assert_eq!(shard2.reserved(), 288);
    assert_eq!(quota.leased(), 800);

    // Illegal over-release on Shard 1 (401 > 400) must be rejected and preserve active usage.
    assert_eq!(shard1.try_release(&quota, 401), Err((400, 401)));
    assert_eq!(shard1.used(), 400);
    assert_eq!(shard1.reserved(), 512);
    assert_eq!(quota.leased(), 800);

    // Arithmetic overflow on try_acquire fails cleanly without mutating state.
    assert!(
        shard1
            .try_acquire(&quota, usize::MAX, format_args!("test"))
            .is_err()
    );
    assert_eq!(shard1.used(), 400);
    assert_eq!(quota.leased(), 800);

    // Release all active objects -> exact return to 0 across both shards and global pool.
    assert_eq!(shard1.try_release(&quota, 400), Ok(()));
    assert_eq!(shard1.used(), 0);
    assert_eq!(shard1.reserved(), 0);
    assert_eq!(quota.leased(), 288);

    assert_eq!(shard2.try_release(&quota, 256), Ok(()));
    assert_eq!(shard2.used(), 32);
    assert_eq!(shard2.reserved(), 288);
    assert_eq!(shard2.try_release(&quota, 32), Ok(()));
    assert_eq!(shard2.used(), 0);
    assert_eq!(shard2.reserved(), 0);
    assert_eq!(quota.leased(), 0);

    // SessionQuota atomic underflow protection & linear permit concurrency check.
    let sq = Arc::new(SessionQuota::new(ByteBudget::new(4096), 4));
    assert_eq!(sq.pending_calls_used(), 0);
    assert_eq!(sq.try_release_pending_call_for_test(), Err(()));
    assert_eq!(sq.pending_calls_used(), 0);

    let p1 = sq.try_acquire_pending_call().unwrap();
    let p2 = sq.try_acquire_pending_call().unwrap();
    assert_eq!(sq.pending_calls_used(), 2);
    drop(p1);
    assert_eq!(sq.pending_calls_used(), 1);
    drop(p2);
    assert_eq!(sq.pending_calls_used(), 0);
    assert_eq!(sq.try_release_pending_call_for_test(), Err(()));
    assert_eq!(sq.pending_calls_used(), 0);

    let max_seen = Arc::new(AtomicUsize::new(0));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let sq = Arc::clone(&sq);
            let max_seen = Arc::clone(&max_seen);
            scope.spawn(move || {
                for _ in 0..500 {
                    if let Ok(permit) = sq.try_acquire_pending_call() {
                        let used = sq.pending_calls_used();
                        max_seen.fetch_max(used, Ordering::Relaxed);
                        assert!(used <= 4);
                        std::thread::yield_now();
                        drop(permit);
                    }
                }
            });
        }
    });
    assert!(max_seen.load(Ordering::Relaxed) <= 4);
    assert_eq!(sq.pending_calls_used(), 0);
}

#[test]
fn stage6a_runtime_mixed_workload_two_shards_background_and_recovery() {
    let domains = distinct_shard_domains(2);
    let dom0 = domains[0].clone();
    let dom1 = domains[1].clone();
    assert_eq!(someipx_config::domain_worker(&dom0, 2), 0);
    assert_eq!(someipx_config::domain_worker(&dom1, 2), 1);

    // Independently derive full in-flight weight `W` for a 500 B centralized request
    // on `dom0` from a 5-byte local application name ("app-a" / "app-c" / "app-d").
    let meta_w = std::mem::size_of::<someipx_protocol::call::CentralizedCallRecord>()
        + std::mem::size_of::<PendingCallResources>()
        + 128
        + 2 * dom0.len()
        + "app-a".len();
    let w = meta_w + 500;
    assert!(w >= 512, "W ({w}) must be >= chunk (512)");
    assert!(
        meta_w > 100,
        "zero-payload metadata weight must exceed 100 B"
    );

    let field_bg = 1_000 + 128; // 1,128 B
    let pub_bg = 600usize;
    let runtime = Runtime::with_config(
        61,
        RuntimeConfig {
            worker_count: 2,
            quota_chunk_bytes: 512,
            max_session_memory_bytes: field_bg + w + 100,
            max_session_pending_calls: 2,
            calls_quota_bytes: pub_bg + 2 * w + 100,
            ..RuntimeConfig::default()
        },
    );

    let key0 = svc(&dom0, 0x5100);
    let key1 = svc(&dom1, 0x5200);

    // Provider P0 on shard 0 handles method 1.
    let (p0tx, p0rx) = channel(64);
    let prov0 = runtime.attach("prov0".into(), p0tx).unwrap();
    let _ = cmd_ok(
        &runtime,
        &prov0,
        &p0rx,
        1,
        Command::RegisterMethod {
            service: key0.clone(),
            method: 1,
        },
    );
    let _ = cmd_ok(
        &runtime,
        &prov0,
        &p0rx,
        2,
        Command::Provide {
            service: key0.clone(),
        },
    );

    // Background 1: Session A holds real Field F1 (1,000 B + 128 B = 1,128 B) on shard 0.
    let (atx, arx) = channel(64);
    let app_a = runtime.attach("app-a".into(), atx).unwrap();
    let Reply::Handle { handle: field_h } = cmd_ok(
        &runtime,
        &app_a,
        &arx,
        1,
        Command::RegisterField {
            service: svc(&dom0, 0x5101),
            field: 1,
            getter: Some(2),
            setter: None,
            notifier: None,
            initial: Some(vec![0xaa; 1_000].into()),
            initial_wire_prefix: None,
        },
    ) else {
        panic!("expected field handle");
    };
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg);
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 0);

    // Background 2: Session B publishes real 600 B event P1 queued on shard 1.
    let (btx, brx) = channel(64);
    let app_b = runtime.attach("app-b".into(), btx).unwrap();
    let Reply::Handle { handle: ev_h } = cmd_ok(
        &runtime,
        &app_b,
        &brx,
        1,
        Command::RegisterEvent {
            service: key1.clone(),
            event: 0x8001,
        },
    ) else {
        panic!("expected event handle");
    };
    let _ = cmd_ok(
        &runtime,
        &app_b,
        &brx,
        2,
        Command::Provide {
            service: key1.clone(),
        },
    );
    let _ = cmd_ok(
        &runtime,
        &app_b,
        &brx,
        3,
        Command::Publish {
            handle: ev_h,
            payload: vec![0xbb; pub_bg].into(),
            wire_prefix: None,
        },
    );
    {
        let s0 = runtime.test_shard(0);
        let s1 = runtime.test_shard(1);
        assert_eq!(s0.calls_lease.used(), 0);
        assert_eq!(s0.calls_lease.reserved(), 0);
        assert_eq!(s1.calls_lease.used(), pub_bg);
        assert_eq!(s1.calls_lease.reserved(), pub_bg);
        assert_eq!(runtime.global.calls_quota.leased(), pub_bg);
    }

    // Sibling callers C and D (same 5-byte name length -> identical weight W on dom0).
    let (ctx, crx) = channel(64);
    let app_c = runtime.attach("app-c".into(), ctx).unwrap();
    let (dtx, drx) = channel(64);
    let app_d = runtime.attach("app-d".into(), dtx).unwrap();
    while p0rx.try_recv().is_ok() {}
    while arx.try_recv().is_ok() {}
    while crx.try_recv().is_ok() {}
    while drx.try_recv().is_ok() {}

    // Step 1: A sends RR1 (500 B, weight W) on shard 0 -> admitted.
    send_cmd(
        &runtime,
        &app_a,
        10,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: vec![1u8; 500].into(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let rr1_token = match p0rx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected Invocation for RR1, got {other:?}"),
    };
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 1);
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg + w);
    assert_eq!(runtime.inspect().retained_field_bytes_total, field_bg);
    {
        let s0 = runtime.test_shard(0);
        assert_eq!(s0.calls.len(), 1);
        assert_eq!(s0.call_resources.len(), 1);
        assert_eq!(s0.calls_lease.used(), w);
        assert_eq!(s0.calls_lease.reserved(), w);
        assert_eq!(runtime.global.calls_quota.leased(), pub_bg + w);
    }

    // Step 2: While RR1 is in-flight, A submits RR2 (weight meta_w > 100 and < session limit).
    // Session call slot is acquired (1 -> 2), session memory fails, call slot rolls back to 1.
    send_cmd(
        &runtime,
        &app_a,
        11,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let rr2_err = match arx.recv().unwrap() {
        ServerMessage::Result { id: 11, result } => result.unwrap_err(),
        other => panic!("expected RR2 rejection, got {other:?}"),
    };
    assert_eq!(rr2_err.code, ErrorCode::ResourceExhausted);
    assert_eq!(rr2_err.resource_cause, Some(ResourceCause::BytesExhausted));
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 1);
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg + w);
    assert_eq!(runtime.test_shard(0).calls_lease.used(), w);
    assert_eq!(runtime.global.calls_quota.leased(), pub_bg + w);
    assert!(p0rx.try_recv().is_err());

    // Step 3: Keeping RR1 in-flight, same-shard sibling C sends RR3 (500 B, weight W) -> admitted.
    // Global remaining becomes exactly 100 B.
    send_cmd(
        &runtime,
        &app_c,
        20,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: vec![3u8; 500].into(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let _rr3_token = match p0rx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected Invocation for RR3, got {other:?}"),
    };
    assert_eq!(app_c.0.session_quota.pending_calls_used(), 1);
    assert_eq!(app_c.0.session_quota.memory_used(), w);
    {
        let s0 = runtime.test_shard(0);
        assert_eq!(s0.calls.len(), 2);
        assert_eq!(s0.call_resources.len(), 2);
        assert_eq!(s0.calls_lease.used(), 2 * w);
        assert_eq!(s0.calls_lease.reserved(), 2 * w);
        assert_eq!(runtime.global.calls_quota.leased(), pub_bg + 2 * w);
    }

    // Step 4: Independent caller D (full session headroom) hits global calls_quota -> both session
    // layers (pending_calls AND session_memory) roll back to 0.
    send_cmd(
        &runtime,
        &app_d,
        30,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let rr4_err = match drx.recv().unwrap() {
        ServerMessage::Result { id: 30, result } => result.unwrap_err(),
        other => panic!("expected RR4 global rejection, got {other:?}"),
    };
    assert_eq!(rr4_err.code, ErrorCode::ResourceExhausted);
    assert_eq!(rr4_err.resource_cause, Some(ResourceCause::BytesExhausted));
    assert_eq!(app_d.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_d.0.session_quota.memory_used(), 0);
    assert_eq!(runtime.test_shard(0).calls_lease.used(), 2 * w);
    assert_eq!(runtime.global.calls_quota.leased(), pub_bg + 2 * w);

    // Step 5: Provider replies to RR1. Quota releases immediately upon call removal WITHOUT waiting
    // for caller A to consume the result from `arx`!
    send_cmd(
        &runtime,
        &prov0,
        100,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token: rr1_token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![9u8; 64].into(),
            wire_prefix: None,
        },
    );
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg);
    {
        let s0 = runtime.test_shard(0);
        assert_eq!(s0.calls_lease.used(), w);
        // Chunk return rule: slack = 2W - W = W; if slack >= 2*512 returns slack - 512, else keeps 2W.
        let expected_reserved = if w >= 1024 { w + 512 } else { 2 * w };
        assert_eq!(s0.calls_lease.reserved(), expected_reserved);
        assert_eq!(
            runtime.global.calls_quota.leased(),
            pub_bg + expected_reserved
        );
    }
    // Now consume RR1's result from `arx` (proving it was sitting unread while quota was already freed).
    assert!(matches!(
        arx.recv().unwrap(),
        ServerMessage::Result { id: 10, result: Ok(Reply::Response { payload, .. }) } if payload.len() == 64
    ));

    // Consume provider's confirm ack for Reply 100 before Step 7.
    assert!(matches!(
        p0rx.recv().unwrap(),
        ServerMessage::Result {
            id: 100,
            result: Ok(Reply::Accepted)
        }
    ));

    // Step 6: Cancel RR3 (plus duplicate cancel) -> shard 0 used drops to 0 and returns FULL lease.
    let _ = cmd_ok(
        &runtime,
        &app_c,
        &crx,
        21,
        Command::Cancel {
            operation: 20,
            deadline_elapsed: false,
        },
    );
    let _ = cmd_ok(
        &runtime,
        &app_c,
        &crx,
        22,
        Command::Cancel {
            operation: 20,
            deadline_elapsed: false,
        },
    );
    assert_eq!(app_c.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_c.0.session_quota.memory_used(), 0);
    {
        let s0 = runtime.test_shard(0);
        assert_eq!(s0.calls.len(), 0);
        assert_eq!(s0.call_resources.len(), 0);
        assert_eq!(s0.calls_lease.used(), 0);
        assert_eq!(s0.calls_lease.reserved(), 0);
        assert_eq!(runtime.global.calls_quota.leased(), pub_bg);
        assert_eq!(app_a.0.session_quota.memory_used(), field_bg);
    }

    // Step 7: With background F1 and P1 STILL alive, A retries RR5 (500 B) and succeeds.
    send_cmd(
        &runtime,
        &app_a,
        12,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: vec![5u8; 500].into(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let rr5_token = match p0rx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected Invocation for RR5, got {other:?}"),
    };
    send_cmd(
        &runtime,
        &prov0,
        101,
        Command::Reply {
            confirm: false,
            sdk_failure: None,
            timing: None,
            token: rr5_token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: Payload::new(),
            wire_prefix: None,
        },
    );
    assert!(matches!(
        arx.recv().unwrap(),
        ServerMessage::Result {
            id: 12,
            result: Ok(Reply::Response { .. })
        }
    ));
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg);
    assert_eq!(runtime.global.calls_quota.leased(), pub_bg);

    // Step 8: Unload background F1 and P1 and disconnect all -> every pool returns strictly to 0.
    let _ = cmd_ok(
        &runtime,
        &app_a,
        &arx,
        13,
        Command::Release { handle: field_h },
    );
    assert_eq!(app_a.0.session_quota.memory_used(), 0);
    let (taken_p1, more_p1) = runtime.take_network_publications(&dom1, 16, usize::MAX);
    assert!(!more_p1);
    assert_eq!(taken_p1.len(), 1);
    drop(taken_p1);
    assert_eq!(runtime.global.calls_quota.leased(), 0);
    assert_eq!(runtime.test_shard(1).calls_lease.used(), 0);
    assert_eq!(runtime.test_shard(1).calls_lease.reserved(), 0);

    for sess in [&app_a, &app_b, &app_c, &app_d, &prov0] {
        runtime.disconnect(sess);
    }
    assert_eq!(runtime.global.registry_quota.leased(), 0);
    assert_eq!(runtime.global.calls_quota.leased(), 0);
    for s in 0..2 {
        let shard = runtime.test_shard(s);
        assert_eq!(shard.registry_lease.used(), 0);
        assert_eq!(shard.registry_lease.reserved(), 0);
        assert_eq!(shard.calls_lease.used(), 0);
        assert_eq!(shard.calls_lease.reserved(), 0);
    }
}

fn publisher(runtime: &Runtime, domain: &str, id: u16) -> (SessionHandle, SyncReceiver, u64) {
    let (tx, rx) = channel(4096);
    let app = runtime.attach(domain.to_owned(), tx).unwrap();
    let service = svc(domain, id);
    let Reply::Handle { handle } = cmd_ok(
        runtime,
        &app,
        &rx,
        1,
        Command::RegisterEvent {
            service: service.clone(),
            event: 0x8001,
        },
    ) else {
        panic!("event handle expected")
    };
    cmd_ok(runtime, &app, &rx, 2, Command::Provide { service });
    while rx.try_recv().is_ok() {}
    (app, rx, handle)
}

fn publish_bytes(runtime: &Runtime, app: &SessionHandle, id: u64, handle: u64, len: usize) {
    send_cmd(
        runtime,
        app,
        id,
        Command::Publish {
            handle,
            payload: Payload::from(vec![1; len]),
            wire_prefix: None,
        },
    );
}

fn gaps(rx: &SyncReceiver) -> u64 {
    std::iter::from_fn(|| rx.try_recv().ok())
        .map(|msg| match msg {
            ServerMessage::Event(Event::Gap { dropped }) => dropped,
            ServerMessage::Result {
                result: Err(err), ..
            } => panic!("{err:?}"),
            _ => 0,
        })
        .sum()
}

#[test]
fn publication_protected_share_reclaims_only_borrowed_work() {
    const M: usize = 1024 * 1024;
    for late in [false, true] {
        for (a_len, b_len, reclaim) in [
            (6 * M - 1, 2 * M, false),
            (6 * M, 2 * M, false),
            (6 * M + 1, 2 * M, true),
            (7 * M, M + 1, true),
            (8 * M, 64, true),
        ] {
            let r = Runtime::new(123);
            let (a, arx, ea) = publisher(&r, "a", 0x9001);
            let other = (!late).then(|| publisher(&r, "b", 0x9002));
            publish_bytes(&r, &a, 3, ea, a_len);
            assert_eq!(r.test_sole_shard().network_publications.bytes, a_len);
            assert_eq!(a.0.session_quota.memory_used(), a_len);
            let (b, brx, eb) = other.unwrap_or_else(|| publisher(&r, "b", 0x9002));
            publish_bytes(&r, &b, 3, eb, b_len);
            assert_eq!(gaps(&arx), u64::from(reclaim));
            assert_eq!(gaps(&brx), 0);
            let kept = if reclaim { 0 } else { a_len };
            assert_eq!(r.test_sole_shard().network_publications.bytes, kept + b_len);
            assert_eq!(a.0.session_quota.memory_used(), kept);
            let (batch, more) = r.take_network_publications("b", 1, 63);
            assert!(!more);
            assert_eq!(batch.len(), 1);
            assert_eq!(batch[0].payload.len(), b_len);
            assert_eq!(b.0.session_quota.memory_used(), b_len);
            drop(batch);
            assert_eq!(b.0.session_quota.memory_used(), 0);
            let (batch, more) = r.take_network_publications("a", 1, 1);
            assert!(!more);
            assert_eq!(batch.len(), usize::from(!reclaim));
            assert_eq!(r.global.calls_quota.leased(), 0);
            drop(batch);
            assert_eq!(a.0.session_quota.memory_used(), 0);
        }
    }
}

#[test]
fn publication_weight_and_invalidation_preserve_outstanding_batch() {
    let r = Runtime::new(123);
    let (a, rx, ea) = publisher(&r, "a", 0x9001);
    for (i, len) in [0, 1, 63, 64, 65].into_iter().enumerate() {
        publish_bytes(&r, &a, 3 + i as u64, ea, len);
    }
    assert_eq!(gaps(&rx), 0);
    assert_eq!(r.test_sole_shard().network_publications.bytes, 321);
    assert_eq!(a.0.session_quota.memory_used(), 321);
    let (batch, more) = r.take_network_publications("a", 10, 127);
    assert!(more);
    assert_eq!(batch.len(), 1);
    assert!(batch[0].payload.is_empty());
    assert!(batch[0].validity.is_valid());
    assert_eq!(
        r.test_sole_shard().network_publications.domains["a"].bytes,
        257
    );
    r.disconnect(&a);
    assert!(!batch[0].validity.is_valid());
    assert_eq!(r.test_sole_shard().network_publications.bytes, 0);
    assert_eq!(r.global.calls_quota.leased(), 0);
    assert_eq!(a.0.session_quota.memory_used(), 64);
    drop(batch);
    assert_eq!(a.0.session_quota.memory_used(), 0);
}

#[test]
fn publication_global_rejection_recovers_on_drain_without_rr() {
    let r = Runtime::with_config(
        123,
        crate::global::RuntimeConfig {
            calls_quota_bytes: 65536,
            max_session_memory_bytes: 65536,
            ..Default::default()
        },
    );
    let (a, _arx, ea) = publisher(&r, "a", 0x9001);
    let (b, brx, eb) = publisher(&r, "b", 0x9002);
    publish_bytes(&r, &a, 3, ea, 65536);
    publish_bytes(&r, &b, 3, eb, 500);
    let pool = &r.global.calls_quota;
    assert!(pool.rejections.has_active());
    assert_eq!(b.0.session_quota.memory_used(), 0);
    assert!(r.take_network_publications("b", 1, 500).0.is_empty());
    drop(r.take_network_publications("a", 1, 65536));
    assert_eq!(pool.leased(), 0);
    assert!(!pool.rejections.has_active());
    publish_bytes(&r, &b, 4, eb, 500);
    let (batch, more) = r.take_network_publications("b", 1, 500);
    assert!(!more);
    assert_eq!(batch.len(), 1);
    assert!(
        matches!(brx.try_recv().unwrap(),ServerMessage::Result{id:3,result:Err(e)} if e.code==ErrorCode::ResourceExhausted)
    );
    assert!(matches!(
        brx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 4,
            result: Ok(Reply::Accepted)
        }
    ));
    drop(batch);
    assert_eq!(pool.leased(), 0);
    assert!(!pool.rejections.has_active());
}

#[test]
fn publication_reclaim_coalesces_gaps_and_preserves_fifo() {
    const M: usize = 1024 * 1024;
    let r = Runtime::new(123);
    let (a, arx, ea) = publisher(&r, "a", 0x9001);
    publish_bytes(&r, &a, 3, ea, 2 * M);
    publish_bytes(&r, &a, 4, ea, 4 * M);
    for i in 0..130 {
        publish_bytes(&r, &a, 5 + i, ea, 1);
    }
    assert_eq!(gaps(&arx), 0);
    let (b, brx, eb) = publisher(&r, "b", 0x9002);
    publish_bytes(&r, &b, 3, eb, 2 * M);
    // A single reclaim must not fill a previously empty 128-slot event lane.
    let dropped: Vec<_> = std::iter::from_fn(|| arx.try_recv().ok())
        .filter_map(|msg| match msg {
            ServerMessage::Event(Event::Gap { dropped }) => Some(dropped),
            _ => None,
        })
        .collect();
    assert_eq!(dropped, vec![130]);
    assert_eq!(gaps(&brx), 0);
    assert_eq!(a.0.session_quota.memory_used(), 6 * M);
    assert_eq!(r.test_sole_shard().network_publications.bytes, 8 * M);
    let (batch, more) = r.take_network_publications("a", 2, 8 * M);
    assert!(!more);
    assert_eq!(
        batch.iter().map(|p| p.payload.len()).collect::<Vec<_>>(),
        [2 * M, 4 * M]
    );
    drop(batch);
    assert_eq!(a.0.session_quota.memory_used(), 0);
    assert_eq!(r.take_network_publications("b", 1, 2 * M).0.len(), 1);
    assert_eq!(b.0.session_quota.memory_used(), 0);
    assert_eq!(r.global.calls_quota.leased(), 0);
}

#[test]
fn full_owner_queue_preserves_close_ack_and_rejects_stale_work() {
    use std::task::{Context, Waker};
    for fail_owner in [false, true] {
        let r = Arc::new(Runtime::with_shards(7, 2));
        let domains = distinct_shard_domains(2);
        let (tx, rx) = channel(16);
        let session = r.attach("owner-client".into(), tx).unwrap();
        for (index, domain) in domains.iter().enumerate() {
            cmd_ok(
                &r,
                &session,
                &rx,
                1 + index as u64,
                Command::RegisterMethod {
                    service: svc(domain, 0x4311),
                    method: 1,
                },
            );
        }
        let (tx, other) = channel(16);
        let sibling = r.attach("sibling".into(), tx).unwrap();
        cmd_ok(
            &r,
            &sibling,
            &other,
            1,
            Command::RegisterMethod {
                service: svc(&domains[1], 0x4312),
                method: 1,
            },
        );
        let (ready, started) = std::sync::mpsc::channel();
        let (release, go) = std::sync::mpsc::channel();
        let rt = r.clone();
        let worker = std::thread::spawn(move || {
            let mut driver = rt.bind_shard(1);
            ready.send(()).unwrap();
            go.recv().unwrap();
            if !fail_owner {
                let reactor = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                // Exactly one close, plus one full data queue, in either order.
                for _ in 0..=WORKER_INBOX_ITEMS {
                    reactor.block_on(driver.step());
                }
            }
        });
        started.recv().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let weight = someipx_ipc::IPC_QUEUE_BYTES / WORKER_INBOX_ITEMS;
        let mut submitted = Vec::new();
        for n in 0..=WORKER_INBOX_ITEMS {
            let req = Request {
                id: 3 + n as u64,
                session: Some(*session),
                command: Command::RegisterMethod {
                    service: svc(&domains[1], 0x4311),
                    method: 2 + n as u16,
                },
            };
            let mut future = Box::pin(r.dispatch_ipc(&session, req, None, weight));
            assert!(future.as_mut().poll(&mut cx).is_pending());
            submitted.push(future);
        }
        let metrics = || r.runtime_lock_metrics()["shards"][1]["execution"].clone();
        assert_eq!(metrics()["queued"], WORKER_INBOX_ITEMS);
        assert_eq!(metrics()["bytes"], someipx_ipc::IPC_QUEUE_BYTES);
        drop(submitted.pop()); // cancelled while waiting for byte capacity
        r.disconnect(&session);
        r.disconnect(&session);
        assert_eq!(session.0.cleaning.load(Ordering::Acquire), 2);
        assert_eq!(metrics()["closing"], 1);
        assert_eq!(
            r.attach("owner-client".into(), channel(4).0)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        let mut done = Box::pin(session.disconnected());
        assert!(done.as_mut().poll(&mut cx).is_pending());
        release.send(()).unwrap();
        worker.join().unwrap();
        assert!(done.as_mut().poll(&mut cx).is_ready());
        assert!(
            Box::pin(r.worker_failure())
                .as_mut()
                .poll(&mut cx)
                .is_ready()
        );
        for mut future in submitted {
            let std::task::Poll::Ready(result) = future.as_mut().poll(&mut cx) else {
                panic!("stranded sender")
            };
            if fail_owner {
                assert_eq!(result.unwrap_err().code, ErrorCode::Disconnected)
            } else {
                result.unwrap();
            }
        }
        assert_eq!(metrics()["queued"], 0);
        assert_eq!(metrics()["bytes"], 0);
        assert_eq!(metrics()["closing"], 0);
        assert_eq!(metrics()["cleanups"], 1);
        assert_eq!(r.inspect().shards[1].resource_count, 1);
        let fresh = r.attach("owner-client".into(), channel(4).0).unwrap();
        assert_ne!(session.id, fresh.id);
        r.disconnect(&fresh);
        r.shutdown();
        let view = r.inspect();
        assert_eq!(view.active_sessions, 0);
        assert_eq!(view.registry_quota.total_shard_used_bytes, 0);
        assert_eq!(view.calls_quota.total_shard_used_bytes, 0);
    }
}
