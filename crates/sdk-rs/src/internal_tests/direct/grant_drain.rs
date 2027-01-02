#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn grant_drained_survives_zero_send_budget_one_byte_short_and_full_send_queue() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};

    // Cover exact 0 bytes spare, 1 byte short of 24-byte GrantDrained (23 spare),
    // and full DIRECT_SEND_QUEUE_ITEMS (128 queued frames).
    for mode in ["zero_bytes", "one_byte_short", "full_queue"] {
        let spawn_app = |tag: &str, sess_id: u64| {
            let listener_path = std::env::temp_dir().join(format!(
                "sx-press-{mode}-{tag}-{}-{}.sock",
                std::process::id(),
                NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_file(&listener_path);
            let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
            let server = std::thread::spawn(move || {
                let mut peer = Peer::accept(
                    &listener,
                    Session {
                        boot: 1,
                        id: sess_id,
                        generation: 1,
                    },
                );
                loop {
                    let req = match peer.read() {
                        Ok(req) => req,
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                        Err(_) => break,
                    };
                    if peer
                        .try_write(&ServerMessage::Result {
                            id: req.id,
                            result: Ok(Reply::Accepted),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let cfg = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml"))
                .unwrap()
                .with_control_timeout(Duration::from_millis(500))
                .unwrap();
            let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
            let _ = std::fs::remove_file(&listener_path);
            (app, server)
        };

        let (caller_app, caller_srv) = spawn_app("caller", 1);
        let (prov_app, prov_srv) = spawn_app("prov", 2);
        let caller_sess = caller_app.inner.client().session();
        let prov_sess = prov_app.inner.client().session();
        let svc = test_service();
        let svc_key = ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        };

        let ff_count = Arc::new(AtomicUsize::new(0));
        let ff_count_c = ff_count.clone();
        {
            let mut book = prov_app.inner.book.lock();
            book.open_local_offer(svc);
            book.requests.insert(
                (svc, 2),
                (
                    11,
                    Arc::new(move |_req, _resp| {
                        ff_count_c.fetch_add(1, Ordering::AcqRel);
                    }),
                ),
            );
        }

        let (caller_fd, mut from_caller) = std::os::unix::net::UnixStream::pair().unwrap();
        let (mut to_provider, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
        let make_grant = |generation: u64,
                          role: DirectRole,
                          methods: Vec<u16>,
                          ff: Vec<u16>,
                          sub: Option<u64>| {
            DirectGrant {
                key: test_grant_key(generation),
                generation,
                channel: 1,
                role,
                service: svc_key.clone(),
                minor: 0,
                methods,
                fire_and_forget: ff,
                subscription: sub,
                provider_resource: ControlResourceRef {
                    session: prov_sess,
                    handle: 10,
                },
                token_resource: ControlResourceRef {
                    session: caller_sess,
                    handle: 42,
                },
                peer: DirectPeerRef {
                    application: if role == DirectRole::Caller {
                        "prov".into()
                    } else {
                        "caller".into()
                    },
                    session: if role == DirectRole::Caller {
                        prov_sess
                    } else {
                        caller_sess
                    },
                },
            }
        };

        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(1, DirectRole::Caller, vec![0x8001], vec![], Some(500)),
            Some(Arc::new(caller_fd.into())),
        );
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(1, DirectRole::Provider, vec![0x8001], vec![], Some(500)),
            Some(Arc::new(prov_fd.into())),
        );
        for (g, m, ff) in [(2, 1, vec![]), (3, 2, vec![2])] {
            prov_app.inner.direct.attach(
                &prov_app.inner,
                make_grant(g, DirectRole::Provider, vec![m], ff.clone(), None),
                None,
            );
            caller_app.inner.direct.attach(
                &caller_app.inner,
                make_grant(g, DirectRole::Caller, vec![m], ff, None),
                None,
            );
        }
        let caller_conn = caller_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();
        let prov_conn = prov_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();
        let iface = caller_app.inner.interfaces.values().next().unwrap();

        let header = someipx_ipc::direct::HEADER_LEN + someipx_ipc::direct::REQUEST_BODY_LEN;
        let mut work = Vec::new();
        let mut expected_data_bytes = 0usize;
        if mode == "full_queue" {
            // Each incoming invocation reserves 2 slots from `CALLBACK_SLOTS` (128 -> 64
            // concurrent invocations). Give the provider test pool enough slots so a
            // full 128-item caller send-queue burst cannot be shed by provider callback
            // admission while verifying caller-side full-queue GrantDrained delivery.
            prov_app
                .inner
                .direct
                .pools
                .business
                .incoming_slots
                .add_permits(DIRECT_SEND_QUEUE_ITEMS);
            // First large frame fills kernel socket buffer so subsequent frames queue in send_queue.
            for i in 0..DIRECT_SEND_QUEUE_ITEMS {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let payload_len = if i == 0 { 1024 * 1024 } else { 64 };
                let payload = Payload::from(vec![0xCD; payload_len]);
                expected_data_bytes += header + payload_len;
                caller_app
                    .inner
                    .direct
                    .try_submit_call(
                        &caller_app.inner,
                        42,
                        caller_sess,
                        &Arc::new(CallbackTracker::default()),
                        svc,
                        iface,
                        2,
                        payload,
                        Duration::from_secs(5),
                        i as u64,
                        MethodCompletion::Awaited(tx),
                    )
                    .ok()
                    .unwrap();
                work.push(rx);
            }
        } else {
            let spare = if mode == "zero_bytes" { 0 } else { 23 };
            for i in 0..8usize {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let payload_len = DIRECT_LANE_BYTES / 8 - header - if i == 7 { spare } else { 0 };
                let payload = Payload::from(vec![0xAB; payload_len]);
                expected_data_bytes += header + payload_len;
                caller_app
                    .inner
                    .direct
                    .try_submit_call(
                        &caller_app.inner,
                        42,
                        caller_sess,
                        &Arc::new(CallbackTracker::default()),
                        svc,
                        iface,
                        2,
                        payload,
                        Duration::from_secs(5),
                        i as u64,
                        MethodCompletion::Awaited(tx),
                    )
                    .ok()
                    .unwrap();
                work.push(rx);
            }
            assert_eq!(caller_conn.send_budget.available_permits(), spare);
        }

        // Soft-drain BOTH idle RR grant (gen 2) and backlogged FF grant (gen 3) simultaneously!
        for generation in [2u64, 3] {
            let detach = Event::DirectDetach {
                key: test_grant_key(generation),
                generation,
                reason: err(ErrorCode::Cancelled, "trace drain").to_ipc(),
                drain: true,
            };
            prov_app
                .inner
                .dispatch(&prov_app.inner.client().inner, detach.clone());
            caller_app
                .inner
                .dispatch(&caller_app.inner.client().inner, detach);
        }

        // Release the data path and forward every byte in strict FIFO order.
        let expected_total = expected_data_bytes + 48; // two 24-byte GrantDrained frames
        let relay = std::thread::spawn(move || {
            from_caller
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut sent = 0usize;
            let mut buf = vec![0u8; 65536];
            while sent < expected_total {
                match from_caller.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        to_provider.write_all(&buf[..n]).unwrap();
                        sent += n;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        break;
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            (sent, from_caller, to_provider)
        });

        let expected_ff = work.len();
        for rx in work {
            assert!(matches!(
                rx.blocking_recv().unwrap().result.outcome,
                RequestOutcome::Sent
            ));
        }
        let (sent, _a, _b) = relay.join().unwrap();
        assert_eq!(
            sent, expected_total,
            "mode={mode}: both 24-byte GrantDrained frames must be delivered"
        );

        let wait_end = Instant::now() + Duration::from_secs(2);
        loop {
            let st = prov_app.inner.direct.state.lock();
            let active = st.grants.len();
            let draining = st.draining.len();
            drop(st);
            let slots = prov_conn.provider.lock().slot_resources.len();
            let held = prov_conn.submit.lock().grants.len();
            if ff_count.load(Ordering::Acquire) == expected_ff
                && (active, draining, held, slots) == (1, 0, 1, 1)
                && caller_conn.send_budget.available_permits() == DIRECT_LANE_BYTES
            {
                break;
            }
            assert!(
                Instant::now() < wait_end,
                "mode={mode}: ff={}/{expected_ff} prov=({active},{draining},{held},{slots}) budget={}",
                ff_count.load(Ordering::Acquire),
                caller_conn.send_budget.available_permits()
            );
            std::thread::sleep(Duration::from_millis(1));
        }

        drop(caller_app);
        drop(prov_app);
        let _ = caller_srv.join();
        let _ = prov_srv.join();
    }
}

#[test]
fn normal_token_release_preserves_ff_before_grant_drained_and_survives_slow_relay_and_reverse_order()
 {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-relord-{tag}-{}-{}.sock",
            std::process::id(),
            NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: sess_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let cfg = Config::from_toml(
            r#"schema_version=1
[[domains]]
name='local'
interface='lo0'
address='127.0.0.1'
[[services]]
domain='local'
service_id=0x1234
instance_id=1
major=1
minor=0
tcp_port=31784
groups=[1]
[[services.methods]]
id=2
transport='tcp'
fire_and_forget=true
[[services.events]]
id=0x8001
groups=[1]
transport='tcp'
"#,
        )
        .unwrap()
        .with_control_timeout(Duration::from_millis(500))
        .unwrap();
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    #[derive(Clone, Copy)]
    enum Mode {
        BusyTwoFf,
        SlowControlBeforeData,
        ReverseDataBeforeControl,
        HardRevokeDropsUnwrittenFf,
        HardRevokeOverridesWaitingProviderDrain,
    }

    for mode in [
        Mode::BusyTwoFf,
        Mode::SlowControlBeforeData,
        Mode::ReverseDataBeforeControl,
        Mode::HardRevokeDropsUnwrittenFf,
        Mode::HardRevokeOverridesWaitingProviderDrain,
    ] {
        let (caller_app, caller_srv) = spawn_app("caller", 1);
        let (prov_app, prov_srv) = spawn_app("prov", 2);
        let caller_sess = caller_app.inner.client().session();
        let prov_sess = prov_app.inner.client().session();
        let svc = test_service();
        let svc_key = ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        };

        let ff_count = Arc::new(AtomicUsize::new(0));
        let ff_count_c = ff_count.clone();
        {
            let mut book = prov_app.inner.book.lock();
            book.open_local_offer(svc);
            book.requests.insert(
                (svc, 2),
                (
                    11,
                    Arc::new(move |_req, _resp| {
                        ff_count_c.fetch_add(1, Ordering::AcqRel);
                    }),
                ),
            );
        }

        let (caller_fd, mut from_caller) = std::os::unix::net::UnixStream::pair().unwrap();
        let (mut to_provider, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
        let make_grant = |generation: u64,
                          role: DirectRole,
                          methods: Vec<u16>,
                          ff: Vec<u16>,
                          sub: Option<u64>,
                          tok_h: u64| {
            DirectGrant {
                key: test_grant_key(generation),
                generation,
                channel: 1,
                role,
                service: svc_key.clone(),
                minor: 0,
                methods,
                fire_and_forget: ff,
                subscription: sub,
                provider_resource: ControlResourceRef {
                    session: prov_sess,
                    handle: 10,
                },
                token_resource: ControlResourceRef {
                    session: caller_sess,
                    handle: tok_h,
                },
                peer: DirectPeerRef {
                    application: if role == DirectRole::Caller {
                        "prov".into()
                    } else {
                        "caller".into()
                    },
                    session: if role == DirectRole::Caller {
                        prov_sess
                    } else {
                        caller_sess
                    },
                },
            }
        };

        // Persistent sibling Event grant (gen 1) on shared socketpair.
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(1, DirectRole::Caller, vec![0x8001], vec![], Some(500), 42),
            Some(Arc::new(caller_fd.into())),
        );
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(1, DirectRole::Provider, vec![0x8001], vec![], Some(500), 42),
            Some(Arc::new(prov_fd.into())),
        );
        let prov_conn = prov_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();
        let caller_conn = caller_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();

        use super::super::super::{ServiceToken, Token};
        let token = ServiceToken(Arc::new(Token {
            callbacks: Arc::new(CallbackTracker::default()),
            watched: false,
            owner: caller_app.inner.identity,
            local_id: 78,
            session: caller_sess,
            handle: 43,
            service: svc,
            interface: svc,
            alive: AtomicBool::new(true),
            daemon_released: AtomicBool::new(false),
        }));
        caller_app
            .inner
            .book
            .lock()
            .tokens
            .insert(78, token.clone());
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(2, DirectRole::Provider, vec![2], vec![2], None, 43),
            None,
        );
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(2, DirectRole::Caller, vec![2], vec![2], None, 43),
            None,
        );

        let (tx, rx) = std::sync::mpsc::channel();
        let submit_n = match mode {
            Mode::BusyTwoFf | Mode::HardRevokeDropsUnwrittenFf => 2u64,
            Mode::SlowControlBeforeData
            | Mode::ReverseDataBeforeControl
            | Mode::HardRevokeOverridesWaitingProviderDrain => 1u64,
        };
        for j in 0..submit_n {
            let t = tx.clone();
            caller_app
                .call_with(
                    &token,
                    2,
                    Payload::from(vec![0xab; 1024 * 1024 - 44]),
                    Duration::from_secs(5),
                    j,
                    Some(move |r: crate::MethodResult| {
                        let _ = t.send((j, r.outcome));
                    }),
                )
                .unwrap();
            if j == 0 {
                let end = Instant::now() + Duration::from_secs(1);
                while caller_conn.submit.lock().partial_frame_in_queue {
                    assert!(Instant::now() < end);
                    std::thread::yield_now();
                }
            }
        }

        let read_one_frame = |from: &mut std::os::unix::net::UnixStream| -> (u8, Vec<u8>) {
            let mut buf = vec![0; 16];
            from.read_exact(&mut buf).unwrap();
            assert_eq!(&buf[0..4], b"SXIP");
            let len = u32::from_be_bytes(buf[8..12].try_into().unwrap()) as usize;
            buf.resize(16 + len, 0);
            from.read_exact(&mut buf[16..]).unwrap();
            assert_eq!(u64::from_be_bytes(buf[16..24].try_into().unwrap()), 2);
            (buf[6], buf)
        };
        from_caller
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        match mode {
            Mode::BusyTwoFf => {
                // Release while frame 1 is mid-write and frame 2 is queued.
                caller_app.release_service(&token).unwrap();
                {
                    let sub = caller_conn.submit.lock();
                    assert!(sub.core.outstanding_write_count(2) >= 1);
                    assert!(sub.deferred_grant_drains.contains(&2));
                    assert!(sub.pending_grant_drains.is_empty());
                }
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
                let mut kinds = Vec::new();
                for _ in 0..3 {
                    let (k, buf) = read_one_frame(&mut from_caller);
                    kinds.push(k);
                    to_provider.write_all(&buf).unwrap();
                }
                assert_eq!(kinds, vec![3, 3, 7]);
                for _ in 0..2 {
                    assert!(matches!(
                        rx.recv_timeout(Duration::from_secs(1)).unwrap().1,
                        RequestOutcome::Sent
                    ));
                }
                let end = Instant::now() + Duration::from_secs(1);
                while ff_count.load(Ordering::Acquire) < 2 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff_count.load(Ordering::Acquire), 2);
            }
            Mode::SlowControlBeforeData => {
                // Control DirectDetach arrives at provider 200ms BEFORE data/GrantDrained;
                // without any 100ms timer, provider MUST keep FF draining until GrantDrained.
                caller_app.release_service(&token).unwrap();
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
                std::thread::sleep(Duration::from_millis(200));
                assert_eq!(prov_app.inner.direct.state.lock().draining.len(), 1);
                let mut kinds = Vec::new();
                for _ in 0..2 {
                    let (k, buf) = read_one_frame(&mut from_caller);
                    kinds.push(k);
                    to_provider.write_all(&buf).unwrap();
                }
                assert_eq!(kinds, vec![3, 7]);
                assert!(matches!(
                    rx.recv_timeout(Duration::from_secs(1)).unwrap().1,
                    RequestOutcome::Sent
                ));
                let end = Instant::now() + Duration::from_secs(1);
                while ff_count.load(Ordering::Acquire) < 1 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff_count.load(Ordering::Acquire), 1);
            }
            Mode::ReverseDataBeforeControl => {
                // FF + GrantDrained arrive on UDS BEFORE control DirectDetach(StaleHandle).
                caller_app.release_service(&token).unwrap();
                let mut kinds = Vec::new();
                for _ in 0..2 {
                    let (k, buf) = read_one_frame(&mut from_caller);
                    kinds.push(k);
                    to_provider.write_all(&buf).unwrap();
                }
                assert_eq!(kinds, vec![3, 7]);
                let end = Instant::now() + Duration::from_secs(1);
                while (ff_count.load(Ordering::Acquire) < 1
                    || prov_conn.provider.lock().slot_resources.len() != 1)
                    && Instant::now() < end
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff_count.load(Ordering::Acquire), 1);
                assert_eq!(prov_conn.provider.lock().slot_resources.len(), 1);
                // Late DirectDetach(StaleHandle) is an idempotent no-op.
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
            }
            Mode::HardRevokeDropsUnwrittenFf => {
                // Hard authority revocation while frame 1 is mid-write and frame 2 is unwritten:
                // frame 1 completes its wire bytes (preserving sibling framing), frame 2 is
                // dropped with Cancelled without being written, and provider executes 0 FFs.
                caller_app.inner.dispatch(
                    &caller_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::Cancelled, "policy denied").to_ipc(),
                        drain: false,
                    },
                );
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::Cancelled, "policy denied").to_ipc(),
                        drain: false,
                    },
                );
                let (k, buf) = read_one_frame(&mut from_caller);
                to_provider.write_all(&buf).unwrap();
                assert_eq!(
                    k, 3,
                    "partial frame 1 completes wire framing while unwritten frame 2 is dropped and hard revoke emits no redundant GrantDrained"
                );
                let mut outcomes = std::collections::BTreeMap::new();
                for _ in 0..2 {
                    let (idx, outcome) = rx.recv_timeout(Duration::from_secs(1)).unwrap();
                    outcomes.insert(idx, outcome);
                }
                assert!(matches!(outcomes.get(&0), Some(RequestOutcome::Sent)));
                assert!(matches!(
                    outcomes.get(&1),
                    Some(RequestOutcome::Failed(e)) if e.code == ErrorCode::Cancelled
                ));
                // Confirm no extra frame (neither frame 2 nor GrantDrained) was written.
                from_caller
                    .set_read_timeout(Some(Duration::from_millis(40)))
                    .unwrap();
                let mut probe = [0u8; 1];
                assert!(
                    from_caller.read(&mut probe).is_err(),
                    "unexpected extra bytes on wire after hard-revoked FF drop"
                );
                assert_eq!(ff_count.load(Ordering::Acquire), 0);
            }
            Mode::HardRevokeOverridesWaitingProviderDrain => {
                // Provider enters normal caller-detach drain, then receives hard revoke BEFORE
                // FF/GrantDrained arrive: hard revoke must close the slot immediately so FF is rejected.
                caller_app.release_service(&token).unwrap();
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
                assert_eq!(prov_app.inner.direct.state.lock().draining.len(), 1);
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::Cancelled, "policy tightened").to_ipc(),
                        drain: false,
                    },
                );
                assert_eq!(prov_app.inner.direct.state.lock().draining.len(), 0);
                assert_eq!(prov_conn.provider.lock().slot_resources.len(), 1);
                for _ in 0..2 {
                    let (_k, buf) = read_one_frame(&mut from_caller);
                    to_provider.write_all(&buf).unwrap();
                }
                std::thread::sleep(Duration::from_millis(40));
                assert_eq!(ff_count.load(Ordering::Acquire), 0);
            }
        }

        // Wait for provider baseline (only sibling Event grant 1 remains; shared channel alive).
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            let st = prov_app.inner.direct.state.lock();
            let active = st.grants.len();
            let draining = st.draining.len();
            drop(st);
            let slots = prov_conn.provider.lock().slot_resources.len();
            let held = prov_conn.submit.lock().grants.len();
            if (active, draining, held, slots) == (1, 0, 1, 1)
                && !prov_conn.is_closed_for_test()
                && !caller_conn.is_closed_for_test()
                && caller_conn.send_budget.available_permits() == DIRECT_LANE_BYTES
            {
                break;
            }
            assert!(
                Instant::now() < end,
                "baseline not reached: prov=({active},{draining},{held},{slots}) closed=({},{})",
                prov_conn.is_closed_for_test(),
                caller_conn.is_closed_for_test()
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        drop(caller_app);
        drop(prov_app);
        let _ = caller_srv.join();
        let _ = prov_srv.join();
    }
}
