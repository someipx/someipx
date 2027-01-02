#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn batch_ff_send_eligibility_enforces_expiry_mixed_deadlines_partial_write_and_cross_gen_revoke() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-batch-elig-{tag}-{}-{}.sock",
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
tcp_port=31786
groups=[1]
[[services.methods]]
id=2
transport='tcp'
fire_and_forget=true
[[services.methods]]
id=3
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

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum BatchCase {
        AllExpired,
        MixedWithTokenRelease,
        PartialAndWouldBlockRetry,
        SameAndCrossGenHardRevoke,
    }

    for case in [
        BatchCase::AllExpired,
        BatchCase::MixedWithTokenRelease,
        BatchCase::PartialAndWouldBlockRetry,
        BatchCase::SameAndCrossGenHardRevoke,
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

        let ff2_hits = Arc::new(AtomicUsize::new(0));
        let ff2_hits_c = ff2_hits.clone();
        let ff3_hits = Arc::new(AtomicUsize::new(0));
        let ff3_hits_c = ff3_hits.clone();
        {
            let mut book = prov_app.inner.book.lock();
            book.open_local_offer(svc);
            book.requests.insert(
                (svc, 2),
                (
                    11,
                    Arc::new(move |_req, _resp| {
                        ff2_hits_c.fetch_add(1, Ordering::AcqRel);
                    }),
                ),
            );
            book.requests.insert(
                (svc, 3),
                (
                    12,
                    Arc::new(move |_req, _resp| {
                        ff3_hits_c.fetch_add(1, Ordering::AcqRel);
                    }),
                ),
            );
        }

        let (caller_fd, mut from_caller) = std::os::unix::net::UnixStream::pair().unwrap();
        if case == BatchCase::PartialAndWouldBlockRetry {
            let sz: i32 = 4096;
            for (fd, opt) in [
                (caller_fd.as_raw_fd(), libc::SO_SNDBUF),
                (from_caller.as_raw_fd(), libc::SO_RCVBUF),
            ] {
                assert_eq!(
                    unsafe {
                        libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&sz as *const i32).cast(), 4)
                    },
                    0
                );
            }
        }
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

        use super::super::super::{ServiceToken, Token};
        let make_token = |local_id: u64, handle: u64| {
            let tok = ServiceToken(Arc::new(Token {
                callbacks: Arc::new(CallbackTracker::default()),
                watched: false,
                owner: caller_app.inner.identity,
                local_id,
                session: caller_sess,
                handle,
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
                .insert(local_id, tok.clone());
            tok
        };

        let tok2 = make_token(78, 43);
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

        let tok3 = (case == BatchCase::SameAndCrossGenHardRevoke).then(|| {
            let tok = make_token(79, 44);
            prov_app.inner.direct.attach(
                &prov_app.inner,
                make_grant(3, DirectRole::Provider, vec![3], vec![3], None, 44),
                None,
            );
            caller_app.inner.direct.attach(
                &caller_app.inner,
                make_grant(3, DirectRole::Caller, vec![3], vec![3], None, 44),
                None,
            );
            tok
        });

        let (tx, rx) = std::sync::mpsc::channel();
        let submit_ff = |tok: &ServiceToken, method: u16, len: usize, ttl: Duration, ctx: u64| {
            let t = tx.clone();
            caller_app
                .call_with(
                    tok,
                    method,
                    Payload::from(vec![0xab; len]),
                    ttl,
                    ctx,
                    Some(move |r: crate::MethodResult| {
                        t.send((r.context, r.outcome)).unwrap();
                    }),
                )
                .unwrap();
        };

        let read_all_frames = |from: &mut std::os::unix::net::UnixStream,
                               to: &mut std::os::unix::net::UnixStream,
                               first_timeout: Duration,
                               idle_timeout: Duration|
         -> Vec<(u8, u64, usize)> {
            let mut frames = Vec::new();
            loop {
                from.set_read_timeout(Some(if frames.is_empty() {
                    first_timeout
                } else {
                    idle_timeout
                }))
                .unwrap();
                let mut hdr = [0u8; 16];
                match from.read_exact(&mut hdr) {
                    Ok(()) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        break;
                    }
                    Err(e) => panic!("unexpected read error: {e}"),
                }
                assert_eq!(&hdr[0..4], b"SXIP");
                let body_len = u32::from_be_bytes(hdr[8..12].try_into().unwrap()) as usize;
                let mut buf = vec![0u8; 16 + body_len];
                buf[..16].copy_from_slice(&hdr);
                from.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                from.read_exact(&mut buf[16..]).unwrap();
                let gen_id = u64::from_be_bytes(buf[16..24].try_into().unwrap());
                frames.push((buf[6], gen_id, 16 + body_len));
                to.write_all(&buf).unwrap();
            }
            frames
        };

        let wait_head_started = |from: &std::os::unix::net::UnixStream| {
            let end = Instant::now() + Duration::from_secs(2);
            let mut byte = [0u8; 1];
            loop {
                // SAFETY: `from` owns a live Unix stream fd and `byte` is a 1-byte buffer.
                let n = unsafe {
                    libc::recv(
                        from.as_raw_fd(),
                        byte.as_mut_ptr().cast(),
                        1,
                        libc::MSG_PEEK | libc::MSG_DONTWAIT,
                    )
                };
                if n > 0 {
                    return;
                }
                assert!(
                    Instant::now() < end,
                    "head frame did not begin writing to direct socket"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        };

        match case {
            BatchCase::AllExpired => {
                // Head 1 MiB FF occupies writer; two 60 ms FFs queue behind it and expire before batch write.
                submit_ff(&tok2, 2, 1024 * 1024 + 5000 - 44, Duration::from_secs(5), 0);
                wait_head_started(&from_caller);
                submit_ff(&tok2, 2, 17, Duration::from_millis(60), 1);
                submit_ff(&tok2, 2, 18, Duration::from_millis(60), 2);
                std::thread::sleep(Duration::from_millis(160));
                let frames = read_all_frames(
                    &mut from_caller,
                    &mut to_provider,
                    Duration::from_secs(2),
                    Duration::from_millis(80),
                );
                assert_eq!(frames, vec![(3, 2, 1024 * 1024 + 5000)]);
                let mut outcomes: Vec<_> = (0..3)
                    .map(|_| rx.recv_timeout(Duration::from_secs(1)).unwrap())
                    .collect();
                outcomes.sort_by_key(|(c, _)| *c);
                assert!(matches!(outcomes[0].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[1].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(
                    matches!(outcomes[2].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
                let end = Instant::now() + Duration::from_secs(1);
                while ff2_hits.load(Ordering::Acquire) < 1 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff2_hits.load(Ordering::Acquire), 1);
            }
            BatchCase::MixedWithTokenRelease => {
                // Head 1 MiB + [Expired, Valid, Expired] + normal token release while queued:
                // only head and valid mid frame hit the wire, followed strictly by GrantDrained(2).
                submit_ff(&tok2, 2, 1024 * 1024 + 5000 - 44, Duration::from_secs(5), 0);
                wait_head_started(&from_caller);
                submit_ff(&tok2, 2, 17, Duration::from_millis(60), 1);
                submit_ff(&tok2, 2, 18, Duration::from_secs(5), 2);
                submit_ff(&tok2, 2, 19, Duration::from_millis(60), 3);
                caller_app.release_service(&tok2).unwrap();
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
                std::thread::sleep(Duration::from_millis(160));
                let frames = read_all_frames(
                    &mut from_caller,
                    &mut to_provider,
                    Duration::from_secs(2),
                    Duration::from_millis(80),
                );
                assert_eq!(
                    frames,
                    vec![(3, 2, 1024 * 1024 + 5000), (3, 2, 44 + 18), (7, 2, 24)]
                );
                let mut outcomes: Vec<_> = (0..4)
                    .map(|_| rx.recv_timeout(Duration::from_secs(1)).unwrap())
                    .collect();
                outcomes.sort_by_key(|(c, _)| *c);
                assert!(matches!(outcomes[0].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[1].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(matches!(outcomes[2].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[3].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
                let end = Instant::now() + Duration::from_secs(1);
                while (ff2_hits.load(Ordering::Acquire) < 2
                    || prov_conn.provider.lock().slot_resources.len() != 1)
                    && Instant::now() < end
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff2_hits.load(Ordering::Acquire), 2);
                assert_eq!(prov_conn.provider.lock().slot_resources.len(), 1);
            }
            BatchCase::PartialAndWouldBlockRetry => {
                // Small 4 KiB socket buffers force partial writes + WouldBlock inside batch:
                // head 16 KiB (5s) + frame 1 (40 ms, expired before batch) +
                // frame 2 (16 KiB, 5s, partially written in batch) +
                // frame 3 (120 ms, hits WouldBlock in batch and expires during writable().await) +
                // frame 4 (5s, valid tail).
                let big = 16 * 1024 - 44;
                submit_ff(&tok2, 2, big, Duration::from_secs(5), 0);
                wait_head_started(&from_caller);
                submit_ff(&tok2, 2, 17, Duration::from_millis(40), 1);
                submit_ff(&tok2, 2, big, Duration::from_secs(5), 2);
                submit_ff(&tok2, 2, 23, Duration::from_millis(120), 3);
                submit_ff(&tok2, 2, 29, Duration::from_secs(5), 4);
                // Let frame 1 expire while head blocks in kernel socket buffer.
                std::thread::sleep(Duration::from_millis(70));
                // Read ONLY head frame so batch starts: skips expired frame 1, starts writing frame 2,
                // fills 4 KiB buffer (WouldBlock) before frame 3's first byte can leave.
                from_caller
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut head_buf = vec![0u8; 16 * 1024];
                from_caller.read_exact(&mut head_buf).unwrap();
                assert_eq!(&head_buf[0..4], b"SXIP");
                to_provider.write_all(&head_buf).unwrap();
                // Wait past frame 3's 120 ms deadline while frame 2 is partially blocked.
                std::thread::sleep(Duration::from_millis(140));
                let rest = read_all_frames(
                    &mut from_caller,
                    &mut to_provider,
                    Duration::from_secs(2),
                    Duration::from_millis(80),
                );
                assert_eq!(rest, vec![(3, 2, 16 * 1024), (3, 2, 44 + 29)]);
                let mut outcomes: Vec<_> = (0..5)
                    .map(|_| rx.recv_timeout(Duration::from_secs(1)).unwrap())
                    .collect();
                outcomes.sort_by_key(|(c, _)| *c);
                assert!(matches!(outcomes[0].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[1].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(matches!(outcomes[2].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[3].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(matches!(outcomes[4].1, RequestOutcome::Sent));
                assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
                let end = Instant::now() + Duration::from_secs(1);
                while ff2_hits.load(Ordering::Acquire) < 3 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff2_hits.load(Ordering::Acquire), 3);
            }
            BatchCase::SameAndCrossGenHardRevoke => {
                // Head 1 MiB on gen 2 occupies writer; queue [gen 2, gen 3, gen 2] behind it,
                // then hard-revoke ONLY gen 2 before draining: zero-byte gen 2 frames fail with
                // Cancelled and emit 0 bytes while sibling gen 3 in the same batch sends & executes.
                let tok3 = tok3.as_ref().unwrap();
                submit_ff(&tok2, 2, 1024 * 1024 + 5000 - 44, Duration::from_secs(5), 0);
                wait_head_started(&from_caller);
                submit_ff(&tok2, 2, 17, Duration::from_secs(5), 1);
                submit_ff(tok3, 3, 25, Duration::from_secs(5), 2);
                submit_ff(&tok2, 2, 19, Duration::from_secs(5), 3);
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
                let frames = read_all_frames(
                    &mut from_caller,
                    &mut to_provider,
                    Duration::from_secs(2),
                    Duration::from_millis(80),
                );
                assert_eq!(frames, vec![(3, 2, 1024 * 1024 + 5000), (3, 3, 44 + 25)]);
                let mut outcomes: Vec<_> = (0..4)
                    .map(|_| rx.recv_timeout(Duration::from_secs(1)).unwrap())
                    .collect();
                outcomes.sort_by_key(|(c, _)| *c);
                assert!(matches!(outcomes[0].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[1].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Cancelled)
                );
                assert!(matches!(outcomes[2].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[3].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Cancelled)
                );
                assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
                let end = Instant::now() + Duration::from_secs(1);
                while ff3_hits.load(Ordering::Acquire) < 1 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff3_hits.load(Ordering::Acquire), 1);
                assert_eq!(ff2_hits.load(Ordering::Acquire), 0);
            }
        }

        // Verify complete resource reclamation and sibling health after every case.
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            let sub = caller_conn.submit.lock();
            let w2 = sub.core.outstanding_write_count(2);
            let w3 = sub.core.outstanding_write_count(3);
            let hr = sub.hard_revoked_writes.len();
            drop(sub);
            if w2 == 0
                && w3 == 0
                && hr == 0
                && caller_conn.send_budget.available_permits() == DIRECT_LANE_BYTES
                && !caller_conn.is_closed_for_test()
                && !prov_conn.is_closed_for_test()
            {
                break;
            }
            assert!(
                Instant::now() < end,
                "case={case:?}: w2={w2} w3={w3} hr={hr} budget={}",
                caller_conn.send_budget.available_permits()
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        drop(caller_app);
        drop(prov_app);
        let _ = caller_srv.join();
        let _ = prov_srv.join();
    }
}
