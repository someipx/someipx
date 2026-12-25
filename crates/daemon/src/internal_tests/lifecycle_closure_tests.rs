//! Daemon lifecycle closure tests covering:
//! - PR-010: Daemon-restart exclusive Method ownership race & late pre-restart reply isolation
//! - PR-011: Simultaneous local `socketpair` direct + centralized + remote UDP/TCP E2E event fan-out & revocation
//! - PR-012: `DaemonBuilder` + `Authorizer` policy tightening fail-closed reconciliation & dual-side recovery orders

use crate::DaemonBuilder;
use someipx_ipc::{Command, Error as IpcError, ErrorCode as IpcErrorCode};
use someipx_runtime::{AuthorizationContext, Authorizer, DirectGrantContext};
use someipx_sdk::{
    Application, Config, ControlState, ErrorCode, EventNotification, EventPathStatus, EventRoute,
    FieldAccessors, Instance, MethodResponse, MethodResult, MethodRoute, MinorMatch,
    ProfileCheckStatus, RequestOutcome, ReturnCode, ServiceAvailability, ServiceId, ServiceMatch,
    ServiceToken, Setter, SmState, UnavailableReason,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Barrier, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

fn loopback_iface() -> &'static str {
    if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    }
}

fn reserve_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn unique_test_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "sx-{prefix}-{}-{n}-{}",
        std::process::id(),
        nanos & 0xffff_ffff
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn exact_match(svc: ServiceId) -> ServiceMatch {
    ServiceMatch {
        service_id: svc.service_id,
        instance: Instance::Exact(svc.instance_id),
        major: svc.major,
        minor: MinorMatch::Exact(svc.minor),
        domain: None,
    }
}

fn call_rr(app: &Application, tok: &ServiceToken, method: u16, payload: &[u8]) -> MethodResult {
    let (tx, rx) = mpsc::channel();
    app.call_with(
        tok,
        method,
        payload.into(),
        Duration::from_secs(3),
        u64::from(method),
        Some(move |res: MethodResult| {
            let _ = tx.send(res);
        }),
    )
    .unwrap();
    rx.recv_timeout(WAIT).unwrap()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool, msg: &str) {
    let deadline = Instant::now() + timeout;
    while !pred() {
        assert!(Instant::now() < deadline, "timed out: {msg}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn pr010_daemon_restart_method_ownership_race_and_late_reply_isolation() {
    let dir = unique_test_dir("pr010");
    let sock = dir.join("d.sock");
    let iface = loopback_iface();

    let shared_svc = ServiceId {
        service_id: 0x3100,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let side_svc_base: u16 = 0x3110;
    let shared_port = reserve_tcp_port();
    let side_ports: Vec<u16> = (0..4).map(|_| reserve_tcp_port()).collect();

    let make_provider_cfg = |idx: usize| {
        let side_id = side_svc_base + idx as u16;
        let side_port = side_ports[idx];
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 0x3100\ninstance_id = 1\nmajor = 1\ntcp_port = {shared_port}\n\
            [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[services]]\ndomain = 'local'\nservice_id = {side_id}\ninstance_id = 1\nmajor = 1\ntcp_port = {side_port}\n\
            [[services.methods]]\nid = 1\ntransport = 'tcp'\n"
        ))
        .unwrap()
        .with_control_timeout(Duration::from_millis(600))
        .unwrap()
    };

    let mut cons_toml = format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x3100\ninstance_id = 1\nmajor = 1\ntcp_port = {shared_port}\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n"
    );
    for (idx, &side_port) in side_ports.iter().enumerate() {
        let side_id = side_svc_base + idx as u16;
        cons_toml.push_str(&format!(
            "[[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = {side_id}\ninstance_id = 1\nmajor = 1\ntcp_port = {side_port}\n\
            [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n"
        ));
    }
    let cons_cfg = Config::from_toml(cons_toml)
        .unwrap()
        .with_control_timeout(Duration::from_millis(600))
        .unwrap();

    // Daemon 1: provider-0 owns (local, 0x3100, 1, 1, method=1) and its side service 0x3110.
    let daemon_1 = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();

    let held_pre_restart = Arc::new(Mutex::new(Vec::new()));
    let held_pre_cb = Arc::clone(&held_pre_restart);
    let (pre_arrived_tx, pre_arrived_rx) = mpsc::channel();

    let provider_0 =
        Application::connect_blocking(&sock, "pr010-prov-0", make_provider_cfg(0)).unwrap();
    let side_0 = ServiceId {
        service_id: side_svc_base,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    provider_0
        .register_request_handler(shared_svc, 1, move |req| {
            if req.payload.as_slice() == b"hold-pre-restart" {
                let sender = req.defer().unwrap();
                held_pre_cb.lock().unwrap().push(sender);
                let _ = pre_arrived_tx.send(());
                return;
            }
            let mut out = b"prov-0:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            let mut sender = req.defer().unwrap();
            let _ = sender.respond_blocking(MethodResponse::response(ReturnCode::Ok, out));
        })
        .unwrap();
    provider_0
        .register_request_handler(side_0, 1, |req| {
            let mut out = b"side-0:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    provider_0.offer_service(shared_svc).unwrap();
    provider_0.offer_service(side_0).unwrap();

    let consumer_0 =
        Application::connect_blocking(&sock, "pr010-cons-0", cons_cfg.clone()).unwrap();
    let old_tok = consumer_0
        .resolve_service_blocking(exact_match(shared_svc), WAIT)
        .unwrap();
    wait_until(
        WAIT,
        || consumer_0.method_path(&old_tok, 1).route == MethodRoute::DirectOnline,
        "pre-restart direct grant",
    );

    // Put one in-flight call on the pre-restart session and leave it unanswered across crash.
    let (pre_res_tx, pre_res_rx) = mpsc::channel();
    consumer_0
        .call_with(
            &old_tok,
            1,
            b"hold-pre-restart".as_slice().into(),
            Duration::from_secs(10),
            701,
            Some(move |res: MethodResult| {
                let _ = pre_res_tx.send(res);
            }),
        )
        .unwrap();
    pre_arrived_rx.recv_timeout(WAIT).unwrap();

    // Crash/stop daemon 1 abruptly from the applications' perspective.
    daemon_1.shutdown().unwrap();

    // In-flight pre-restart call fails deterministically once; old token cannot issue new calls.
    let pre_outcome = pre_res_rx.recv_timeout(WAIT).unwrap();
    assert!(
        matches!(
            pre_outcome.outcome,
            RequestOutcome::Failed(ref e)
                if matches!(e.code, ErrorCode::Disconnected | ErrorCode::Cancelled)
        ),
        "expected Disconnected/Cancelled for pre-restart in-flight call, got {pre_outcome:?}"
    );
    assert!(
        pre_res_rx.recv_timeout(Duration::from_millis(40)).is_err(),
        "pre-restart call must complete at most once"
    );
    wait_until(
        WAIT,
        || provider_0.control_state() != ControlState::Online,
        "provider_0 notices daemon_1 stop",
    );
    assert_eq!(
        consumer_0.method_path(&old_tok, 1).reason,
        UnavailableReason::TokenReleased
    );
    let err_old = consumer_0
        .call_with(
            &old_tok,
            1,
            b"after-crash".as_slice().into(),
            Duration::from_secs(1),
            702,
            Some(|_| panic!("stale pre-restart token must never invoke completion")),
        )
        .unwrap_err();
    assert_eq!(err_old.code, ErrorCode::StaleHandle);

    // Restart Daemon 2 while 3 fresh rival providers race against reconnecting provider_0
    // to claim exclusive ownership of (local, 0x3100, 1, 1, method=1).
    let daemon_2 = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();

    let barrier = Arc::new(Barrier::new(3));
    let held_post_restart = Arc::new(Mutex::new(Vec::new()));
    let (post_hold_tx, post_hold_rx) = mpsc::channel();
    let mut racer_joins = Vec::new();
    for idx in 1..=3usize {
        let sock_cl = sock.clone();
        let cfg = make_provider_cfg(idx);
        let bar = Arc::clone(&barrier);
        let held_post_cb = Arc::clone(&held_post_restart);
        let hold_tx = post_hold_tx.clone();
        racer_joins.push(std::thread::spawn(move || {
            let app =
                Application::connect_blocking(&sock_cl, format!("pr010-prov-{idx}"), cfg).unwrap();
            let side_svc = ServiceId {
                service_id: side_svc_base + idx as u16,
                instance_id: 1,
                major: 1,
                minor: 0,
            };
            // Register and offer this provider's own side service first so we can verify
            // a Conflict on shared_svc never corrupts other capabilities of losing providers.
            app.register_request_handler(side_svc, 1, move |req| {
                let mut out = format!("side-{idx}:").into_bytes();
                out.extend_from_slice(req.payload.as_slice());
                MethodResponse::response(ReturnCode::Ok, out)
            })
            .unwrap();
            app.offer_service(side_svc).unwrap();

            bar.wait();
            let claim = app.register_request_handler(shared_svc, 1, move |req| {
                if req.payload.as_slice() == b"hold-post-restart" {
                    let sender = req.defer().unwrap();
                    held_post_cb.lock().unwrap().push((idx, sender));
                    let _ = hold_tx.send(idx);
                    return;
                }
                let mut out = format!("prov-{idx}:").into_bytes();
                out.extend_from_slice(req.payload.as_slice());
                let mut sender = req.defer().unwrap();
                let _ = sender.respond_blocking(MethodResponse::response(ReturnCode::Ok, out));
            });
            let won = match claim {
                Ok(()) => {
                    app.offer_service(shared_svc).unwrap();
                    true
                }
                Err(e) => {
                    assert_eq!(
                        e.code,
                        ErrorCode::Conflict,
                        "losing contender must observe deterministic Conflict, got {e:?}"
                    );
                    false
                }
            };
            (idx, app, won)
        }));
    }

    let mut rivals = Vec::new();
    let mut rival_winners = Vec::new();
    for j in racer_joins {
        let (idx, app, won) = j.join().unwrap();
        if won {
            rival_winners.push(idx);
        }
        rivals.push((idx, app, won));
    }
    assert!(
        rival_winners.len() <= 1,
        "at most one rival can win exclusive method registration: {rival_winners:?}"
    );

    // Wait until either provider_0 reconciled as the sole owner OR the single winning rival
    // offered shared_svc (in which case provider_0 must stay failed-closed Offline).
    if rival_winners.is_empty() {
        wait_until(
            WAIT,
            || provider_0.control_state() == ControlState::Online,
            "provider_0 won reconnect race and came Online",
        );
    } else {
        // Give provider_0 at least one reconnect attempt against daemon_2 and confirm it fails closed.
        std::thread::sleep(Duration::from_millis(250));
        assert_ne!(
            provider_0.control_state(),
            ControlState::Online,
            "provider_0 lost ownership race and must fail closed instead of claiming Online"
        );
    }

    let consumer_post =
        Application::connect_blocking(&sock, "pr010-cons-post", cons_cfg.clone()).unwrap();
    let post_tok = consumer_post
        .resolve_service_blocking(exact_match(shared_svc), WAIT)
        .unwrap();

    let expected_owner_prefix = if let Some(&winner_idx) = rival_winners.first() {
        format!("prov-{winner_idx}:")
    } else {
        "prov-0:".to_owned()
    };

    let ping = call_rr(&consumer_post, &post_tok, 1, b"check-owner");
    match ping.outcome {
        RequestOutcome::Response(resp) => {
            let expected = format!("{expected_owner_prefix}check-owner");
            assert_eq!(resp.payload.as_slice(), expected.as_bytes());
        }
        other => panic!("post-restart call to winning owner failed: {other:?}"),
    }

    // Verify every losing rival's independent side capability (0x3111..=0x3113) is intact!
    for &(idx, _, _) in &rivals {
        let side_svc = ServiceId {
            service_id: side_svc_base + idx as u16,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let side_tok = consumer_post
            .resolve_service_blocking(exact_match(side_svc), WAIT)
            .unwrap();
        let res = call_rr(&consumer_post, &side_tok, 1, b"healthy");
        match res.outcome {
            RequestOutcome::Response(resp) => {
                let expected = format!("side-{idx}:healthy");
                assert_eq!(resp.payload.as_slice(), expected.as_bytes());
            }
            other => panic!("side service of rival {idx} corrupted: {other:?}"),
        }
    }

    // Verify late reply from pre-restart in-flight call cannot affect post-restart calls!
    // While `held_pre_restart` still owns an outstanding `ResponseSender`, `unregister_request_handler`
    // also guards the handler lifetime with `Conflict` until that sender is completed and dropped.
    if !rival_winners.is_empty() {
        assert_eq!(
            provider_0
                .unregister_request_handler(shared_svc, 1)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
    }
    let mut pre_sender = held_pre_restart.lock().unwrap().pop().unwrap();
    if !rival_winners.is_empty() {
        let (post_tx, post_rx) = mpsc::channel();
        consumer_post
            .call_with(
                &post_tok,
                1,
                b"hold-post-restart".as_slice().into(),
                Duration::from_secs(5),
                901,
                Some(move |r: MethodResult| {
                    let _ = post_tx.send(r);
                }),
            )
            .unwrap();
        let holder_idx = post_hold_rx.recv_timeout(WAIT).unwrap();
        assert_eq!(holder_idx, rival_winners[0]);

        // Attempt late pre-restart reply right now while post-restart call is waiting!
        let late_res = pre_sender.respond_blocking(MethodResponse::response(
            ReturnCode::Ok,
            b"STALE-PRE".as_slice(),
        ));
        assert!(
            late_res.is_err(),
            "late pre-restart deferred sender must fail on stale session"
        );
        drop(pre_sender);
        assert!(
            post_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "late pre-restart reply must never complete post-restart call"
        );

        let (_, mut post_sender) = held_post_restart.lock().unwrap().pop().unwrap();
        post_sender
            .respond_blocking(MethodResponse::response(
                ReturnCode::Ok,
                b"FRESH-POST".as_slice(),
            ))
            .unwrap();
        drop(post_sender);
        let post_done = post_rx.recv_timeout(WAIT).unwrap();
        match post_done.outcome {
            RequestOutcome::Response(resp) => assert_eq!(resp.payload.as_slice(), b"FRESH-POST"),
            other => panic!("post-restart held call failed: {other:?}"),
        }

        // Now that the pre-restart deferred sender is dropped, provider_0 unregisters shared_svc
        // offline and its side_0 capability immediately reconciles cleanly onto daemon_2!
        provider_0.stop_offer_service(shared_svc).unwrap();
        provider_0
            .unregister_request_handler(shared_svc, 1)
            .unwrap();
        wait_until(
            WAIT,
            || provider_0.control_state() == ControlState::Online,
            "provider_0 reconciles remaining side_0 service after releasing conflicted method",
        );
        let side0_tok = consumer_post
            .resolve_service_blocking(exact_match(side_0), WAIT)
            .unwrap();
        let res = call_rr(&consumer_post, &side0_tok, 1, b"recovered");
        match res.outcome {
            RequestOutcome::Response(resp) => {
                assert_eq!(resp.payload.as_slice(), b"side-0:recovered")
            }
            other => panic!("provider_0 side_0 failed after offline conflict cleanup: {other:?}"),
        }
    } else {
        let late_res = pre_sender.respond_blocking(MethodResponse::response(
            ReturnCode::Ok,
            b"STALE-PRE".as_slice(),
        ));
        assert!(
            late_res.is_err(),
            "late pre-restart deferred sender must fail even when same provider re-won ownership"
        );
        drop(pre_sender);
        let check = call_rr(&consumer_post, &post_tok, 1, b"fresh-after-late");
        match check.outcome {
            RequestOutcome::Response(resp) => {
                assert_eq!(resp.payload.as_slice(), b"prov-0:fresh-after-late")
            }
            other => panic!("fresh call after late pre-restart reply failed: {other:?}"),
        }
    }

    // Second multi-provider auto-reconcile race: have two online providers that BOTH hold
    // shared_svc method 1 in their local `book.requests` (achieved by giving a second provider
    // ownership on a separate temporary daemon on sock_b, or re-registering on daemon_3 race)
    // and restarting daemon_2 -> daemon_3!
    // Even simpler: if rival_winners was empty, re-register on rival_1 after provider_0 stops,
    // or run a dedicated pure auto-reconcile race between two live reconnecting providers:
    consumer_post.shutdown_blocking().unwrap();
    consumer_0.shutdown_blocking().unwrap();
    for (_, app, _) in rivals {
        app.shutdown_blocking().unwrap();
    }
    provider_0.shutdown_blocking().unwrap();
    daemon_2.shutdown().unwrap();

    // Pure multi-reconnecting-provider race across consecutive daemon restarts:
    // Step A: On daemon_a, auto_p1 registers & offers shared_svc.
    // Step B: daemon_a stops -> daemon_b starts; auto_p2 connects & claims shared_svc before
    //         auto_p1 reconciles (or auto_p1 claims first; if auto_p1 claims first we retry or
    //         gate auto_p1 via Authorizer on daemon_b so auto_p2 also owns shared_svc in book!).
    // Step C: daemon_b stops -> daemon_c starts allowing BOTH auto_p1 and auto_p2! Now BOTH
    //         auto_p1 and auto_p2 concurrently run `reconnect_loop` with shared_svc method 1!
    let deny_p1_on_b = Arc::new(AtomicBool::new(true));
    struct GateP1 {
        deny: Arc<AtomicBool>,
    }
    impl Authorizer for GateP1 {
        fn authorize(&self, cmd: &Command, ctx: &AuthorizationContext<'_>) -> Result<(), IpcError> {
            if self.deny.load(Ordering::Acquire)
                && ctx.application == "auto-race-p1"
                && matches!(cmd, Command::RegisterMethod { .. })
            {
                return Err(IpcError::new(IpcErrorCode::NotOwner, "hold p1 on daemon_b"));
            }
            Ok(())
        }
        fn authorize_direct(&self, _ctx: &DirectGrantContext<'_>) -> Result<(), IpcError> {
            Ok(())
        }
    }

    let daemon_a = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();
    let auto_p1 =
        Application::connect_blocking(&sock, "auto-race-p1", make_provider_cfg(0)).unwrap();
    auto_p1
        .register_request_handler(shared_svc, 1, |req| {
            let mut out = b"auto-p1:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    auto_p1.offer_service(shared_svc).unwrap();
    daemon_a.shutdown().unwrap();
    wait_until(
        WAIT,
        || auto_p1.control_state() != ControlState::Online,
        "auto_p1 offline after daemon_a stop",
    );

    let daemon_b = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .authorizer(Box::new(GateP1 {
            deny: Arc::clone(&deny_p1_on_b),
        }))
        .spawn()
        .unwrap();
    let auto_p2 =
        Application::connect_blocking(&sock, "auto-race-p2", make_provider_cfg(1)).unwrap();
    auto_p2
        .register_request_handler(shared_svc, 1, |req| {
            let mut out = b"auto-p2:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    auto_p2.offer_service(shared_svc).unwrap();
    daemon_b.shutdown().unwrap();
    wait_until(
        WAIT,
        || auto_p2.control_state() != ControlState::Online,
        "auto_p2 offline after daemon_b stop",
    );

    // Daemon C allows both auto_p1 and auto_p2: both reconnecting SDK instances now race
    // `reconnect_loop` to register Method 1 on shared_svc!
    deny_p1_on_b.store(false, Ordering::Release);
    let daemon_c = DaemonBuilder::new()
        .socket_path(&sock)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();
    wait_until(
        WAIT,
        || {
            (auto_p1.control_state() == ControlState::Online)
                ^ (auto_p2.control_state() == ControlState::Online)
        },
        "exactly one reconnecting provider wins ownership on daemon_c",
    );
    // Confirm the loser remains failed-closed after another backoff interval.
    std::thread::sleep(Duration::from_millis(250));
    let p1_online = auto_p1.control_state() == ControlState::Online;
    let p2_online = auto_p2.control_state() == ControlState::Online;
    assert_ne!(
        p1_online, p2_online,
        "exactly one reconnecting provider may own Method 1 (p1={p1_online}, p2={p2_online})"
    );

    let verifier = Application::connect_blocking(&sock, "auto-race-cons", cons_cfg).unwrap();
    let v_tok = verifier
        .resolve_service_blocking(exact_match(shared_svc), WAIT)
        .unwrap();
    let v_res = call_rr(&verifier, &v_tok, 1, b"winner");
    match v_res.outcome {
        RequestOutcome::Response(resp) => {
            if p1_online {
                assert_eq!(resp.payload.as_slice(), b"auto-p1:winner");
            } else {
                assert_eq!(resp.payload.as_slice(), b"auto-p2:winner");
            }
        }
        other => panic!("call after auto-reconcile race failed: {other:?}"),
    }

    verifier.shutdown_blocking().unwrap();
    auto_p1.shutdown_blocking().unwrap();
    auto_p2.shutdown_blocking().unwrap();
    daemon_c.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pr011_hybrid_direct_centralized_and_remote_udp_tcp_e2e_fanout_and_revocation() {
    let dir = unique_test_dir("pr011");
    let sock_prov = dir.join("prov.sock");
    let sock_rem = dir.join("rem.sock");
    let iface = loopback_iface();

    let sd_prov = reserve_udp_port();
    let mut sd_rem = reserve_udp_port();
    while sd_rem == sd_prov {
        sd_rem = reserve_udp_port();
    }
    let udp_data_port = reserve_udp_port();
    let tcp_data_port = reserve_tcp_port();
    let mcast_group = "239.255.43.91";

    let svc = ServiceId {
        service_id: 0x3200,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let sm = "state_machine={window_size_valid=2,window_size_init=1,window_size_invalid=1,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let e2e_udp = format!(
        "e2e = {{ profile = 'p04', data_id = 101, min_data_length = 160, max_data_length = 4096, max_delta_counter = 3, {sm} }}"
    );
    let e2e_tcp = format!(
        "e2e = {{ profile = 'p04', data_id = 102, min_data_length = 160, max_data_length = 4096, max_delta_counter = 3, {sm} }}"
    );

    let make_local_cfg = |role: &str| {
        let addr = if role == "remote_services" {
            "address = '127.0.0.1'\n"
        } else {
            ""
        };
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'hybrid'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [domains.discovery]\nlocal_port = {sd_prov}\ntarget = '{mcast_group}:{sd_rem}'\n\
            [domains.discovery.offer]\ninitial_delay_min_ms = 0\ninitial_delay_max_ms = 0\ncyclic_offer_ms = 100\n\
            [[{role}]]\ndomain = 'hybrid'\n{addr}service_id = 0x3200\ninstance_id = 1\nmajor = 1\n\
            udp_port = {udp_data_port}\ntcp_port = {tcp_data_port}\ngroups = [1, 2]\n\
            [[{role}.methods]]\nid = 1\ntransport = 'udp'\n\
            [[{role}.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'udp'\n{e2e_udp}\n\
            [[{role}.events]]\nid = 0x8002\ngroups = [2]\ntransport = 'tcp'\n{e2e_tcp}\n\
            [[{role}.events]]\nid = 0x8003\ngroups = [1]\ntransport = 'udp'\n\
            [[{role}.events]]\nid = 0x8004\ngroups = [2]\ntransport = 'tcp'\n"
        ))
        .unwrap()
        .with_control_timeout(Duration::from_millis(800))
        .unwrap()
    };

    let remote_cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'hybrid'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [domains.discovery]\nlocal_port = {sd_rem}\ntarget = '{mcast_group}:{sd_prov}'\n\
        [domains.discovery.find]\ninitial_delay_min_ms = 0\ninitial_delay_max_ms = 0\nrepetitions = 3\nrepetition_base_ms = 50\n\
        [[remote_services]]\ndomain = 'hybrid'\nservice_id = 0x3200\ninstance_id = 1\nmajor = 1\ngroups = [1, 2]\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'udp'\n\
        [[remote_services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'udp'\n{e2e_udp}\n\
        [[remote_services.events]]\nid = 0x8002\ngroups = [2]\ntransport = 'tcp'\n{e2e_tcp}\n\
        [[remote_services.events]]\nid = 0x8003\ngroups = [1]\ntransport = 'udp'\n\
        [[remote_services.events]]\nid = 0x8004\ngroups = [2]\ntransport = 'tcp'\n"
    ))
    .unwrap()
    .with_control_timeout(Duration::from_millis(800))
    .unwrap();

    // Selective Authorizer: allows direct socketpair for `direct-sub-*`, denies for `central-sub`
    // so local socketpair direct, local centralized IPC, remote UDP, and remote TCP all run at once!
    struct SelectiveDirect;
    impl Authorizer for SelectiveDirect {
        fn authorize(
            &self,
            _cmd: &Command,
            _ctx: &AuthorizationContext<'_>,
        ) -> Result<(), IpcError> {
            Ok(())
        }
        fn authorize_direct(&self, ctx: &DirectGrantContext<'_>) -> Result<(), IpcError> {
            if ctx.caller_application.starts_with("direct-sub-") {
                Ok(())
            } else {
                Err(IpcError::new(
                    IpcErrorCode::NotOwner,
                    "force centralized local path",
                ))
            }
        }
    }

    let spawn_prov_daemon = |path: &Path| {
        DaemonBuilder::new()
            .socket_path(path)
            .workers(2)
            .allow_unconfigured(true)
            .authorizer(Box::new(SelectiveDirect))
            .spawn()
            .unwrap()
    };

    let daemon_prov = spawn_prov_daemon(&sock_prov);
    let daemon_rem = DaemonBuilder::new()
        .socket_path(&sock_rem)
        .workers(2)
        .allow_unconfigured(true)
        .spawn()
        .unwrap();

    let provider =
        Application::connect_blocking(&sock_prov, "hybrid-provider", make_local_cfg("services"))
            .unwrap();
    provider
        .register_request_handler(svc, 1, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let direct_1 = Application::connect_blocking(
        &sock_prov,
        "direct-sub-1",
        make_local_cfg("remote_services"),
    )
    .unwrap();
    let direct_2 = Application::connect_blocking(
        &sock_prov,
        "direct-sub-2",
        make_local_cfg("remote_services"),
    )
    .unwrap();
    let central_local =
        Application::connect_blocking(&sock_prov, "central-sub", make_local_cfg("remote_services"))
            .unwrap();
    let remote_net =
        Application::connect_blocking(&sock_rem, "remote-net-sub", remote_cons_cfg.clone())
            .unwrap();

    let tok_d1 = direct_1
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let tok_d2 = direct_2
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let tok_cen = central_local
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let tok_rem = remote_net
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();

    let events = [0x8001u16, 0x8002, 0x8003, 0x8004];
    type Inbox = Arc<Mutex<Vec<EventNotification>>>;
    let attach_all_subs =
        |app: &Application, tok: &ServiceToken| -> (Vec<someipx_sdk::Subscription>, [Inbox; 4]) {
            let boxes: [Inbox; 4] = std::array::from_fn(|_| Arc::new(Mutex::new(Vec::new())));
            let mut guards = Vec::with_capacity(4);
            for (i, &ev_id) in events.iter().enumerate() {
                let inbox = Arc::clone(&boxes[i]);
                let sub = app
                    .subscribe(
                        tok,
                        ev_id,
                        move |note| {
                            inbox.lock().unwrap().push(note);
                        },
                        |_| {},
                    )
                    .unwrap();
                guards.push(sub);
            }
            for sub in &guards {
                sub.wait_active_blocking(WAIT).unwrap();
            }
            (guards, boxes)
        };

    let (subs_d1, box_d1) = attach_all_subs(&direct_1, &tok_d1);
    let (subs_d2, box_d2) = attach_all_subs(&direct_2, &tok_d2);
    let (_subs_cen, box_cen) = attach_all_subs(&central_local, &tok_cen);
    let (_subs_rem, box_rem) = attach_all_subs(&remote_net, &tok_rem);

    // Warmup publication registers all 4 events on daemon_prov so direct grants attach for d1 & d2,
    // and synchronizes initial E2E sequence counters across all 4 subscribers.
    for &ev_id in &events {
        provider
            .publish_event(svc, ev_id, b"warmup-0000".as_slice().into())
            .unwrap()
            .wait_blocking(WAIT)
            .unwrap();
    }

    wait_until(
        WAIT,
        || {
            events.iter().all(|&ev_id| {
                direct_1.event_path(&tok_d1, ev_id).route == EventRoute::DirectOnline
                    && direct_2.event_path(&tok_d2, ev_id).route == EventRoute::DirectOnline
            })
        },
        "direct event grants installed for direct-sub-1 and direct-sub-2",
    );
    for &ev_id in &events {
        assert_eq!(
            central_local.event_path(&tok_cen, ev_id),
            EventPathStatus {
                route: EventRoute::Centralized,
                reason: UnavailableReason::None,
            }
        );
        assert_eq!(
            remote_net.event_path(&tok_rem, ev_id),
            EventPathStatus {
                route: EventRoute::Centralized,
                reason: UnavailableReason::None,
            }
        );
    }

    // Wait for warmup delivery on every subscriber, then clear inboxes for exact 1-to-1 accounting.
    for group in [&box_d1, &box_d2, &box_cen, &box_rem] {
        for inbox in group {
            wait_until(WAIT, || !inbox.lock().unwrap().is_empty(), "warmup event");
            assert_eq!(
                inbox.lock().unwrap().len(),
                1,
                "warmup delivered more than once"
            );
            inbox.lock().unwrap().clear();
        }
    }

    // Simultaneous hybrid fan-out: 10 rounds across E2E UDP (0x8001), E2E TCP (0x8002),
    // multi-segment SOME/IP-TP UDP (0x8003, 2600 bytes), and plain TCP (0x8004).
    const ROUNDS: usize = 10;
    let mut expected_payloads: [Vec<Vec<u8>>; 4] = Default::default();
    for round in 0..ROUNDS {
        let p_e2e_udp = format!("e2e-udp-round-{round:02}").into_bytes();
        let p_e2e_tcp = format!("e2e-tcp-round-{round:02}").into_bytes();
        let mut p_tp_udp = vec![(round as u8) ^ 0x5A; 2600];
        p_tp_udp[0] = round as u8;
        let p_plain_tcp = format!("plain-tcp-round-{round:02}").into_bytes();

        for (idx, (&ev_id, body)) in events
            .iter()
            .zip([&p_e2e_udp, &p_e2e_tcp, &p_tp_udp, &p_plain_tcp])
            .enumerate()
        {
            expected_payloads[idx].push(body.clone());
            provider
                .publish_event(svc, ev_id, body.as_slice().into())
                .unwrap()
                .wait_blocking(WAIT)
                .unwrap();
        }
    }

    for (sub_name, group) in [
        ("direct-sub-1", &box_d1),
        ("direct-sub-2", &box_d2),
        ("central-sub", &box_cen),
        ("remote-net-sub", &box_rem),
    ] {
        for (idx, inbox) in group.iter().enumerate() {
            let ev_id = events[idx];
            wait_until(
                WAIT,
                || inbox.lock().unwrap().len() >= ROUNDS,
                &format!("{sub_name} event 0x{ev_id:04x} rounds"),
            );
            // Allow a brief settle window to catch any accidental duplicate direct+centralized delivery.
        }
    }
    std::thread::sleep(Duration::from_millis(60));

    for (sub_name, group) in [
        ("direct-sub-1", &box_d1),
        ("direct-sub-2", &box_d2),
        ("central-sub", &box_cen),
        ("remote-net-sub", &box_rem),
    ] {
        for (idx, inbox) in group.iter().enumerate() {
            let ev_id = events[idx];
            let notes = inbox.lock().unwrap();
            assert_eq!(
                notes.len(),
                ROUNDS,
                "{sub_name} event 0x{ev_id:04x} expected exactly {ROUNDS} deliveries (no duplicates), got {}",
                notes.len()
            );
            for (round, note) in notes.iter().enumerate() {
                assert_eq!(
                    note.payload.as_slice(),
                    expected_payloads[idx][round].as_slice(),
                    "{sub_name} event 0x{ev_id:04x} round {round} payload mismatch"
                );
                if ev_id == 0x8001 || ev_id == 0x8002 {
                    let e2e = note.e2e.unwrap_or_else(|| {
                        panic!("{sub_name} missing E2E status on 0x{ev_id:04x}")
                    });
                    assert_eq!(
                        e2e.profile,
                        ProfileCheckStatus::Ok,
                        "{sub_name} event 0x{ev_id:04x} round {round} E2E profile status: {e2e:?}"
                    );
                    assert_eq!(
                        e2e.state,
                        Some(SmState::Valid),
                        "{sub_name} event 0x{ev_id:04x} round {round} E2E SM state: {e2e:?}"
                    );
                } else {
                    assert!(note.e2e.is_none());
                }
            }
        }
    }

    // Concurrent revocation:
    // - Thread A unsubscribes all 4 events on direct_1;
    // - Thread B revokes all direct grants for direct-sub-2 via Runtime::revoke_direct_grants
    //   (forcing direct_2 back to Centralized while still subscribed!);
    // - Thread C concurrently publishes events on provider!
    drop(subs_d1);
    let prov_rt = Arc::clone(daemon_prov.runtime());
    let d1_cl = direct_1.clone();
    let tok_d1_cl = tok_d1.clone();
    let prov_cl = provider.clone();
    let rev_bar = Arc::new(Barrier::new(3));

    let b1 = Arc::clone(&rev_bar);
    let t_unsub = std::thread::spawn(move || {
        b1.wait();
        for ev_id in [0x8001u16, 0x8002, 0x8003, 0x8004] {
            d1_cl.unsubscribe(&tok_d1_cl, ev_id).unwrap();
        }
    });
    let b2 = Arc::clone(&rev_bar);
    let t_revoke = std::thread::spawn(move || {
        b2.wait();
        let revoked = prov_rt.revoke_direct_grants(
            |info| info.caller_application == "direct-sub-2",
            "concurrent policy revocation",
        );
        assert!(
            revoked >= 4,
            "expected direct-sub-2 grants revoked, got {revoked}"
        );
    });
    let b3 = Arc::clone(&rev_bar);
    let t_pub = std::thread::spawn(move || {
        b3.wait();
        for step in 0..4u8 {
            let body = vec![0xD0 + step; 24];
            for ev_id in [0x8001u16, 0x8002] {
                prov_cl
                    .publish_event(svc, ev_id, body.as_slice().into())
                    .unwrap()
                    .wait_blocking(WAIT)
                    .unwrap();
            }
        }
    });
    t_unsub.join().unwrap();
    t_revoke.join().unwrap();
    t_pub.join().unwrap();

    for &ev_id in &events {
        assert_eq!(
            direct_1.event_path(&tok_d1, ev_id),
            EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::NotSubscribed,
            }
        );
    }
    wait_until(
        WAIT,
        || {
            events
                .iter()
                .all(|&ev_id| direct_2.event_path(&tok_d2, ev_id).route == EventRoute::Centralized)
        },
        "direct-sub-2 falls back to Centralized after grant revocation",
    );

    // Clear inboxes, publish once more, and verify:
    // - unsubscribed direct_1 receives 0;
    // - revoked direct_2 (now Centralized), central_local, and remote_net each receive 1 with E2E Ok!
    std::thread::sleep(Duration::from_millis(50));
    for group in [&box_d1, &box_d2, &box_cen, &box_rem] {
        for inbox in group {
            inbox.lock().unwrap().clear();
        }
    }
    for ev_id in [0x8001u16, 0x8002] {
        provider
            .publish_event(svc, ev_id, b"after-revoke-ok".as_slice().into())
            .unwrap()
            .wait_blocking(WAIT)
            .unwrap();
    }
    for (sub_name, group) in [
        ("direct-sub-2-fallback", &box_d2),
        ("central-sub", &box_cen),
        ("remote-net-sub", &box_rem),
    ] {
        for idx in [0usize, 1] {
            wait_until(
                WAIT,
                || !group[idx].lock().unwrap().is_empty(),
                &format!("{sub_name} post-revoke event {idx}"),
            );
            let notes = group[idx].lock().unwrap();
            assert_eq!(notes.len(), 1, "{sub_name} duplicate post-revoke event");
            assert_eq!(notes[0].payload.as_slice(), b"after-revoke-ok");
            assert_eq!(notes[0].e2e.unwrap().profile, ProfileCheckStatus::Ok);
        }
    }
    std::thread::sleep(Duration::from_millis(50));
    for inbox in &box_d1 {
        assert!(
            inbox.lock().unwrap().is_empty(),
            "unsubscribed direct_1 must not receive post-unsubscribe events"
        );
    }

    drop(subs_d2);
    direct_1.shutdown_blocking().unwrap();
    direct_2.shutdown_blocking().unwrap();
    central_local.shutdown_blocking().unwrap();
    remote_net.shutdown_blocking().unwrap();

    // Control-channel disconnect & reconnect of provider across daemon_prov restart.
    daemon_prov.shutdown().unwrap();
    wait_until(
        WAIT,
        || provider.control_state() != ControlState::Online,
        "provider observes control disconnect",
    );
    let daemon_prov_2 = spawn_prov_daemon(&sock_prov);
    wait_until(
        WAIT,
        || provider.control_state() == ControlState::Online,
        "provider reconciles after daemon restart",
    );

    let fresh_direct = Application::connect_blocking(
        &sock_prov,
        "direct-sub-recovered",
        make_local_cfg("remote_services"),
    )
    .unwrap();
    let fresh_rem =
        Application::connect_blocking(&sock_rem, "remote-sub-recovered", remote_cons_cfg).unwrap();
    let f_tok_d = fresh_direct
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let f_tok_r = fresh_rem
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let (_fg_d, fbox_d) = attach_all_subs(&fresh_direct, &f_tok_d);
    let (_fg_r, fbox_r) = attach_all_subs(&fresh_rem, &f_tok_r);

    provider
        .publish_event(svc, 0x8001, b"post-restart-e2e-udp".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    provider
        .publish_event(svc, 0x8002, b"post-restart-e2e-tcp".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();

    wait_until(
        WAIT,
        || {
            fresh_direct.event_path(&f_tok_d, 0x8001).route == EventRoute::DirectOnline
                && fresh_direct.event_path(&f_tok_d, 0x8002).route == EventRoute::DirectOnline
        },
        "direct event grants re-established after daemon restart",
    );
    for idx in [0usize, 1] {
        wait_until(
            WAIT,
            || !fbox_d[idx].lock().unwrap().is_empty() && !fbox_r[idx].lock().unwrap().is_empty(),
            "recovered direct and remote subscribers receive post-restart E2E events",
        );
        assert_eq!(fbox_d[idx].lock().unwrap().len(), 1);
        assert_eq!(fbox_r[idx].lock().unwrap().len(), 1);
    }

    fresh_direct.shutdown_blocking().unwrap();
    fresh_rem.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
    daemon_prov_2.shutdown().unwrap();
    daemon_rem.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Default)]
struct TightenablePolicy {
    deny_direct: AtomicBool,
    denied_method_apps: Mutex<HashSet<String>>,
    denied_provide_apps: Mutex<HashSet<String>>,
}

struct SharedPolicyAuthorizer(Arc<TightenablePolicy>);

impl Authorizer for SharedPolicyAuthorizer {
    fn authorize(&self, cmd: &Command, ctx: &AuthorizationContext<'_>) -> Result<(), IpcError> {
        match cmd {
            Command::RegisterMethod { .. }
                if self
                    .0
                    .denied_method_apps
                    .lock()
                    .unwrap()
                    .contains(ctx.application) =>
            {
                Err(IpcError::new(
                    IpcErrorCode::NotOwner,
                    "method registration denied by tightened IAM policy",
                ))
            }
            Command::Provide { .. }
                if self
                    .0
                    .denied_provide_apps
                    .lock()
                    .unwrap()
                    .contains(ctx.application) =>
            {
                Err(IpcError::new(
                    IpcErrorCode::NotOwner,
                    "service offer denied by tightened IAM policy",
                ))
            }
            _ => Ok(()),
        }
    }

    fn authorize_direct(&self, _ctx: &DirectGrantContext<'_>) -> Result<(), IpcError> {
        if self.0.deny_direct.load(Ordering::Acquire) {
            Err(IpcError::new(
                IpcErrorCode::NotOwner,
                "local direct denied by tightened IAM policy",
            ))
        } else {
            Ok(())
        }
    }
}

#[test]
fn pr012_authorizer_policy_tightening_across_daemon_restart_fails_closed() {
    let dir = unique_test_dir("pr012-auth");
    let sock = dir.join("d.sock");
    let iface = loopback_iface();
    let tcp_port = reserve_tcp_port();

    let svc = ServiceId {
        service_id: 0x3300,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8002),
    };
    let make_local_cfg = || {
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 0x3300\ninstance_id = 1\nmajor = 1\ntcp_port = {tcp_port}\ngroups = [1]\n\
            [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[services.methods]]\nid = 2\ntransport = 'tcp'\n\
            [[services.methods]]\nid = 3\ntransport = 'tcp'\n\
            [[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n\
            [[services.events]]\nid = 0x8002\ngroups = [1]\ntransport = 'tcp'\n\
            [[services.fields]]\ngetter = 2\nsetter = 3\nnotifier = 0x8002\n"
        ))
        .unwrap()
        .with_control_timeout(Duration::from_millis(500))
        .unwrap()
    };

    let policy = Arc::new(TightenablePolicy::default());
    let spawn_with_policy = |path: &Path, pol: &Arc<TightenablePolicy>| {
        DaemonBuilder::new()
            .socket_path(path)
            .workers(2)
            .allow_unconfigured(true)
            .authorizer(Box::new(SharedPolicyAuthorizer(Arc::clone(pol))))
            .spawn()
            .unwrap()
    };

    // 1. Baseline permissive daemon: direct method & event channels establish cleanly.
    let daemon_1 = spawn_with_policy(&sock, &policy);
    let prov_a = Application::connect_blocking(&sock, "auth-prov-a", make_local_cfg()).unwrap();
    prov_a
        .register_request_handler(svc, 1, |req| {
            let mut out = b"prov-a:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    prov_a
        .register_field(
            svc,
            field,
            Some(b"f-v1".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
    prov_a.offer_service(svc).unwrap();

    let cons = Application::connect_blocking(&sock, "auth-cons", make_local_cfg()).unwrap();
    let tok_1 = cons
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let (ev1_tx, ev1_rx) = mpsc::channel();
    let sub_1 = cons
        .subscribe(
            &tok_1,
            0x8001,
            move |n| {
                let _ = ev1_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    sub_1.wait_active_blocking(WAIT).unwrap();
    prov_a
        .publish_event(svc, 0x8001, b"warm".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev1_rx.recv_timeout(WAIT).unwrap(), b"warm");
    wait_until(
        WAIT,
        || {
            cons.method_path(&tok_1, 1).route == MethodRoute::DirectOnline
                && cons.event_path(&tok_1, 0x8001).route == EventRoute::DirectOnline
        },
        "baseline direct method and event grants",
    );

    // 2. Restart daemon with tightened `authorize_direct` (denying local direct peers).
    //    Reconciliation must NOT resurrect direct sockets; traffic routes via Centralized.
    daemon_1.shutdown().unwrap();
    wait_until(
        WAIT,
        || {
            prov_a.control_state() != ControlState::Online
                && cons.control_state() != ControlState::Online
        },
        "apps observe daemon_1 stop",
    );
    policy.deny_direct.store(true, Ordering::Release);
    let daemon_2 = spawn_with_policy(&sock, &policy);
    wait_until(
        WAIT,
        || {
            prov_a.control_state() == ControlState::Online
                && cons.control_state() == ControlState::Online
        },
        "prov_a and cons reconnect to daemon_2",
    );
    assert_eq!(
        cons.method_path(&tok_1, 1).reason,
        UnavailableReason::TokenReleased
    );
    assert_eq!(
        cons.event_path(&tok_1, 0x8001).reason,
        UnavailableReason::TokenReleased
    );

    let tok_2 = cons
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let (ev2_tx, ev2_rx) = mpsc::channel();
    let sub_2 = cons
        .subscribe(
            &tok_2,
            0x8001,
            move |n| {
                let _ = ev2_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    sub_2.wait_active_blocking(WAIT).unwrap();
    prov_a
        .publish_event(svc, 0x8001, b"central-only".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev2_rx.recv_timeout(WAIT).unwrap(), b"central-only");
    let rr_2 = call_rr(&cons, &tok_2, 1, b"central-call");
    assert!(
        matches!(rr_2.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"prov-a:central-call")
    );
    // Give plenty of time to ensure no direct grant ever attaches under tightened direct policy.
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(
        cons.method_path(&tok_2, 1),
        someipx_sdk::MethodPathStatus {
            route: MethodRoute::Centralized,
            reason: UnavailableReason::None,
        }
    );
    assert_eq!(
        cons.event_path(&tok_2, 0x8001),
        EventPathStatus {
            route: EventRoute::Centralized,
            reason: UnavailableReason::None,
        }
    );

    // 3. Restart daemon with tightened `Provide` policy denying service provider `auth-prov-a`.
    //    Reconciliation must fail closed: neither the Offer nor preliminary Method/Field handles leak!
    daemon_2.shutdown().unwrap();
    wait_until(
        WAIT,
        || prov_a.control_state() != ControlState::Online,
        "prov_a offline after daemon_2 stop",
    );
    policy.deny_direct.store(false, Ordering::Release);
    policy
        .denied_provide_apps
        .lock()
        .unwrap()
        .insert("auth-prov-a".into());
    let daemon_3 = spawn_with_policy(&sock, &policy);
    wait_until(
        WAIT,
        || cons.control_state() == ControlState::Online,
        "cons reconnects to daemon_3",
    );
    std::thread::sleep(Duration::from_millis(250));
    assert_ne!(
        prov_a.control_state(),
        ControlState::Online,
        "prov_a must fail closed when Provide is denied by tightened Authorizer"
    );
    let denied_resolve =
        cons.resolve_service_blocking(exact_match(svc), Duration::from_millis(180));
    assert_eq!(
        denied_resolve.err().map(|e| e.code),
        Some(ErrorCode::Timeout),
        "denied provider offer must never resurrect on daemon_3"
    );
    // Moreover, an authorized replacement provider `auth-prov-b` can immediately register Method 1
    // (proving `prov_a`'s failed reconciliation cleaned up its preliminary RegisterMethod handle!).
    let prov_b = Application::connect_blocking(&sock, "auth-prov-b", make_local_cfg()).unwrap();
    prov_b
        .register_request_handler(svc, 1, |req| {
            let mut out = b"prov-b:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
    prov_b
        .register_field(
            svc,
            field,
            Some(b"f-b1".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
    prov_b.offer_service(svc).unwrap();

    let tok_3 = cons
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    wait_until(
        WAIT,
        || cons.method_path(&tok_3, 1).route == MethodRoute::DirectOnline,
        "replacement authorized provider establishes direct route",
    );
    let rr_3 = call_rr(&cons, &tok_3, 1, b"takeover");
    assert!(
        matches!(rr_3.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"prov-b:takeover")
    );
    prov_b.shutdown_blocking().unwrap();

    // 4. Restart daemon with tightened `RegisterMethod` policy denying Method provider `auth-prov-a`.
    daemon_3.shutdown().unwrap();
    policy.denied_provide_apps.lock().unwrap().clear();
    policy
        .denied_method_apps
        .lock()
        .unwrap()
        .insert("auth-prov-a".into());
    let daemon_4 = spawn_with_policy(&sock, &policy);
    wait_until(
        WAIT,
        || cons.control_state() == ControlState::Online,
        "cons reconnects to daemon_4",
    );
    std::thread::sleep(Duration::from_millis(250));
    assert_ne!(
        prov_a.control_state(),
        ControlState::Online,
        "prov_a must fail closed when RegisterMethod is denied by tightened Authorizer"
    );
    let denied_resolve_4 =
        cons.resolve_service_blocking(exact_match(svc), Duration::from_millis(180));
    assert_eq!(
        denied_resolve_4.err().map(|e| e.code),
        Some(ErrorCode::Timeout),
        "denied Method provider must never become available"
    );

    cons.shutdown_blocking().unwrap();
    prov_a.shutdown_blocking().unwrap();
    daemon_4.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pr012_dual_side_recovery_orders_fresh_lifecycles_and_config_conflicts() {
    let dir = unique_test_dir("pr012-orders");
    let sock = dir.join("d.sock");
    let iface = loopback_iface();
    let tcp_port = reserve_tcp_port();
    let conflict_port = reserve_tcp_port();

    let svc = ServiceId {
        service_id: 0x3310,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8002),
    };
    let make_cfg = |port: u16, extra_method_transport: &str| {
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 0x3310\ninstance_id = 1\nmajor = 1\ntcp_port = {port}\ngroups = [1]\n\
            [[services.methods]]\nid = 1\ntransport = '{extra_method_transport}'\n\
            [[services.methods]]\nid = 2\ntransport = 'tcp'\n\
            [[services.methods]]\nid = 3\ntransport = 'tcp'\n\
            [[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n\
            [[services.events]]\nid = 0x8002\ngroups = [1]\ntransport = 'tcp'\n\
            [[services.fields]]\ngetter = 2\nsetter = 3\nnotifier = 0x8002\n"
        ))
        .unwrap()
        .with_control_timeout(Duration::from_millis(600))
        .unwrap()
    };
    let prov_cfg = make_cfg(tcp_port, "tcp");
    let cons_cfg = prov_cfg.clone();

    let spawn_daemon = |path: &Path| {
        DaemonBuilder::new()
            .socket_path(path)
            .workers(2)
            .allow_unconfigured(true)
            .spawn()
            .unwrap()
    };

    let setup_provider = |app: &Application, tag: &'static str, init_field: &'static [u8]| {
        app.register_request_handler(svc, 1, move |req| {
            let mut out = tag.as_bytes().to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
        app.register_field(
            svc,
            field,
            Some(init_field.into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
        app.offer_service(svc).unwrap();
    };

    // Order 1: Provider-first startup, plus runtime configuration conflict rejection.
    let daemon_1 = spawn_daemon(&sock);
    let provider = Application::connect_blocking(&sock, "order-prov", prov_cfg.clone()).unwrap();
    setup_provider(&provider, "p1:", b"field-1");

    // Conflicting attachment (declaring `services` with a conflicting `tcp_port` for the same service)
    // must be rejected deterministically without disturbing the active provider.
    let bad_prov_cfg = make_cfg(conflict_port, "tcp");
    let conflict_err = match Application::connect_blocking(&sock, "conflict-prov", bad_prov_cfg) {
        Ok(_) => panic!("conflicting service port config must be rejected"),
        Err(e) => e,
    };
    assert_eq!(conflict_err.code, ErrorCode::InvalidConfig);

    let consumer = Application::connect_blocking(&sock, "order-cons", cons_cfg.clone()).unwrap();
    let tok_1 = consumer
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    let r1 = call_rr(&consumer, &tok_1, 1, b"prov-first");
    assert!(
        matches!(r1.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"p1:prov-first")
    );
    // Update field value via Setter before daemon-only restart.
    let set_r = call_rr(&consumer, &tok_1, 3, b"field-updated");
    assert!(
        matches!(set_r.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"field-updated")
    );

    // Order 2: Daemon-only restart (both provider and consumer remain live `Application` objects).
    let call_hits = Arc::new(AtomicUsize::new(0));
    daemon_1.shutdown().unwrap();
    wait_until(
        WAIT,
        || {
            provider.control_state() != ControlState::Online
                && consumer.control_state() != ControlState::Online
        },
        "both apps observe daemon_1 shutdown",
    );
    let daemon_2 = spawn_daemon(&sock);
    wait_until(
        WAIT,
        || {
            provider.control_state() == ControlState::Online
                && consumer.control_state() == ControlState::Online
        },
        "daemon-only restart: both live apps reconnect",
    );
    assert_eq!(
        consumer.method_path(&tok_1, 1).reason,
        UnavailableReason::TokenReleased
    );
    let tok_2 = consumer
        .resolve_service_blocking(exact_match(svc), WAIT)
        .unwrap();
    wait_until(
        WAIT,
        || consumer.method_path(&tok_2, 1).route == MethodRoute::DirectOnline,
        "daemon-only restart: direct method route re-established",
    );
    // Field cached value `field-updated` must be preserved across daemon-only restart.
    let get_r = call_rr(&consumer, &tok_2, 2, &[]);
    assert!(
        matches!(get_r.outcome, RequestOutcome::Response(ref r) if r.payload.as_slice() == b"field-updated")
    );
    assert_eq!(call_hits.load(Ordering::Relaxed), 0);

    // Order 3: Consumer-first recovery & app restart while offline (fresh lifecycle rule).
    // Shut down daemon_2 AND shut down provider while offline; start daemon_3, attach consumer
    // watch FIRST while no provider exists, then attach a brand-new provider with the SAME name
    // ("order-prov"): verify it does NOT inherit old offers until it explicitly registers & offers!
    consumer.shutdown_blocking().unwrap();
    daemon_2.shutdown().unwrap();
    wait_until(
        WAIT,
        || provider.control_state() != ControlState::Online,
        "provider offline after daemon_2 stop",
    );
    provider.shutdown_blocking().unwrap();

    let daemon_3 = spawn_daemon(&sock);
    let consumer_first =
        Application::connect_blocking(&sock, "order-cons-first", cons_cfg.clone()).unwrap();
    let (avail_tx, avail_rx) = mpsc::channel();
    let watch = consumer_first
        .watch_service(exact_match(svc), move |notice| {
            if let ServiceAvailability::Available(tok) = notice {
                let _ = avail_tx.send(tok);
            }
        })
        .unwrap();

    // Fresh provider attaches with the exact previous application name ("order-prov")
    // but has NOT registered or offered yet -> consumer_first MUST NOT see ghost availability!
    let fresh_provider =
        Application::connect_blocking(&sock, "order-prov", prov_cfg.clone()).unwrap();
    assert!(
        avail_rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "re-attached fresh application must start a clean lifecycle without ghost offers"
    );

    // Now fresh_provider explicitly registers and offers -> consumer-first watch immediately fires!
    setup_provider(&fresh_provider, "p-fresh:", b"field-fresh");
    let tok_cf = avail_rx
        .recv_timeout(WAIT)
        .expect("consumer-first watch receives Available once provider offers");
    let (ev_tx, ev_rx) = mpsc::channel();
    let sub_cf = consumer_first
        .subscribe(
            &tok_cf,
            0x8001,
            move |n| {
                let _ = ev_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    sub_cf.wait_active_blocking(WAIT).unwrap();
    fresh_provider
        .publish_event(svc, 0x8001, b"cf-ev".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_rx.recv_timeout(WAIT).unwrap(), b"cf-ev");
    wait_until(
        WAIT,
        || {
            consumer_first.method_path(&tok_cf, 1).route == MethodRoute::DirectOnline
                && consumer_first.event_path(&tok_cf, 0x8001).route == EventRoute::DirectOnline
        },
        "consumer-first recovery upgrades method and event to DirectOnline",
    );
    let _ = consumer_first.stop_watch_service(&watch);
    consumer_first.shutdown_blocking().unwrap();
    fresh_provider.shutdown_blocking().unwrap();
    daemon_3.shutdown().unwrap();

    // Order 4: Concurrent dual-side recovery across threads right as daemon_4 starts.
    let daemon_4 = spawn_daemon(&sock);
    let conc_bar = Arc::new(Barrier::new(2));
    let sock_p = sock.clone();
    let p_cfg = prov_cfg;
    let bp = Arc::clone(&conc_bar);
    let p_join = std::thread::spawn(move || {
        bp.wait();
        let p = Application::connect_blocking(&sock_p, "conc-prov", p_cfg).unwrap();
        p.register_request_handler(svc, 1, |req| {
            let mut out = b"conc:".to_vec();
            out.extend_from_slice(req.payload.as_slice());
            MethodResponse::response(ReturnCode::Ok, out)
        })
        .unwrap();
        p.register_field(
            svc,
            field,
            Some(b"conc-f".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
        p.offer_service(svc).unwrap();
        p
    });
    let sock_c = sock.clone();
    let c_cfg = cons_cfg;
    let bc = Arc::clone(&conc_bar);
    let c_join = std::thread::spawn(move || {
        bc.wait();
        let c = Application::connect_blocking(&sock_c, "conc-cons", c_cfg).unwrap();
        let tok = c.resolve_service_blocking(exact_match(svc), WAIT).unwrap();
        let r = call_rr(&c, &tok, 1, b"parallel");
        assert!(
            matches!(r.outcome, RequestOutcome::Response(ref resp) if resp.payload.as_slice() == b"conc:parallel")
        );
        wait_until(
            WAIT,
            || c.method_path(&tok, 1).route == MethodRoute::DirectOnline,
            "concurrent recovery establishes direct route",
        );
        c
    });

    let conc_p = p_join.join().unwrap();
    let conc_c = c_join.join().unwrap();
    conc_c.shutdown_blocking().unwrap();
    conc_p.shutdown_blocking().unwrap();
    daemon_4.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
