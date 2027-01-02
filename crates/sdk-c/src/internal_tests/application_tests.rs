#[test]
fn oversized_configuration_is_rejected_before_connecting_and_clears_output() {
    let config = format!(
        "schema_version=1\n[sdk]\ncontrol_timeout_ms=100\n#{}",
        "x".repeat(1024 * 1024)
    );
    let mut output = std::ptr::dangling_mut();
    let result = unsafe {
        sx_app_connect(
            b"/no-daemon".as_ptr(),
            10,
            b"bounded".as_ptr(),
            7,
            config.as_ptr(),
            config.len(),
            &mut output,
        )
    };
    assert_eq!(result, SX_INVALID_CONFIG);
    assert!(output.is_null());
}
#[test]
fn all_sdk_failures_map_into_the_single_public_space() {
    use someipx_sdk::ErrorCode::*;
    let codes = [
        InvalidConfig,
        Conflict,
        NotOwner,
        StaleHandle,
        AlreadyReleased,
        Unavailable,
        Timeout,
        Cancelled,
        Disconnected,
        ResourceExhausted,
        InvalidMessage,
        Unsupported,
        Transport,
        Internal,
    ];
    let mapped: HashSet<_> = codes
        .into_iter()
        .map(|code| status(Error::new(code, "test")))
        .collect();
    assert_eq!(mapped.len(), 14);
    assert!(mapped.iter().all(|code| (-16..=-2).contains(code)));
    assert!(!mapped.contains(&SX_CALLBACK_FORBIDDEN));
    assert_eq!(status(Error::new(Timeout, "")), SX_TIMEOUT);
    assert_eq!(ffi("test", || panic!("contained panic")), SX_INTERNAL);
}
#[test]
fn matcher_and_selector_reject_ambiguous_flags() {
    assert!(matches!(
        method_selector(32766).unwrap(),
        Method::Exact(32766)
    ));
    for reserved in [0, 32767, 32768, 65535] {
        assert_eq!(method_selector(reserved).unwrap_err(), SX_INVALID_ARGUMENT);
    }
    assert!(matches!(method_selector(65536).unwrap(), Method::Any));
    assert_eq!(method_selector(65537).unwrap_err(), SX_INVALID_ARGUMENT);
    for (instance_is_any, minor_match) in [(2, 1), (1, 3)] {
        let query = SxServiceMatch {
            service_id: 1,
            instance_id: 1,
            major: 1,
            instance_is_any,
            minor_match,
            minor: 0,
            domain: ptr::null(),
            domain_len: 0,
        };
        assert_eq!(unsafe { query.get() }.unwrap_err(), SX_INVALID_ARGUMENT);
    }
}
#[test]
fn ffi_output_and_response_validation_does_not_dereference_null_handles() {
    unsafe {
        let mut connected = 99;
        assert_eq!(
            sx_app_is_connected(ptr::null_mut(), &mut connected),
            SX_INVALID_ARGUMENT
        );
        assert_eq!(connected, 0);
        let mut ev_path = SxEventPathStatus {
            route: 99,
            reason: 99,
        };
        assert_eq!(
            sx_app_event_path(ptr::null_mut(), ptr::null_mut(), 32769, &mut ev_path),
            SX_INVALID_ARGUMENT
        );
        assert_eq!(
            ev_path,
            SxEventPathStatus {
                route: 3,
                reason: 1,
            }
        );
        assert_eq!(
            sx_app_event_path(ptr::null_mut(), ptr::null_mut(), 32769, ptr::null_mut()),
            SX_INVALID_ARGUMENT
        );
        let mut id = 99;
        assert_eq!(
            sx_app_call_with(
                ptr::null_mut(),
                ptr::null_mut(),
                1,
                ptr::null(),
                0,
                1,
                0,
                None,
                ptr::null_mut(),
                &mut id
            ),
            SX_INVALID_ARGUMENT
        );
        assert_eq!(id, 0);
        assert_eq!(
            sx_response_set(ptr::null_mut(), 1, 0, ptr::null(), 0),
            SX_CALLBACK_FORBIDDEN
        );
        let gate = Gate::default();
        let _callback = gate.enter().unwrap();
        assert_eq!(
            sx_response_set(ptr::null_mut(), 1, 256, ptr::null(), 0),
            SX_INVALID_ARGUMENT
        );
        assert_eq!(
            sx_response_set(ptr::null_mut(), 0, 0, ptr::null(), 0),
            SX_INVALID_ARGUMENT
        );
    }
}

use super::*;
use std::collections::HashSet;
#[test]
fn c_return_codes_preserve_every_byte() {
    for code in u8::MIN..=u8::MAX {
        assert_eq!(u8::from(ReturnCode::from(code)), code);
    }
    assert_eq!(ReturnCode::from(0), ReturnCode::Ok);
    assert_eq!(ReturnCode::from(1), ReturnCode::NotOk);
    assert_eq!(ReturnCode::from(0x0d), ReturnCode::E2e);
}
#[test]
fn lifecycle_gate_prevents_late_callbacks_and_waits_for_accepted_work() {
    let gate = Arc::new(Gate::default());
    let pending = gate.pending();
    let closing = gate.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        assert!(closing.close(Duration::from_secs(1)));
        done_tx.send(()).unwrap();
    });
    let callback = gate.enter().unwrap();
    assert_eq!(blocking(), Err(SX_CALLBACK_FORBIDDEN));
    drop(pending);
    assert!(done_rx.try_recv().is_err());
    drop(callback);
    done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    thread.join().unwrap();
    assert!(gate.enter().is_none());
    assert_eq!(blocking(), Ok(()));
}
#[test]
fn callback_drain_timeout_preserves_gate_for_retry() {
    let gate = Arc::new(Gate::default());
    let pending = gate.pending();
    assert!(!gate.close(Duration::from_millis(1)));
    assert!(!gate.is_closed());
    drop(pending);
    assert!(gate.close(Duration::from_millis(1)));
    assert!(gate.is_closed());
    assert!(gate.enter().is_none());
}
#[test]
fn dropping_unrun_completion_closure_unblocks_gate_without_invoking_callback() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let gate = Arc::new(Gate::default());
    let pending = gate.pending();
    let invoked = Arc::new(AtomicBool::new(false));
    let callback_invoked = invoked.clone();
    let completion: Box<dyn FnOnce() + Send> = Box::new(move || {
        let pending = pending;
        if let Some(_active) = pending.gate().enter() {
            callback_invoked.store(true, Ordering::SeqCst);
        }
    });
    let closing = gate.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        assert!(closing.close(Duration::from_secs(1)));
        done_tx.send(()).unwrap();
    });
    assert!(done_rx.recv_timeout(Duration::from_millis(20)).is_err());
    // Simulate Callbacks::enqueue returning false after pool shutdown and dropping the closure.
    drop(completion);
    done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    thread.join().unwrap();
    assert!(!invoked.load(Ordering::SeqCst));
    assert!(gate.enter().is_none());
}
#[test]
fn dropping_streaming_result_handler_releases_unrun_pending_guards() {
    let gate = Arc::new(Gate::default());
    let active_registration = gate.pending();
    let handler: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let _active = active_registration.gate().enter();
    });
    let call_one = handler.clone();
    let call_two = handler.clone();
    // Simulate `finish_close` clearing the registration table while two calls
    // still hold cloned references to the shared handler.
    drop(handler);
    call_one();
    drop(call_one);
    assert!(!gate.close(Duration::from_millis(5)));
    // Dropping the last unrun streaming call drops the handler closure and
    // releases its `Pending` guard so `close()` unblocks.
    drop(call_two);
    assert!(gate.close(Duration::from_millis(50)));
    assert!(gate.enter().is_none());
}
#[test]
fn format_peer_fits_ipv4_and_scoped_ipv6_on_stack_without_allocation() {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    let mut buf = [0u8; 64];
    let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 254), 30509));
    assert_eq!(format_peer(v4, &mut buf), b"192.168.1.254:30509");

    let v6 = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ),
        65535,
        0,
        u32::MAX,
    ));
    let expected = v6.to_string();
    assert_eq!(format_peer(v6, &mut buf), expected.as_bytes());
}
#[test]
fn atomic_gate_fast_path_and_concurrent_enter_close_stress() {
    use std::sync::Barrier;
    // Empty gate closes immediately on fast path and is idempotent.
    let empty = Gate::default();
    assert!(empty.close(Duration::from_millis(0)));
    assert!(empty.is_closed());
    assert!(empty.close(Duration::from_millis(0)));
    assert!(empty.enter().is_none());

    // Concurrent callbacks + close never lose wakeups or admit after close.
    for _ in 0..32 {
        let gate = Arc::new(Gate::default());
        let barrier = Arc::new(Barrier::new(5));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let gate = gate.clone();
            let barrier = barrier.clone();
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..64 {
                    if let Some(_cb) = gate.enter() {
                        std::hint::black_box(1);
                    } else {
                        break;
                    }
                }
            }));
        }
        barrier.wait();
        assert!(gate.close(Duration::from_secs(1)));
        assert!(gate.is_closed());
        for w in workers {
            w.join().unwrap();
        }
        assert!(gate.enter().is_none());
    }
}
#[test]
fn concurrent_double_release_wins_once_and_keeps_inflight_users_valid() {
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };
    #[derive(Debug)]
    struct Tracked {
        value: u64,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for Tracked {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    let registry = Arc::new(TokenRegistry::<Tracked>::default());
    let drops = Arc::new(AtomicUsize::new(0));
    let raw = registry.insert(Tracked {
        value: 0x1234_5678,
        drops: drops.clone(),
    });
    // Hold an in-flight Arc clone across concurrent releases.
    let inflight = registry.get(raw).unwrap();
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let registry = registry.clone();
        let barrier = barrier.clone();
        let raw_addr = raw as usize;
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            registry.take_if(raw_addr as *mut Tracked, |_| Ok(()))
        }));
    }
    let mut winners = 0;
    let mut losers = 0;
    for handle in handles {
        match handle.join().unwrap() {
            Ok((_key, entry)) => {
                winners += 1;
                assert_eq!(entry.value, 0x1234_5678);
            }
            Err(code) => {
                losers += 1;
                assert_eq!(code, SX_INVALID_ARGUMENT);
            }
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(losers, threads - 1);
    assert_eq!(registry.get(raw).unwrap_err(), SX_INVALID_ARGUMENT);
    // In-flight user still observes valid memory until it drops its clone.
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(inflight.value, 0x1234_5678);
    drop(inflight);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}
#[test]
fn failed_release_restores_token_and_borrowed_or_callback_rejections_preserve_it() {
    #[derive(Debug)]
    struct Entry {
        borrowed: bool,
        release_grant: bool,
    }
    let registry = TokenRegistry::<Entry>::default();
    let borrowed = registry.insert(Entry {
        borrowed: true,
        release_grant: false,
    });
    assert_eq!(
        registry
            .take_if(borrowed, |e| if e.borrowed {
                Err(SX_INVALID_ARGUMENT)
            } else {
                Ok(())
            })
            .unwrap_err(),
        SX_INVALID_ARGUMENT
    );
    assert!(registry.get(borrowed).is_ok());

    let owned = registry
        .insert_bounded(
            2,
            |e| !e.borrowed,
            Entry {
                borrowed: false,
                release_grant: true,
            },
        )
        .unwrap();
    // Callback-forbidden rejection must not remove the token.
    let gate = Gate::default();
    {
        let _active = gate.enter().unwrap();
        assert_eq!(
            registry
                .take_if(owned, |e| if e.release_grant { blocking() } else { Ok(()) })
                .unwrap_err(),
            SX_CALLBACK_FORBIDDEN
        );
    }
    assert!(registry.get(owned).is_ok());

    // Simulate failed daemon release_service restoring the token for retry.
    let (key, entry) = registry.take_if(owned, |_| Ok(())).unwrap();
    assert_eq!(registry.get(owned).unwrap_err(), SX_INVALID_ARGUMENT);
    registry.restore(key, entry);
    assert!(registry.get(owned).is_ok());

    // Limit counts only owned tokens, ignoring borrowed entries.
    let second = registry
        .insert_bounded(
            2,
            |e| !e.borrowed,
            Entry {
                borrowed: false,
                release_grant: false,
            },
        )
        .unwrap();
    assert!(
        registry
            .insert_bounded(
                2,
                |e| !e.borrowed,
                Entry {
                    borrowed: false,
                    release_grant: false,
                },
            )
            .is_err()
    );
    assert!(registry.remove_raw(borrowed).is_some());
    assert!(registry.remove_raw(owned).is_some());
    assert!(registry.remove_raw(second).is_some());
}
#[test]
fn payload_and_accessor_arguments_are_bounded() {
    let staging = InputStaging::new();
    assert_eq!(unsafe { staging.payload(ptr::null(), 1) }.unwrap_err(), -1);
    let bytes = vec![7; 5 * 1024 * 1024];
    let held = unsafe { staging.payload(bytes.as_ptr(), bytes.len()) }.unwrap();
    assert_eq!(held.as_slice(), bytes.as_slice());
    assert_eq!(
        unsafe { staging.payload(bytes.as_ptr(), bytes.len()) }.unwrap_err(),
        SX_RESOURCE_EXHAUSTED
    );
    assert_eq!(
        unsafe { staging.payload(bytes.as_ptr(), usize::MAX) }.unwrap_err(),
        SX_RESOURCE_EXHAUSTED
    );
    drop(held);
    assert_eq!(
        unsafe { staging.payload(bytes.as_ptr(), bytes.len()) }
            .unwrap()
            .len(),
        bytes.len()
    );
    assert!(
        unsafe { staging.payload(ptr::null(), 0) }
            .unwrap()
            .is_empty()
    );
    assert!(
        SxFieldAccessors {
            has_getter: 2,
            has_setter: 0,
            has_notifier: 0,
            getter: 1,
            setter: 0,
            notifier: 0
        }
        .get()
        .is_err()
    );
}
#[test]
fn staging_budgets_are_isolated_per_app() {
    let app_a = InputStaging::new();
    let app_b = InputStaging::new();
    let bytes = vec![3; 5 * 1024 * 1024];

    let held_a = unsafe { app_a.payload(bytes.as_ptr(), bytes.len()) }.unwrap();
    assert_eq!(
        unsafe { app_a.payload(bytes.as_ptr(), bytes.len()) }.unwrap_err(),
        SX_RESOURCE_EXHAUSTED
    );
    // Exhausting app_a's 8 MiB staging budget must not starve app_b.
    let held_b = unsafe { app_b.payload(bytes.as_ptr(), bytes.len()) }.unwrap();
    assert_eq!(held_b.len(), bytes.len());
    assert_eq!(
        unsafe { app_b.payload(bytes.as_ptr(), bytes.len()) }.unwrap_err(),
        SX_RESOURCE_EXHAUSTED
    );

    drop(held_a);
    assert_eq!(
        unsafe { app_a.payload(bytes.as_ptr(), bytes.len()) }
            .unwrap()
            .len(),
        bytes.len()
    );
    assert_eq!(
        unsafe { app_b.payload(bytes.as_ptr(), bytes.len()) }.unwrap_err(),
        SX_RESOURCE_EXHAUSTED
    );
    drop(held_b);
    assert_eq!(
        unsafe { app_b.payload(bytes.as_ptr(), bytes.len()) }
            .unwrap()
            .len(),
        bytes.len()
    );
}

#[test]
fn response_value_accepts_nonzero_response_codes_and_rejects_internal_codes() {
    let app_error = response_value(0, 0x2a, Payload::from(vec![1, 2])).unwrap();
    assert_eq!(app_error.kind, ResponseKind::Response);
    assert_eq!(u8::from(app_error.return_code), 0x2a);
    assert_eq!(app_error.payload.as_slice(), &[1, 2]);

    let explicit_error =
        response_value(1, u32::from(return_code::NOT_READY), Payload::new()).unwrap();
    assert_eq!(explicit_error.kind, ResponseKind::Error);
    assert_eq!(explicit_error.return_code, ReturnCode::NotReady);

    for (kind, code) in [(0, 5), (0, 6), (0, 256), (1, 0), (1, 5), (1, 6), (2, 0)] {
        assert_eq!(
            response_value(kind, code, Payload::new()).unwrap_err(),
            SX_INVALID_ARGUMENT
        );
    }

    let mut deferred = std::ptr::dangling_mut();
    assert_eq!(
        unsafe { sx_response_defer(ptr::null_mut(), &mut deferred) },
        SX_CALLBACK_FORBIDDEN
    );
    assert!(deferred.is_null());
    assert_eq!(
        unsafe { sx_deferred_response_release(ptr::null_mut()) },
        SX_INVALID_ARGUMENT
    );
}

#[test]
fn c_staging_sync_deferred_and_error_paths_isolate_and_reclaim_per_app_budget() {
    let app_a = Arc::new(InputStaging::new());
    let app_b = Arc::new(InputStaging::new());
    let chunk = vec![0x42u8; 3 * 1024 * 1024];

    // 1. Staged payload slices retain per-app budget until the final slice drops,
    //    while app_b remains completely isolated at 0.
    let staged_a = unsafe { app_a.payload(chunk.as_ptr(), chunk.len()) }.unwrap();
    assert_eq!(app_a.budget.used(), 3 * 1024 * 1024);
    assert_eq!(app_b.budget.used(), 0);
    let slice_a = staged_a.slice(0..16);
    drop(staged_a);
    assert_eq!(app_a.budget.used(), 3 * 1024 * 1024);
    drop(slice_a);
    assert_eq!(app_a.budget.used(), 0);

    // 2. Sync response_value ok / explicit error / invalid return code paths reclaim staged bytes on error.
    let ok_val = response_value(
        0,
        0,
        unsafe { app_a.payload(chunk.as_ptr(), chunk.len()) }.unwrap(),
    )
    .unwrap();
    assert_eq!(app_a.budget.used(), 3 * 1024 * 1024);
    // Invalid internal return code (5 = NOT_REACHABLE) drops its staged payload without leaking.
    assert_eq!(
        response_value(
            0,
            5,
            unsafe { app_a.payload(chunk.as_ptr(), chunk.len()) }.unwrap()
        )
        .unwrap_err(),
        SX_INVALID_ARGUMENT
    );
    assert_eq!(app_a.budget.used(), 3 * 1024 * 1024);
    let err_val = response_value(
        1,
        u32::from(return_code::NOT_READY),
        unsafe { app_a.payload(chunk.as_ptr(), chunk.len()) }.unwrap(),
    )
    .unwrap();
    assert_eq!(app_a.budget.used(), 6 * 1024 * 1024);
    // Next 3 MiB exceeds app_a's 8 MiB budget -> ResourceExhausted, while app_b admits freely.
    assert_eq!(
        unsafe { app_a.payload(chunk.as_ptr(), chunk.len()) }.unwrap_err(),
        SX_RESOURCE_EXHAUSTED
    );
    let held_b = unsafe { app_b.payload(chunk.as_ptr(), chunk.len()) }.unwrap();
    assert_eq!(app_b.budget.used(), 3 * 1024 * 1024);
    drop(ok_val);
    drop(err_val);
    assert_eq!(app_a.budget.used(), 0);

    // 3. Deferred response completion failure paths (stale sender, invalid code, oversize, callback forbidden)
    //    never leak app_a staging bytes and never disturb app_b.
    let mut deferred = SxDeferredResponse {
        sender: None,
        staging: Arc::clone(&app_a),
    };
    assert_eq!(
        unsafe { sx_deferred_response_complete(&mut deferred, 0, 0, chunk.as_ptr(), chunk.len()) },
        SX_STALE_HANDLE
    );
    assert_eq!(app_a.budget.used(), 0);
    assert_eq!(
        unsafe { sx_deferred_response_complete(&mut deferred, 0, 5, chunk.as_ptr(), chunk.len()) },
        SX_INVALID_ARGUMENT
    );
    assert_eq!(app_a.budget.used(), 0);
    assert_eq!(
        unsafe {
            sx_deferred_response_complete(
                &mut deferred,
                0,
                0,
                chunk.as_ptr(),
                someipx_ipc::IPC_QUEUE_BYTES + 1,
            )
        },
        SX_RESOURCE_EXHAUSTED
    );
    assert_eq!(app_a.budget.used(), 0);
    IN_CALLBACK.set(true);
    assert_eq!(
        unsafe { sx_deferred_response_complete(&mut deferred, 0, 0, chunk.as_ptr(), chunk.len()) },
        SX_CALLBACK_FORBIDDEN
    );
    IN_CALLBACK.set(false);
    assert_eq!(app_a.budget.used(), 0);
    assert_eq!(app_b.budget.used(), 3 * 1024 * 1024);
    drop(held_b);
    assert_eq!(app_b.budget.used(), 0);
}
