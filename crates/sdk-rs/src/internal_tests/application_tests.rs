use super::*;
#[test]
fn file_configuration_errors_keep_file_and_position_without_sensitive_values() {
    let path = std::env::temp_dir().join(format!(
        "sx-sdk-private-{}-{}.toml",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, "schema_version=1\n[[security_profiles]]\nname='s'\ntrust_file='ca.pem'\nhandshake_timeout_ms='PRIVATE_VALUE'\n").unwrap();
    let error = Config::from_file(&path).unwrap_err();
    std::fs::remove_file(&path).unwrap();
    assert!(error.message.contains(path.to_str().unwrap()));
    assert!(error.message.contains("byte "));
    assert!(error.message.contains("expected"));
    assert!(!error.message.contains("PRIVATE_VALUE"));
}
#[test]
fn application_compares_resolved_eventgroups_across_service_roles() {
    let contract = "domain='d'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\nevents=[{id=32769,transport='udp',groups=[2,1]}]";
    let text = format!(
        "schema_version=1\n[[services]]\n{contract}\n[[remote_services]]\ngroups=[1,2]\n{contract}"
    );
    for text in [
        text.clone(),
        text.replacen("udp_port=30500", "udp_port=30501", 1),
    ] {
        assert_eq!(Application::interfaces("groups", &text).unwrap().0.len(), 1);
    }
}

#[test]
fn sdk_options_preserve_original_daemon_error_offsets() {
    for sdk in [
        "[sdk]\n# 注释\ncontrol_timeout_ms = 10\n\n",
        "['sdk']\n'control_timeout_ms' = 10\n",
        "sdk = { control_timeout_ms = 10 }\n",
        "sdk.control_timeout_ms = 10\n",
    ] {
        let text = format!(
            "schema_version=1\n# original spacing\n\n{sdk}# retained comment\n[[security_profiles]]\nname='s'\ntrust_file='ca.pem'\nhandshake_timeout_ms='SECRET'\n"
        );
        let expected = text.find("'SECRET'").unwrap();
        let error = Config::from_toml(text.clone()).unwrap_err();
        assert!(
            error.message.contains(&format!("byte {expected}:")),
            "{}",
            error.message
        );
        assert!(!error.message.contains("SECRET"));
        let masked = config::without_sdk_preserving_offsets(&text).unwrap();
        assert_eq!(masked.len(), text.len());
        assert_eq!(masked.find("'SECRET'"), Some(expected));
    }
    for text in [
        "sdk.control_timeout_ms=10\nschema_version=1\n",
        "schema_version=1\n[sdk]\n",
        "schema_version=1\nsdk={}\n",
    ] {
        let config = Config::from_toml(text).unwrap();
        ConfigDocument::parse("daemon", &config.into_text()).unwrap();
    }
}
#[test]
fn sdk_type_and_variant_errors_never_echo_configuration_values() {
    for text in [
        "schema_version=1\n[[security_profiles]]\nname='s'\ntrust_file='ca.pem'\nhandshake_timeout_ms='SECRET'\n",
        "schema_version=1\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\n[[services.methods]]\nid=1\ntransport='SECRET'\n",
    ] {
        let error = Config::from_toml(text).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert!(error.message.contains("byte "));
        assert!(error.message.contains("expected"));
        assert!(!error.message.contains("SECRET"));
    }
}
#[test]
fn sdk_parse_errors_keep_byte_position_without_echoing_sensitive_input() {
    let error = Config::from_toml("schema_version=1\n[[security_profiles]]\nprivate_key_file=\"PRIVATE_CONFIGURATION_SECRET\" trailing\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidConfig);
    assert!(error.message.contains("byte "));
    assert!(!error.message.contains("PRIVATE_CONFIGURATION_SECRET"));
}
#[test]
fn file_configuration_uses_the_raw_budget_before_loading_or_normalizing_sdk_options() {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!(
        "sx-sdk-config-limit-{}-{}.toml",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(b"schema_version=1\n[sdk]\ncontrol_timeout_ms=100\n#")
        .unwrap();
    // A sparse file is larger than the input allowance without allocating
    // or reading its entire length in the application or test process.
    file.set_len((8 * someipx_config::MAX_DOCUMENT_BYTES) as u64)
        .unwrap();
    drop(file);
    let error = Config::from_file(&path).unwrap_err();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(error.code, ErrorCode::InvalidConfig);
    assert!(error.message.contains("1 MiB"));
    assert!(error.message.contains(path.to_str().unwrap()));
}
#[test]
fn raw_configuration_limit_precedes_sdk_table_normalization() {
    let base = "schema_version=1\n[sdk]\ncontrol_timeout_ms=100\n#";
    let allowed = format!(
        "{base}{}",
        "x".repeat(someipx_config::MAX_DOCUMENT_BYTES - base.len())
    );
    assert!(Config::from_toml(allowed.clone()).is_ok());
    let error = Config::from_toml(format!("{allowed}x")).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidConfig);
    assert!(error.message.contains("1 MiB"));
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn saturated_business_workers_leave_data_io_and_control_running() {
    // Four deliberately blocked workers must not interfere with other tests.
    const CHILD: &str = "SOMEIPX_TEST_RECEIVE_RESERVE";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "saturated_business_workers_leave_data_io_and_control_running",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let pools = SdkPools::new(WorkerCounts::validate(1, 2, 4, 2).unwrap(), None).unwrap();
    let pool = pools.business.clone();
    let (running, started) = std::sync::mpsc::channel();
    let mut release = Vec::new();
    for key in 0..pool.worker_count() {
        let (tx, wait) = std::sync::mpsc::channel();
        release.push(tx);
        let signal = running.clone();
        pool.enqueue(key, pool.reserve(1).unwrap(), move || {
            signal.send(()).unwrap();
            let _ = wait.recv();
        });
    }
    for _ in &release {
        started.recv_timeout(WAIT).unwrap();
    }
    let (ready, read) = std::sync::mpsc::channel();
    let (mut send, socket) = std::os::unix::net::UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    let (order, finished) = std::sync::mpsc::channel();
    let pool_for_read = pool;
    pools.io.handle().unwrap().spawn(async move {
        let mut socket = tokio::net::UnixStream::from_std(socket).unwrap();
        let mut buf = [0u8; 1];
        tokio::io::AsyncReadExt::read_exact(&mut socket, &mut buf)
            .await
            .unwrap();
        for n in 0..2 {
            let done = order.clone();
            pool_for_read.enqueue(0, pool_for_read.reserve(1).unwrap(), move || {
                done.send(n).unwrap()
            });
        }
        ready.send(()).unwrap();
    });
    std::io::Write::write_all(&mut send, &[1]).unwrap();
    read.recv_timeout(WAIT).unwrap();
    let control = &pools.discovery;
    let (signal, done) = std::sync::mpsc::channel();
    control.enqueue(0, control.reserve(1).unwrap(), move || {
        signal.send(()).unwrap()
    });
    done.recv_timeout(WAIT).unwrap();
    assert!(finished.try_recv().is_err());
    for tx in release {
        tx.send(()).unwrap();
    }
    assert_eq!(finished.recv_timeout(WAIT).unwrap(), 0);
    assert_eq!(finished.recv_timeout(WAIT).unwrap(), 1);
    pools.shutdown();
}
#[test]
fn callbacks_are_serial_per_handler_and_panic_releases_reservations() {
    let pools = SdkPools::new(WorkerCounts::validate(1, 2, 4, 2).unwrap(), None).unwrap();
    let pool = &pools.business;
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let first = gate.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let marker = Arc::new(());
    let serial = Arc::as_ptr(&marker) as usize;
    pool.enqueue(serial, pool.reserve(256).unwrap(), move || {
        let mut ready = first.0.lock();
        while !*ready {
            first.1.wait(&mut ready);
        }
    });
    for order in 0..3 {
        let tx = tx.clone();
        pool.enqueue(serial, pool.reserve(256).unwrap(), move || {
            tx.send(order).unwrap();
        });
    }
    let (other_tx, other_rx) = std::sync::mpsc::channel();
    pool.enqueue(serial + 1, pool.reserve(256).unwrap(), move || {
        other_tx.send(()).unwrap()
    });
    other_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(rx.try_recv().is_err());
    *gate.0.lock() = true;
    gate.1.notify_all();
    for order in 0..3 {
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), order);
    }
    pool.enqueue(serial, pool.reserve(256).unwrap(), || {
        panic!("isolated callback panic")
    });
    let (tx, rx) = std::sync::mpsc::channel();
    pool.enqueue(serial, pool.reserve(256).unwrap(), move || {
        tx.send(()).unwrap()
    });
    rx.recv_timeout(Duration::from_secs(1)).unwrap();
}

#[test]
fn callback_tracker_atomic_wait_never_misses_wakeup() {
    let tracker = Arc::new(CallbackTracker::default());
    tracker.wait(Instant::now()).unwrap();
    let guard = tracker.acquire();
    assert_eq!(
        tracker
            .wait(Instant::now() + Duration::from_millis(15))
            .unwrap_err()
            .code,
        ErrorCode::Timeout
    );
    drop(guard);
    tracker.wait(Instant::now()).unwrap();

    for _ in 0..200 {
        let g = tracker.acquire();
        let t = tracker.clone();
        let waiter = std::thread::spawn(move || t.wait(Instant::now() + Duration::from_secs(2)));
        let releaser = std::thread::spawn(move || drop(g));
        releaser.join().unwrap();
        waiter.join().unwrap().unwrap();
    }
    assert_eq!(tracker.count.load(Ordering::Acquire), 0);
    assert_eq!(tracker.waiters.load(Ordering::Acquire), 0);
}

#[test]
fn sdk_worker_counts_parse_all_toml_forms_and_validate_bounds() {
    let base = "schema_version = 1\n";
    let table = format!(
        "{base}[sdk]\nio_workers = 1\ncontrol_workers = 1\nbusiness_workers = 1\nsubscription_workers = 1\n"
    );
    let parsed = Config::from_toml(&table).unwrap();
    assert_eq!(parsed.workers.io, 1);
    assert_eq!(parsed.workers.control, 1);
    assert_eq!(parsed.workers.business, 1);
    assert_eq!(parsed.workers.subscription, 1);

    let inline = format!(
        "{base}sdk = {{ io_workers = 2, control_workers = 3, business_workers = 4, subscription_workers = 5 }}\n"
    );
    let parsed = Config::from_toml(&inline).unwrap();
    assert_eq!(
        (
            parsed.workers.io,
            parsed.workers.control,
            parsed.workers.business,
            parsed.workers.subscription,
        ),
        (2, 3, 4, 5)
    );

    let dotted = format!(
        "{base}sdk.io_workers = 16\nsdk.control_workers = 16\nsdk.business_workers = 16\nsdk.subscription_workers = 16\n"
    );
    let parsed = Config::from_toml(&dotted).unwrap();
    assert_eq!(
        (
            parsed.workers.io,
            parsed.workers.control,
            parsed.workers.business,
            parsed.workers.subscription,
        ),
        (16, 16, 16, 16)
    );

    for bad in [
        format!("{base}[sdk]\nio_workers = 0\n"),
        format!("{base}[sdk]\nio_workers = 17\n"),
        format!("{base}[sdk]\ncontrol_workers = 0\n"),
        format!("{base}[sdk]\nbusiness_workers = 17\n"),
        format!("{base}[sdk]\nsubscription_workers = -1\n"),
        format!("{base}[sdk]\nsubscription_workers = \"2\"\n"),
        format!("{base}[sdk]\nunknown_option = 1\n"),
    ] {
        assert!(Config::from_toml(&bad).is_err(), "expected error for {bad}");
    }

    // Minimal (1, 1, 1, 1) pool executes all lanes including subscription callbacks and drains cleanly.
    let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), None).unwrap();
    assert_eq!(pools.io.worker_count(), 1);
    assert_eq!(pools.discovery.worker_count(), 1);
    assert_eq!(pools.business.worker_count(), 1);
    pools.start_subscriptions().unwrap();
    let sub = &pools.subscriptions;
    assert_eq!(pools.subscription_threads.worker_count(), 1);
    let (tx, rx) = std::sync::mpsc::channel();
    sub.enqueue(0, sub.reserve(1).unwrap(), move || tx.send(()).unwrap());
    rx.recv_timeout(WAIT).unwrap();
    pools.shutdown();
}

#[test]
fn connect_blocking_applies_sdk_logging_config() {
    let missing_file = std::env::temp_dir()
        .join(format!(
            "sx-nonexistent-log-dir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
        .join("app.log");
    let toml = format!(
        "schema_version = 1\n[sdk.logging]\nfile = {}\n",
        toml::Value::String(missing_file.to_string_lossy().into_owned())
    );
    let config = Config::from_toml(&toml).unwrap();
    let err = Application::connect_blocking(
        "/tmp/sx-unused-connect-blocking.sock",
        "blocking-log-test",
        config,
    )
    .err()
    .expect("invalid [sdk.logging].file must fail in connect_blocking");
    assert_eq!(err.code, ErrorCode::InvalidConfig);
}
