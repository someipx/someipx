use someipx_observability::{Level, application, sink_threads_spawned};
use std::sync::{Arc, Mutex};

#[test]
fn external_log_handler_skips_file_sink_thread_and_sanitizes_records() {
    let dir = std::env::temp_dir().join(format!(
        "sx-ext-log-obs-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_dir = dir.join("someipx");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(
        cfg_dir.join("logging.toml"),
        format!("[logging]\ndirectory = {:?}\n", dir),
    )
    .unwrap();
    // Safe in a single-threaded test binary before spawning workers.
    unsafe {
        std::env::set_var("XDG_CONFIG_HOME", &dir);
    }

    let captured = Arc::new(Mutex::new(
        Vec::<(Level, String, Option<u64>, String)>::new(),
    ));
    let captured_cb = captured.clone();
    application::set_external_handler(Arc::new(move |record| {
        captured_cb.lock().unwrap().push((
            record.level,
            record.target.to_owned(),
            record.thread_id,
            record.message.to_owned(),
        ));
    }))
    .unwrap();

    // Second registration must fail with AlreadyExists.
    assert_eq!(
        application::set_external_handler(Arc::new(|_| {}))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::AlreadyExists
    );

    application::init().unwrap();
    application::info("obs.test", format_args!("hello\nworld\x1b[31m"));
    application::warn("obs.test", format_args!("warning_detail"));
    assert!(application::flush());

    let records = captured.lock().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].0, Level::Info);
    assert_eq!(records[0].1, "obs.test");
    assert!(records[0].2.is_some() || cfg!(not(any(target_os = "linux", target_vendor = "apple"))));
    assert!(
        !records[0].3.contains('\n'),
        "newline must be escaped: {:?}",
        records[0].3
    );
    assert!(
        !records[0].3.contains('\x1b'),
        "escape must be escaped: {:?}",
        records[0].3
    );
    assert_eq!(records[1].0, Level::Warn);
    assert_eq!(records[1].3, "warning_detail");

    // No built-in log sink thread and no local app-*.log files created.
    assert_eq!(sink_threads_spawned(), 0);
    #[cfg(target_os = "linux")]
    for entry in std::fs::read_dir("/proc/self/task").unwrap() {
        let comm = std::fs::read_to_string(entry.unwrap().path().join("comm")).unwrap();
        assert_ne!(comm.trim(), "someipx-log-sink");
    }
    let logs: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".log"))
        .collect();
    assert!(logs.is_empty(), "unexpected local log files: {logs:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
