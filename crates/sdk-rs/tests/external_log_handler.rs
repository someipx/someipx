use someipx_sdk::{Config, ErrorCode, LogLevel, set_log_handler};
use std::sync::{Arc, Mutex};

#[test]
fn sdk_external_log_handler_receives_sanitized_logs_without_spawning_sink_thread() {
    let dir = std::env::temp_dir().join(format!(
        "sx-ext-log-sdk-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("someipx")).unwrap();
    std::fs::write(
        dir.join("someipx/logging.toml"),
        format!("[logging]\ndirectory = {:?}\n", dir),
    )
    .unwrap();
    unsafe {
        std::env::set_var("XDG_CONFIG_HOME", &dir);
    }

    let captured = Arc::new(Mutex::new(Vec::<(LogLevel, String, String)>::new()));
    let cb = captured.clone();
    set_log_handler(move |record| {
        cb.lock().unwrap().push((
            record.level,
            record.target.to_owned(),
            record.message.to_owned(),
        ));
    })
    .unwrap();

    // Duplicate registration fails with Conflict.
    assert_eq!(
        set_log_handler(|_| {}).unwrap_err().code,
        ErrorCode::Conflict
    );

    // Invalid config emits sanitized sdk.config warning through the callback.
    assert!(Config::from_toml("schema_version = 1\n[sdk]\nio_workers = 0\n").is_err());

    // Valid lightweight [sdk] worker counts parse cleanly.
    let cfg = Config::from_toml(
        "schema_version = 1\n[sdk]\ncontrol_timeout_ms = 500\nio_workers = 1\ncontrol_workers = 1\nbusiness_workers = 1\nsubscription_workers = 1\n",
    )
    .unwrap();
    drop(cfg);

    let records = captured.lock().unwrap();
    assert!(
        records.iter().any(|(level, target, msg)| {
            *level == LogLevel::Warn && target == "sdk.config" && msg.contains("io_workers")
        }),
        "expected sdk.config warning in {records:?}"
    );
    assert_eq!(someipx_observability::sink_threads_spawned(), 0);
    let logs: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".log"))
        .collect();
    assert!(logs.is_empty(), "unexpected local log files: {logs:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
