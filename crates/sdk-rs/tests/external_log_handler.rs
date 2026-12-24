use someipx_sdk::{
    Config, LogLevel, clear_log_handler, set_log_filter, set_log_handler, set_log_level,
};
use std::sync::{Arc, Mutex};

#[test]
fn sdk_external_log_handler_receives_filtered_sanitized_logs_without_sink_thread() {
    let captured = Arc::new(Mutex::new(
        Vec::<(LogLevel, u64, u32, String, String)>::new(),
    ));
    let cb = captured.clone();
    set_log_handler(move |record| {
        cb.lock().unwrap().push((
            record.level,
            record.wall_unix_ms,
            record.pid,
            record.target.to_owned(),
            record.message.to_owned(),
        ));
    });

    // Invalid config emits sanitized sdk.config warning through the callback.
    assert!(Config::from_toml("schema_version = 1\n[sdk]\nio_workers = 0\n").is_err());

    {
        let records = captured.lock().unwrap();
        assert!(
            records.iter().any(
                |(level, wall, pid, target, message)| *level == LogLevel::Warn
                    && *wall > 0
                    && *pid == std::process::id()
                    && target == "sdk.config"
                    && message.contains("io_workers")
            ),
            "expected sdk.config warning in external log callback, got {records:?}"
        );
    }

    // Dynamic level filtering suppresses records before hitting the callback.
    captured.lock().unwrap().clear();
    set_log_level(LogLevel::Error);
    assert!(Config::from_toml("schema_version = 1\n[sdk]\nio_workers = 0\n").is_err());
    assert!(captured.lock().unwrap().is_empty());

    // Per-target filter re-enables sdk.config warnings.
    set_log_filter("error,sdk.config=warn").unwrap();
    assert!(Config::from_toml("schema_version = 1\n[sdk]\nio_workers = 0\n").is_err());
    assert_eq!(captured.lock().unwrap().len(), 1);

    // Invalid filter spec fails cleanly.
    assert!(set_log_filter("not-a-level").is_err());

    clear_log_handler();
    set_log_level(LogLevel::Info);

    // No built-in log sink thread was spawned at any point.
    assert_eq!(someipx_observability::sink_threads_spawned(), 0);
}
