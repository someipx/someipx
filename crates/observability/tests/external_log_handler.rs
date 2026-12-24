use someipx_observability::{
    Level, LevelFilter, clear_external_handler, debug, flush, info, set_external_handler,
    set_filter_spec, set_level, sink_threads_spawned, warn,
};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[test]
fn external_log_handler_filters_before_formatting_and_spawns_no_sink_thread() {
    struct CountingDisplay(Arc<AtomicUsize>);
    impl std::fmt::Display for CountingDisplay {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.0.fetch_add(1, Ordering::Relaxed);
            f.write_str("expensive")
        }
    }

    let captured = Arc::new(Mutex::new(
        Vec::<(Level, u64, u64, u32, String, String)>::new(),
    ));
    let captured_cb = captured.clone();
    set_external_handler(Arc::new(move |record| {
        captured_cb.lock().unwrap().push((
            record.level,
            record.wall_unix_ms,
            record.mono_ms,
            record.pid,
            record.target.to_owned(),
            record.message.to_owned(),
        ));
    }));

    set_filter_spec("warn,obs.test=debug").unwrap();
    let skipped = Arc::new(AtomicUsize::new(0));
    let skipped_arg = CountingDisplay(skipped.clone());
    info("other.mod", format_args!("filtered {skipped_arg}"));
    assert_eq!(skipped.load(Ordering::Relaxed), 0);

    debug("obs.test", format_args!("hello\nworld\x1b[31m"));
    warn("other.mod", format_args!("warning_detail"));
    assert!(flush(Duration::from_secs(1)));

    let records = captured.lock().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].0, Level::Debug);
    assert!(records[0].1 > 0);
    assert_eq!(records[0].3, std::process::id());
    assert_eq!(records[0].4, "obs.test");
    assert!(!records[0].5.contains('\n'));
    assert!(!records[0].5.contains('\x1b'));
    assert_eq!(records[1].0, Level::Warn);
    assert_eq!(records[1].4, "other.mod");
    assert_eq!(records[1].5, "warning_detail");
    drop(records);

    // Replacing and clearing the handler works without restarting or creating threads.
    let second = Arc::new(Mutex::new(Vec::<String>::new()));
    let second_cb = second.clone();
    set_external_handler(Arc::new(move |record| {
        second_cb.lock().unwrap().push(record.message.to_owned());
    }));
    set_level(LevelFilter::Info);
    info("obs.test", format_args!("replaced"));
    assert_eq!(*second.lock().unwrap(), vec!["replaced"]);
    clear_external_handler();

    assert_eq!(sink_threads_spawned(), 0);
}
