use log::LevelFilter;
use someipx_observability::{
    Config, FilterConfig, Logger, Sink, flush, install_global, set_filter_spec, stats,
};
use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

struct Capture(Arc<Mutex<Vec<String>>>);
impl Sink for Capture {
    fn write(&mut self, line: &[u8]) -> io::Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(std::str::from_utf8(line).unwrap().to_owned());
        Ok(())
    }
}

#[test]
fn install_global_sets_and_dynamically_updates_max_level() {
    struct CountingDisplay(Arc<AtomicUsize>);
    impl std::fmt::Display for CountingDisplay {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.0.fetch_add(1, Ordering::Relaxed);
            f.write_str("evaluated")
        }
    }

    let lines = Arc::new(Mutex::new(Vec::new()));
    let logger = Logger::new(
        Config {
            filter: FilterConfig {
                level: LevelFilter::Warn,
                target_levels: BTreeMap::from([("special".into(), LevelFilter::Debug)]),
            },
            ..Config::default()
        },
        Box::new(Capture(lines.clone())),
    )
    .unwrap();
    install_global(logger).unwrap();

    // Facade max_level must match the highest configured filter (Debug), not Trace.
    assert_eq!(log::max_level(), LevelFilter::Debug);

    // Trace is above max_level: log facade short-circuits before evaluating args.
    let trace_evals = Arc::new(AtomicUsize::new(0));
    let trace_arg = CountingDisplay(trace_evals.clone());
    log::trace!(target: "special", "never formatted {trace_arg}");
    assert_eq!(trace_evals.load(Ordering::Relaxed), 0);
    assert_eq!(stats().unwrap().filtered, 0);

    // Info on another target passes max_level (Debug) and is filtered by backend.
    log::info!(target: "other", "filtered by target level");
    assert_eq!(stats().unwrap().filtered, 1);

    // Debug on the allowed target is accepted and written.
    log::debug!(target: "special::sub", "accepted debug");
    assert!(flush(Duration::from_secs(1)));
    assert_eq!(lines.lock().unwrap().len(), 1);
    assert!(lines.lock().unwrap()[0].contains(" DEBUG "));

    // Runtime filter update adjusts both backend and Rust log::max_level().
    set_filter_spec("trace").unwrap();
    assert_eq!(log::max_level(), LevelFilter::Trace);
    log::trace!(target: "special", "now traced");
    assert!(flush(Duration::from_secs(1)));
    assert_eq!(lines.lock().unwrap().len(), 2);
    assert!(lines.lock().unwrap()[1].contains(" TRACE "));
}
