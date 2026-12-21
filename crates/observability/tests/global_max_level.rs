use log::{Level, LevelFilter};
use someipx_observability::{Config, Logger, Sink, flush, install_global, stats};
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
fn install_global_sets_max_level_from_configured_filter() {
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
            level: Level::Warn,
            target_levels: BTreeMap::from([("special".into(), Level::Debug)]),
            ..Config::default()
        },
        Box::new(Capture(lines.clone())),
    )
    .unwrap();
    install_global(logger).unwrap();

    // Facade max_level must match the highest configured filter (Debug), not Trace.
    assert_eq!(log::max_level(), LevelFilter::Debug);

    // Trace is above max_level: log facade short-circuits before evaluating args
    // or reaching Logger::log (so filtered counter stays 0).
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
    let captured = lines.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert!(captured[0].contains(" DEBUG ") && captured[0].contains("accepted debug"));
}
