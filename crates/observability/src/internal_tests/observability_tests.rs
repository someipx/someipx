use super::*;
use std::{
    collections::BTreeMap,
    sync::{Mutex, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Blocked {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}
impl Sink for Blocked {
    fn write(&mut self, _: &[u8]) -> io::Result<()> {
        let _ = self.entered.send(());
        let _ = self.release.recv();
        Ok(())
    }
}

#[test]
fn rotation_keeps_two_bounded_files_and_latest_records() {
    let path = std::env::temp_dir().join(format!(
        "sx-log-limit-{}-{}.log",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let logger = Logger::new(
        Config::default(),
        Box::new(FileSink::open(&path, 360, 2).unwrap()),
    )
    .unwrap();
    for i in 0..10 {
        logger.emit(Level::Warn, "runtime", format_args!("bounded record {i}"));
    }
    assert!(logger.flush(Duration::from_secs(2)));
    assert_eq!(logger.stats().written, 10);
    assert_eq!(logger.stats().io_errors, 0);
    let archive = path.with_added_extension("1");
    assert!(std::fs::metadata(&archive).unwrap().len() <= 360);
    let lines = |p: &Path| {
        std::fs::read_to_string(p)
            .unwrap()
            .lines()
            .map(|line| line.split_once(" - ").unwrap().1.to_owned())
            .collect::<Vec<_>>()
    };
    let previous = lines(&archive);
    let current = lines(&path);
    assert_eq!(current.last().unwrap(), "bounded record 9");
    let index = |s: &str| {
        s.split_whitespace()
            .last()
            .unwrap()
            .parse::<usize>()
            .unwrap()
    };
    assert_eq!(index(previous.last().unwrap()) + 1, index(&current[0]));
    std::fs::remove_file(archive).unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() <= 360);
    for line in std::fs::read_to_string(&path).unwrap().lines() {
        assert!(line.contains(" runtime mono_ms=") && line.contains(" - bounded record "));
    }
    drop(logger);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn rotation_after_interrupted_renames_fills_gap_before_evicting_history() {
    let dir = std::env::temp_dir().join(format!("sx-rotate-gap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("app.log");
    std::fs::write(&path, [b'A'; 256]).unwrap();
    // The old .1 has already moved. Neither .2 nor .3 needs to shift again.
    std::fs::write(path.with_added_extension("2"), b"older").unwrap();
    std::fs::write(path.with_added_extension("3"), b"oldest").unwrap();
    let mut sink = FileSink::open(&path, 256, 4).unwrap();
    sink.write(b"new record\n").unwrap();
    sink.flush().unwrap();
    assert_eq!(
        std::fs::read(path.with_added_extension("1")).unwrap(),
        [b'A'; 256]
    );
    assert_eq!(
        std::fs::read(path.with_added_extension("2")).unwrap(),
        b"older"
    );
    assert_eq!(
        std::fs::read(path.with_added_extension("3")).unwrap(),
        b"oldest"
    );
    drop(sink);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn file_sink_appends_complete_lines_with_dual_timestamps_and_producer_metadata() {
    let path = std::env::temp_dir().join(format!(
        "sx-log-{}-{}.log",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let logger = Logger::new(
        Config::default(),
        Box::new(FileSink::open(&path, DEFAULT_MAX_FILE_BYTES, DEFAULT_KEEP_FILES).unwrap()),
    )
    .unwrap();
    let before_wall = wall_unix_ms();
    let before_mono = monotonic_ms();
    let producer = logger.clone();
    std::thread::Builder::new()
        .name("callback-1".into())
        .spawn(move || {
            producer.emit(Level::Warn, "runtime", format_args!("first"));
        })
        .unwrap()
        .join()
        .unwrap();
    let producer = logger.clone();
    std::thread::spawn(move || producer.emit(Level::Error, "sdk.c", format_args!("second")))
        .join()
        .unwrap();
    assert!(logger.flush(Duration::from_secs(1)));
    let after_wall = wall_unix_ms();
    let after_mono = monotonic_ms();
    let text = std::fs::read_to_string(&path).unwrap();
    let rows: Vec<_> = text.lines().collect();
    assert_eq!(rows.len(), 2);
    let mut monos = Vec::new();
    for row in &rows {
        let tokens: Vec<_> = row.split_whitespace().collect();
        let time: jiff::Timestamp = format!("{}T{}", tokens[0], tokens[1]).parse().unwrap();
        assert!((before_wall..=after_wall).contains(&(time.as_millisecond() as u64)));
        assert_eq!(tokens[3], format!("pid={}", std::process::id()));
        assert!(tokens[4].starts_with("tid="));
        let mono = tokens[6]
            .strip_prefix("mono_ms=")
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!((before_mono..=after_mono).contains(&mono));
        monos.push(mono);
    }
    assert!(monos[0] <= monos[1]);
    assert!(rows[0].contains(" WARN ") && rows[0].ends_with(" thread=callback-1 - first"));
    assert!(rows[1].contains(" ERROR ") && rows[1].ends_with(" - second"));
    assert!(!rows[1].contains(" thread="));
    drop(logger);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn blocked_sink_does_not_block_producers() {
    let (et, er) = mpsc::channel();
    let (rt, rr) = mpsc::channel();
    let logger = Logger::new(
        Config {
            capacity: 1,
            ..Config::default()
        },
        Box::new(Blocked {
            entered: et,
            release: rr,
        }),
    )
    .unwrap();
    logger.emit(Level::Warn, "test", format_args!("one"));
    er.recv_timeout(Duration::from_secs(1)).unwrap();
    logger.emit(Level::Warn, "test", format_args!("two"));
    let start = Instant::now();
    for _ in 0..10000 {
        logger.emit(Level::Warn, "test", format_args!("three"));
    }
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(logger.stats().accepted, 2);
    assert_eq!(logger.stats().dropped, 10000);
    assert_eq!(logger.stats().queued, 1);
    drop(rt);
}

struct Broken;
impl Sink for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<()> {
        Err(io::Error::other("injected"))
    }
}

fn wait_until(f: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(2);
    while !f() {
        assert!(Instant::now() < until);
        std::thread::yield_now();
    }
}

#[test]
fn flush_observes_writes_errors_and_blocked_sink_deadline() {
    let records = Arc::new(Mutex::new(vec![]));
    let logger = Logger::new(Config::default(), Box::new(Capture(records.clone()))).unwrap();
    logger.emit(Level::Info, "test", format_args!("before barrier"));
    assert!(logger.flush(Duration::from_secs(1)));
    assert_eq!(records.lock().unwrap().len(), 1);
    let broken = Logger::new(Config::default(), Box::new(Broken)).unwrap();
    broken.emit(Level::Error, "test", format_args!("failure"));
    assert!(!broken.flush(Duration::from_secs(1)));
    let (entered, observed) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let logger = Logger::new(
        Config {
            capacity: 1,
            ..Config::default()
        },
        Box::new(Blocked {
            entered,
            release: blocked,
        }),
    )
    .unwrap();
    logger.emit(Level::Info, "test", format_args!("in sink"));
    observed.recv_timeout(Duration::from_secs(1)).unwrap();
    logger.emit(Level::Info, "test", format_args!("queued"));
    assert!(!logger.flush(Duration::from_millis(10)));
    drop(release);
    assert!(logger.flush(Duration::from_secs(1)));
}

#[test]
fn errors_are_counted_without_recursive_logging() {
    let l = Logger::new(Config::default(), Box::new(Broken)).unwrap();
    l.emit(Level::Error, "test", format_args!("metadata only"));
    wait_until(|| l.stats().io_errors == 1);
    assert_eq!(l.stats().written, 0);
}

struct Capture(Arc<Mutex<Vec<String>>>);
impl Sink for Capture {
    fn write(&mut self, r: &[u8]) -> io::Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(std::str::from_utf8(r).unwrap().to_owned());
        Ok(())
    }
}

#[test]
fn device_file_reports_queue_loss_and_failed_writes_after_recovery() {
    struct Recover {
        entered: mpsc::Sender<()>,
        resume: mpsc::Receiver<()>,
        file: FileSink,
        first: bool,
    }
    impl Sink for Recover {
        fn write(&mut self, r: &[u8]) -> io::Result<()> {
            if self.first {
                self.first = false;
                self.entered.send(()).unwrap();
                self.resume.recv().unwrap();
                Err(io::Error::other("failed record"))
            } else {
                self.file.write(r)
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }
    let path = std::env::temp_dir().join(format!(
        "sx-loss-{}-{}.log",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let (enter, entered) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let l = Logger::new(
        Config {
            capacity: 1,
            ..Config::default()
        },
        Box::new(Recover {
            entered: enter,
            resume: paused,
            file: FileSink::open(&path, DEFAULT_MAX_FILE_BYTES, DEFAULT_KEEP_FILES).unwrap(),
            first: true,
        }),
    )
    .unwrap();
    l.emit(Level::Info, "test", format_args!("first"));
    entered.recv_timeout(Duration::from_secs(1)).unwrap();
    l.emit(Level::Info, "test", format_args!("second"));
    l.emit(Level::Info, "test", format_args!("lost"));
    assert_eq!((l.stats().accepted, l.stats().dropped), (2, 1));
    resume.send(()).unwrap();
    assert!(!l.flush(Duration::from_secs(2)));
    let output = std::fs::read_to_string(&path).unwrap();
    assert!(
        output.contains("logging.loss")
            && output.contains("records_missing queue_full=1 write_errors=1"),
        "{output}"
    );
    let loss = output
        .lines()
        .find(|line| line.contains(" logging.loss mono_ms="))
        .unwrap();
    assert!(loss.contains(" thread=someipx-log-sink - "));
    assert!(loss.contains(&format!(" pid={} ", std::process::id())));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn filtering_dynamic_updates_and_utf8_bounds() {
    let records = Arc::new(Mutex::new(vec![]));
    let l = Logger::new(
        Config {
            filter: FilterConfig {
                level: LevelFilter::Warn,
                target_levels: BTreeMap::from([("network".into(), LevelFilter::Debug)]),
            },
            max_text_bytes: 5,
            ..Config::default()
        },
        Box::new(Capture(records.clone())),
    )
    .unwrap();
    l.emit(Level::Info, "other", format_args!("hidden"));
    l.emit(Level::Debug, "network.sd", format_args!("你好世界"));
    l.emit(Level::Debug, "networking", format_args!("prefix-no-match"));
    assert!(l.flush(Duration::from_secs(1)));
    {
        let r = records.lock().unwrap();
        assert_eq!(r.len(), 1);
        assert!(r[0].ends_with(" truncated=true - 你\n"));
    }
    assert_eq!(l.stats().filtered, 2);
    assert_eq!(l.stats().truncated, 1);

    // Dynamic filter update takes effect immediately.
    l.set_filter(FilterConfig::parse_spec("debug,network.sd=off").unwrap())
        .unwrap();
    l.emit(Level::Debug, "other", format_args!("now"));
    l.emit(Level::Error, "network.sd", format_args!("muted"));
    assert!(l.flush(Duration::from_secs(1)));
    let r = records.lock().unwrap();
    assert_eq!(r.len(), 2);
    assert!(r[1].ends_with(" - now\n"));
}

#[test]
fn priority_channel_never_blocks_and_reports_queue_and_write_loss() {
    struct FailOnceThenCapture {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
        lines: Arc<Mutex<Vec<String>>>,
        first: bool,
    }
    impl Sink for FailOnceThenCapture {
        fn write(&mut self, r: &[u8]) -> io::Result<()> {
            if self.first {
                self.first = false;
                let _ = self.entered.send(());
                let _ = self.release.recv();
                return Err(io::Error::other("priority write failed"));
            }
            self.lines
                .lock()
                .unwrap()
                .push(std::str::from_utf8(r).unwrap().to_owned());
            Ok(())
        }
    }
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let logger = Logger::new(
        Config {
            capacity: 1,
            ..Config::default()
        },
        Box::new(FailOnceThenCapture {
            entered: entered_tx,
            release: release_rx,
            lines: lines.clone(),
            first: true,
        }),
    )
    .unwrap();

    logger.emit_priority(
        Level::Warn,
        resource::RESOURCE_TARGET,
        format_args!("resource_rejected first"),
    );
    entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();

    let start = Instant::now();
    for i in 0..(PRIORITY_CAPACITY + 20) {
        logger.emit_priority(
            Level::Warn,
            resource::RESOURCE_TARGET,
            format_args!("resource_rejected #{i}"),
        );
    }
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(logger.stats().accepted, 1 + PRIORITY_CAPACITY as u64);
    assert_eq!(logger.stats().dropped, 20);
    assert_eq!(logger.stats().priority_dropped, 20);
    assert_eq!(logger.stats().queued, PRIORITY_CAPACITY as u64);

    drop(release_tx);
    assert!(!logger.flush(Duration::from_secs(2)));
    assert_eq!(logger.stats().io_errors, 1);
    let captured = lines.lock().unwrap();
    assert!(captured.iter().any(|line| {
        line.contains("logging.loss")
            && line.contains("records_missing queue_full=20 write_errors=1")
            && line.contains("priority_queue_full=20 cumulative_priority_queue_full=20")
    }));
}

#[test]
fn max_level_reflects_global_and_target_filters() {
    let cases = [
        (LevelFilter::Off, BTreeMap::new(), LevelFilter::Off),
        (LevelFilter::Error, BTreeMap::new(), LevelFilter::Error),
        (LevelFilter::Info, BTreeMap::new(), LevelFilter::Info),
        (
            LevelFilter::Warn,
            BTreeMap::from([("network".into(), LevelFilter::Debug)]),
            LevelFilter::Debug,
        ),
        (
            LevelFilter::Info,
            BTreeMap::from([("noisy".into(), LevelFilter::Error)]),
            LevelFilter::Info,
        ),
        (
            LevelFilter::Error,
            BTreeMap::from([("trace_mod".into(), LevelFilter::Trace)]),
            LevelFilter::Trace,
        ),
    ];
    for (level, target_levels, expected) in cases {
        let logger = Logger::new(
            Config {
                filter: FilterConfig {
                    level,
                    target_levels,
                },
                ..Config::default()
            },
            Box::new(Capture(Arc::new(Mutex::new(Vec::new())))),
        )
        .unwrap();
        assert_eq!(logger.max_level(), expected);
    }
}

#[test]
fn filter_spec_parsing_handles_valid_and_invalid_inputs() {
    let parsed = FilterConfig::parse_spec("warn, network.sd=debug, sdk.call = trace").unwrap();
    assert_eq!(parsed.level, LevelFilter::Warn);
    assert_eq!(parsed.target_levels["network.sd"], LevelFilter::Debug);
    assert_eq!(parsed.target_levels["sdk.call"], LevelFilter::Trace);
    assert!(parsed.matches(Level::Debug, "network.sd"));
    assert!(parsed.matches(Level::Debug, "network.sd.offer"));
    assert!(!parsed.matches(Level::Info, "other"));

    for bad in [
        "",
        "   ",
        "warn,info",
        "bogus",
        "a=",
        "=info",
        "a=bad",
        "info,",
    ] {
        assert!(
            FilterConfig::parse_spec(bad).is_err(),
            "expected err for {bad:?}"
        );
    }
}

#[test]
fn rate_limiter_token_bucket_burst_refill_and_spec_parsing() {
    // Burst of 3 with 500ms steady refill.
    let limiter = RateLimiter::with_rule(RateLimitRule::new(3, 500));
    assert_eq!(limiter.check_at(0), Some(0));
    assert_eq!(limiter.check_at(10), Some(0));
    assert_eq!(limiter.check_at(20), Some(0));
    assert_eq!(limiter.check_at(30), None);
    assert_eq!(limiter.check_at(499), None);
    // 500ms elapsed from bucket start (0): 1 token refilled, reports 2 suppressed.
    assert_eq!(limiter.check_at(500), Some(2));
    assert_eq!(limiter.check_at(501), None);
    // Idle for 2s (>= 3 * 500ms) refills back to full burst=3.
    assert_eq!(limiter.check_at(2500), Some(1));
    assert_eq!(limiter.check_at(2501), Some(0));
    assert_eq!(limiter.check_at(2502), Some(0));
    assert_eq!(limiter.check_at(2503), None);

    // Off disables suppression completely.
    let off = RateLimiter::with_rule(RateLimitRule::OFF);
    for t in 0..50 {
        assert_eq!(off.check_at(t), Some(0));
    }
    assert_eq!(Suppressed(0).to_string(), "");
    assert_eq!(Suppressed(7).to_string(), " suppressed=7");

    // Keyed slots do not mask each other.
    let keyed: KeyedRateLimiter<3> = KeyedRateLimiter::with_rule(RateLimitRule::new(1, 1000));
    assert_eq!(keyed.check_at(0, 100), Some(0));
    assert_eq!(keyed.check_at(1, 100), Some(0));
    assert_eq!(keyed.check_at(0, 200), None);
    assert_eq!(keyed.check_at(99, 200), Some(0)); // out-of-range clamps to last slot
    assert_eq!(keyed.check_at(0, 1100), Some(1));

    // Spec parsing.
    assert_eq!(
        RateLimitConfig::parse_spec("default").unwrap(),
        RateLimitConfig::default()
    );
    assert_eq!(
        RateLimitConfig::parse_spec("off").unwrap(),
        RateLimitConfig::OFF
    );
    assert_eq!(
        RateLimitConfig::parse_spec("15/250ms").unwrap(),
        RateLimitConfig {
            protocol: RateLimitRule::new(15, 250),
            data_path: RateLimitRule::new(15, 250),
        }
    );
    assert_eq!(
        RateLimitConfig::parse_spec("protocol=30/200ms,data=off").unwrap(),
        RateLimitConfig {
            protocol: RateLimitRule::new(30, 200),
            data_path: RateLimitRule::OFF,
        }
    );
    assert_eq!(
        RateLimitConfig::parse_spec("data=12/2s").unwrap(),
        RateLimitConfig {
            protocol: RateLimitRule::DEFAULT_PROTOCOL,
            data_path: RateLimitRule::new(12, 2000),
        }
    );
    for bad in [
        "",
        "   ",
        "0/500ms",
        "10/0ms",
        "10/500",
        "99999/500ms",
        "10/999s",
        "unknown=10/1s",
        "protocol=10/1s,protocol=20/1s",
        "protocol=10/1s,",
    ] {
        assert!(
            RateLimitConfig::parse_spec(bad).is_err(),
            "expected err for {bad:?}"
        );
    }
}

#[test]
fn full_queue_skips_formatting_and_counts_drops_independently_of_priority_queue() {
    struct CountingDisplay(Arc<AtomicUsize>);
    impl fmt::Display for CountingDisplay {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fetch_add(1, Ordering::Relaxed);
            f.write_str("expensive-record")
        }
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let logger = Logger::new(
        Config {
            capacity: 1,
            max_text_bytes: 8,
            ..Config::default()
        },
        Box::new(Blocked {
            entered: entered_tx,
            release: release_rx,
        }),
    )
    .unwrap();

    logger.emit(Level::Info, "test", format_args!("in-sink"));
    entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    logger.emit(Level::Info, "test", format_args!("queued"));
    assert_eq!(logger.stats().accepted, 2);

    let format_calls = Arc::new(AtomicUsize::new(0));
    let payload = CountingDisplay(format_calls.clone());
    for _ in 0..16 {
        logger.emit(Level::Warn, "test", format_args!("{payload}"));
    }
    assert_eq!(format_calls.load(Ordering::Relaxed), 0);
    assert_eq!(logger.stats().dropped, 16);
    assert_eq!(logger.stats().truncated, 0);

    drop(release_tx);
    assert!(logger.flush(Duration::from_secs(1)));
    logger.emit(Level::Warn, "test", format_args!("{payload}"));
    assert!(logger.flush(Duration::from_secs(1)));
    assert_eq!(format_calls.load(Ordering::Relaxed), 1);
    assert_eq!(logger.stats().accepted, 3);
    assert_eq!(logger.stats().truncated, 1);

    let (entered_tx2, entered_rx2) = mpsc::channel();
    let (release_tx2, release_rx2) = mpsc::channel();
    let logger2 = Logger::new(
        Config {
            capacity: 1,
            ..Config::default()
        },
        Box::new(Blocked {
            entered: entered_tx2,
            release: release_rx2,
        }),
    )
    .unwrap();
    logger2.emit_priority(Level::Warn, resource::RESOURCE_TARGET, format_args!("p0"));
    entered_rx2.recv_timeout(Duration::from_secs(1)).unwrap();
    for i in 0..PRIORITY_CAPACITY {
        logger2.emit_priority(Level::Warn, resource::RESOURCE_TARGET, format_args!("p{i}"));
    }
    let normal_calls = Arc::new(AtomicUsize::new(0));
    let normal_payload = CountingDisplay(normal_calls.clone());
    logger2.emit(Level::Info, "test", format_args!("{normal_payload}"));
    assert_eq!(normal_calls.load(Ordering::Relaxed), 1);
    assert_eq!(logger2.stats().dropped, 0);
    drop(release_tx2);
    assert!(logger2.flush(Duration::from_secs(1)));
}
