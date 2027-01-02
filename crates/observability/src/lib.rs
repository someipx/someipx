//! Bounded metadata logging with a single pluggable pipeline.
//!
//! Callers must never include payloads, keys or credentials.
//! Default output writes directly to `stderr` with zero background threads or
//! local files. Explicit rotating files and `someipxd` use a bounded async
//! worker so producers never block on disk or pipe I/O.
pub mod filter;
mod rate_limit;
mod record;
pub mod resource;

pub use filter::{
    FilterConfig, FilterSnapshot, LOG_ENV, MAX_FILTERS, MAX_TARGET_BYTES, level_filter_name,
    parse_level_filter,
};
pub use log::{Level, LevelFilter};
pub use rate_limit::{
    KeyedRateLimiter, LOG_RATE_LIMIT_ENV, RateLimitConfig, RateLimitRule, RateLimitSnapshot,
    RateLimiter, Suppressed, rate_limit, set_rate_limit, set_rate_limit_spec,
};
pub use record::{LogRecord, current_thread_id, monotonic_ms, wall_unix_ms};

use filter::DynamicFilter;
use log::Log;
use record::{LineFormat, with_sanitized};
use serde::Serialize;
use std::{
    cell::Cell,
    collections::VecDeque,
    fmt,
    fs::{File, OpenOptions},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

pub const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MIN_MAX_FILE_BYTES: u64 = 64 * 1024;
pub const DEFAULT_KEEP_FILES: u8 = 3;
pub const MAX_KEEP_FILES: u8 = 64;
pub const FLUSH_TIMEOUT: Duration = Duration::from_millis(250);

const PRIORITY_CAPACITY: usize = 64;
const FILE_BUF_CAPACITY: usize = 8 * 1024;
const DEFAULT_MAX_TEXT_BYTES: usize = 2048;

static SINK_THREADS_SPAWNED: AtomicUsize = AtomicUsize::new(0);

/// Total number of built-in asynchronous log sink threads spawned in this process.
pub fn sink_threads_spawned() -> usize {
    SINK_THREADS_SPAWNED.load(Ordering::Relaxed)
}

/// Process-wide external log callback receiving sanitized metadata records.
pub type LogHandler = Arc<dyn Fn(&LogRecord<'_>) + Send + Sync + 'static>;

#[derive(Clone, Debug)]
pub struct Config {
    pub filter: FilterConfig,
    pub capacity: usize,
    pub max_text_bytes: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            filter: FilterConfig::default(),
            capacity: 1024,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
        }
    }
}

pub trait Sink: Send + 'static {
    fn write(&mut self, line: &[u8]) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct ConsoleSink;
impl Sink for ConsoleSink {
    fn write(&mut self, line: &[u8]) -> io::Result<()> {
        let mut out = io::stderr().lock();
        out.write_all(line)?;
        out.flush()
    }
}

pub struct FileSink {
    writer: Option<BufWriter<File>>,
    path: PathBuf,
    max_bytes: u64,
    keep_files: u8,
    is_regular: bool,
    written_bytes: u64,
}

impl FileSink {
    pub fn open(path: &Path, max_bytes: u64, keep_files: u8) -> io::Result<Self> {
        if max_bytes == 0 || !(1..=MAX_KEEP_FILES).contains(&keep_files) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("log file requires max_bytes > 0 and keep_files 1..={MAX_KEEP_FILES}"),
            ));
        }
        let mut sink = Self {
            writer: None,
            path: path.to_owned(),
            max_bytes,
            keep_files,
            is_regular: false,
            written_bytes: 0,
        };
        sink.reopen()?;
        sink.path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        Ok(sink)
    }

    fn reopen(&mut self) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
                .mode(0o600);
        }
        let file = options
            .open(&self.path)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", self.path.display())))?;
        let meta = file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_fifo() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{}: log file must not be a FIFO", self.path.display()),
                ));
            }
        }
        self.is_regular = meta.is_file();
        self.written_bytes = if self.is_regular { meta.len() } else { 0 };
        self.writer = Some(BufWriter::with_capacity(FILE_BUF_CAPACITY, file));
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.flush()?;
        if self.keep_files == 1 {
            if let Some(w) = &self.writer {
                w.get_ref().set_len(0)?;
            }
            self.written_bytes = 0;
            return Ok(());
        }
        // Stop at the first vacant archive slot so interrupted renames do not discard history.
        let mut last = 0;
        for i in 1..self.keep_files - 1 {
            let archive = self.path.with_added_extension(i.to_string());
            match archive.symlink_metadata() {
                Ok(m) if m.is_file() => last = i,
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "{}: expected regular archive",
                        archive.display()
                    )));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
        self.writer = None;
        for i in (1..=last).rev() {
            std::fs::rename(
                self.path.with_added_extension(i.to_string()),
                self.path.with_added_extension((i + 1).to_string()),
            )?;
        }
        std::fs::rename(&self.path, self.path.with_added_extension("1"))?;
        self.reopen()
    }
}

impl Sink for FileSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() as u64 > self.max_bytes {
            return Err(io::Error::other("record exceeds log file limit"));
        }
        if self.writer.is_none() {
            self.reopen()?;
        }
        if self.is_regular && self.written_bytes.saturating_add(bytes.len() as u64) > self.max_bytes
        {
            self.rotate()?;
        }
        self.writer.as_mut().unwrap().write_all(bytes)?;
        self.written_bytes = self.written_bytes.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.as_mut().map_or(Ok(()), BufWriter::flush)
    }
}

#[derive(Default)]
struct Counters {
    accepted: AtomicU64,
    filtered: AtomicU64,
    dropped: AtomicU64,
    priority_dropped: AtomicU64,
    truncated: AtomicU64,
    written: AtomicU64,
    io_errors: AtomicU64,
    queued: AtomicU64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Stats {
    pub accepted: u64,
    pub filtered: u64,
    pub dropped: u64,
    pub priority_dropped: u64,
    pub truncated: u64,
    pub written: u64,
    pub io_errors: u64,
    pub queued: u64,
}

enum Message {
    Line { bytes: Vec<u8>, urgent: bool },
    Barrier(mpsc::Sender<bool>),
}

struct QueueState {
    priority: VecDeque<Vec<u8>>,
    normal: VecDeque<Message>,
    closed: bool,
}

struct BoundedQueue {
    state: Mutex<QueueState>,
    notify: Condvar,
    normal_cap: usize,
    normal_len: AtomicUsize,
    closed: AtomicBool,
}

impl BoundedQueue {
    fn new(normal_cap: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                priority: VecDeque::new(),
                normal: VecDeque::new(),
                closed: false,
            }),
            notify: Condvar::new(),
            normal_cap,
            normal_len: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        }
    }

    fn normal_full_or_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
            || self.normal_len.load(Ordering::Relaxed) >= self.normal_cap
    }

    fn push_line(&self, bytes: Vec<u8>, urgent: bool, priority: bool, stats: &Counters) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let full = s.closed
            || if priority {
                s.priority.len() >= PRIORITY_CAPACITY
            } else {
                s.normal.len() >= self.normal_cap
            };
        if full {
            drop(s);
            if priority {
                stats.priority_dropped.fetch_add(1, Ordering::Relaxed);
            }
            stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let was_empty = s.priority.is_empty() && s.normal.is_empty();
        if priority {
            s.priority.push_back(bytes);
        } else {
            s.normal.push_back(Message::Line { bytes, urgent });
            self.normal_len.store(s.normal.len(), Ordering::Relaxed);
        }
        stats.queued.fetch_add(1, Ordering::Relaxed);
        stats.accepted.fetch_add(1, Ordering::Relaxed);
        drop(s);
        if was_empty {
            self.notify.notify_one();
        }
    }

    fn push_barrier(&self, tx: mpsc::Sender<bool>) -> Result<(), Option<mpsc::Sender<bool>>> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return Err(None);
        }
        if s.normal.len() >= self.normal_cap {
            return Err(Some(tx));
        }
        let was_empty = s.priority.is_empty() && s.normal.is_empty();
        s.normal.push_back(Message::Barrier(tx));
        self.normal_len.store(s.normal.len(), Ordering::Relaxed);
        drop(s);
        if was_empty {
            self.notify.notify_one();
        }
        Ok(())
    }

    fn pop(&self, stats: &Counters) -> Option<(Message, bool)> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(bytes) = s.priority.pop_front() {
                stats.queued.fetch_sub(1, Ordering::Relaxed);
                return Some((
                    Message::Line {
                        bytes,
                        urgent: true,
                    },
                    !s.priority.is_empty() || !s.normal.is_empty(),
                ));
            }
            if let Some(msg) = s.normal.pop_front() {
                self.normal_len.store(s.normal.len(), Ordering::Relaxed);
                if matches!(msg, Message::Line { .. }) {
                    stats.queued.fetch_sub(1, Ordering::Relaxed);
                }
                return Some((msg, !s.priority.is_empty() || !s.normal.is_empty()));
            }
            if s.closed {
                return None;
            }
            s = self.notify.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct QueueCloser(Arc<BoundedQueue>);
impl Drop for QueueCloser {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        self.0.closed.store(true, Ordering::Relaxed);
        self.0.notify.notify_all();
    }
}

#[derive(Clone)]
pub struct Logger {
    filter: Arc<DynamicFilter>,
    queue: Arc<BoundedQueue>,
    _closer: Arc<QueueCloser>,
    format: Arc<LineFormat>,
    max_text_bytes: usize,
    stats: Arc<Counters>,
}

impl Logger {
    pub fn new(config: Config, sink: Box<dyn Sink>) -> io::Result<Self> {
        if !(1..=65536).contains(&config.capacity) || !(1..=4096).contains(&config.max_text_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "logging limits: capacity 1..65536, text 1..4096 bytes",
            ));
        }
        config.filter.validate()?;
        Self::with_filter(
            Arc::new(DynamicFilter::new(config.filter)),
            config.capacity,
            config.max_text_bytes,
            sink,
        )
    }

    fn with_filter(
        filter: Arc<DynamicFilter>,
        capacity: usize,
        max_text_bytes: usize,
        mut sink: Box<dyn Sink>,
    ) -> io::Result<Self> {
        let queue = Arc::new(BoundedQueue::new(capacity));
        let closer = Arc::new(QueueCloser(queue.clone()));
        let stats = Arc::new(Counters::default());
        let format = Arc::new(LineFormat::new());
        let (wq, ws, wf) = (queue.clone(), stats.clone(), format.clone());
        std::thread::Builder::new()
            .name("someipx-log-sink".into())
            .spawn(move || run_worker(wq, ws, wf, &mut *sink))?;
        SINK_THREADS_SPAWNED.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            filter,
            queue,
            _closer: closer,
            format,
            max_text_bytes,
            stats,
        })
    }

    pub fn enabled_for(&self, level: Level, target: &str) -> bool {
        self.filter.enabled(level, target)
    }

    pub fn set_filter(&self, filter: FilterConfig) -> io::Result<LevelFilter> {
        filter.validate()?;
        Ok(self.filter.update(filter))
    }

    pub fn filter_snapshot(&self) -> FilterSnapshot {
        self.filter.snapshot()
    }

    pub fn max_level(&self) -> LevelFilter {
        self.filter.max_level()
    }

    pub fn emit(&self, level: Level, target: &str, args: fmt::Arguments<'_>) {
        if !self.filter.enabled(level, target) {
            self.stats.filtered.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.emit_accepted(level, target, args);
    }

    fn emit_accepted(&self, level: Level, target: &str, args: fmt::Arguments<'_>) {
        if self.queue.normal_full_or_closed() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.enqueue(level, target, args, false);
    }

    pub fn emit_priority(&self, level: Level, target: &str, args: fmt::Arguments<'_>) {
        self.enqueue(level, target, args, true);
    }

    fn enqueue(&self, level: Level, target: &str, args: fmt::Arguments<'_>, priority: bool) {
        match self
            .format
            .format_args(level, target, args, self.max_text_bytes)
        {
            Ok((line, truncated)) => {
                if truncated {
                    self.stats.truncated.fetch_add(1, Ordering::Relaxed);
                }
                let urgent = priority || matches!(level, Level::Error | Level::Warn);
                self.queue.push_line(line, urgent, priority, &self.stats);
            }
            Err(_) => {
                self.stats.io_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn flush(&self, timeout: Duration) -> bool {
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return false;
        };
        let (mut tx, rx) = mpsc::channel();
        loop {
            match self.queue.push_barrier(tx) {
                Ok(()) => break,
                Err(None) => return false,
                Err(Some(returned)) => tx = returned,
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(1)));
        }
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(false)
    }

    pub fn stats(&self) -> Stats {
        let s = &self.stats;
        Stats {
            accepted: s.accepted.load(Ordering::Relaxed),
            filtered: s.filtered.load(Ordering::Relaxed),
            dropped: s.dropped.load(Ordering::Relaxed),
            priority_dropped: s.priority_dropped.load(Ordering::Relaxed),
            truncated: s.truncated.load(Ordering::Relaxed),
            written: s.written.load(Ordering::Relaxed),
            io_errors: s.io_errors.load(Ordering::Relaxed),
            queued: s.queued.load(Ordering::Relaxed),
        }
    }
}

fn run_worker(
    queue: Arc<BoundedQueue>,
    stats: Arc<Counters>,
    format: Arc<LineFormat>,
    sink: &mut dyn Sink,
) {
    let mut reported = (0, 0, 0);
    let mut last_report: Option<Instant> = None;
    let mut report_loss = |sink: &mut dyn Sink, force: bool| {
        let totals = (
            stats.dropped.load(Ordering::Relaxed),
            stats.io_errors.load(Ordering::Relaxed),
            stats.priority_dropped.load(Ordering::Relaxed),
        );
        if totals == reported
            || (!force && last_report.is_some_and(|t| t.elapsed() < Duration::from_secs(1)))
        {
            return;
        }
        last_report = Some(Instant::now());
        let mut text = format!(
            "records_missing queue_full={} write_errors={} cumulative_queue_full={} cumulative_write_errors={}",
            totals.0 - reported.0,
            totals.1 - reported.1,
            totals.0,
            totals.1
        );
        if totals.2 > reported.2 {
            text.push_str(&format!(
                " priority_queue_full={} cumulative_priority_queue_full={}",
                totals.2 - reported.2,
                totals.2
            ));
        }
        let mut line = Vec::with_capacity(256);
        if format
            .write(&mut line, Level::Warn, "logging.loss", &text, false)
            .and_then(|()| sink.write(&line))
            .and_then(|()| sink.flush())
            .is_ok()
        {
            reported = totals;
        }
    };

    let mut buffered: u64 = 0;
    while let Some((msg, more)) = queue.pop(&stats) {
        match msg {
            Message::Line { bytes, urgent } => {
                if sink.write(&bytes).is_err() {
                    stats.io_errors.fetch_add(buffered + 1, Ordering::Relaxed);
                    buffered = 0;
                    continue;
                }
                buffered += 1;
                if urgent || !more {
                    if sink.flush().is_ok() {
                        stats.written.fetch_add(buffered, Ordering::Relaxed);
                        buffered = 0;
                        report_loss(sink, false);
                    } else {
                        stats.io_errors.fetch_add(buffered, Ordering::Relaxed);
                        buffered = 0;
                    }
                }
            }
            Message::Barrier(reply) => {
                if sink.flush().is_ok() {
                    stats.written.fetch_add(buffered, Ordering::Relaxed);
                } else {
                    stats
                        .io_errors
                        .fetch_add(buffered.max(1), Ordering::Relaxed);
                }
                buffered = 0;
                report_loss(sink, true);
                let _ = reply.send(stats.io_errors.load(Ordering::Relaxed) == 0);
            }
        }
    }
    if sink.flush().is_ok() && buffered > 0 {
        stats.written.fetch_add(buffered, Ordering::Relaxed);
    }
}

impl Log for Logger {
    fn enabled(&self, meta: &log::Metadata<'_>) -> bool {
        self.filter.enabled(meta.level(), meta.target())
    }
    fn log(&self, record: &log::Record<'_>) {
        self.emit(record.level(), record.target(), *record.args());
    }
    fn flush(&self) {
        self.flush(Duration::from_secs(1));
    }
}

// ---------------------------------------------------------------------------
// Unified process-wide dispatcher (shared by daemon, runtime, and SDKs)
// ---------------------------------------------------------------------------

enum Backend {
    Console,
    Async(Logger),
    External(LogHandler),
    RustLogFacade,
}

struct Dispatch {
    filter: Arc<DynamicFilter>,
    format: LineFormat,
    backend: RwLock<Arc<Backend>>,
    owns_log_facade: AtomicBool,
    rust_log_bridge: AtomicBool,
    filtered: AtomicU64,
}

static DISPATCH: OnceLock<Dispatch> = OnceLock::new();
thread_local! { static IN_CALLBACK: Cell<bool> = const { Cell::new(false) }; }

fn dispatch() -> &'static Dispatch {
    DISPATCH.get_or_init(|| Dispatch {
        filter: Arc::new(DynamicFilter::new(FilterConfig::from_env())),
        format: LineFormat::new(),
        backend: RwLock::new(Arc::new(Backend::Console)),
        owns_log_facade: AtomicBool::new(false),
        rust_log_bridge: AtomicBool::new(false),
        filtered: AtomicU64::new(0),
    })
}

fn backend() -> Arc<Backend> {
    dispatch()
        .backend
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn swap_backend(next: Backend) {
    let d = dispatch();
    let is_bridge = matches!(next, Backend::RustLogFacade);
    *d.backend.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
    d.rust_log_bridge.store(is_bridge, Ordering::Release);
}

fn run_guarded(f: impl FnOnce()) {
    if IN_CALLBACK.get() {
        return;
    }
    let prev = IN_CALLBACK.replace(true);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    IN_CALLBACK.set(prev);
}

struct FacadeAdapter;
impl Log for FacadeAdapter {
    fn enabled(&self, meta: &log::Metadata<'_>) -> bool {
        enabled(meta.level(), meta.target())
    }
    fn log(&self, record: &log::Record<'_>) {
        emit(record.level(), record.target(), *record.args());
    }
    fn flush(&self) {
        let _ = flush(Duration::from_secs(1));
    }
}
static FACADE_ADAPTER: FacadeAdapter = FacadeAdapter;

fn emit_inner(level: Level, target: &str, args: fmt::Arguments<'_>, priority: bool) {
    let d = dispatch();
    if !priority && !d.filter.enabled(level, target) {
        d.filtered.fetch_add(1, Ordering::Relaxed);
        return;
    }
    match &*backend() {
        Backend::Async(logger) if priority => logger.emit_priority(level, target, args),
        Backend::Async(logger) => logger.emit_accepted(level, target, args),
        Backend::Console => {
            if let Ok((line, _)) = d
                .format
                .format_args(level, target, args, DEFAULT_MAX_TEXT_BYTES)
            {
                let mut out = io::stderr().lock();
                let _ = out.write_all(&line).and_then(|()| out.flush());
            }
        }
        Backend::External(handler) => {
            run_guarded(|| {
                with_sanitized(level, target, args, DEFAULT_MAX_TEXT_BYTES, |rec| {
                    handler(rec)
                })
            });
        }
        Backend::RustLogFacade => {
            run_guarded(|| {
                with_sanitized(level, target, args, DEFAULT_MAX_TEXT_BYTES, |rec| {
                    if rec.truncated {
                        log::log!(target: rec.target, rec.level, "truncated=true {}", rec.message);
                    } else {
                        log::log!(target: rec.target, rec.level, "{}", rec.message);
                    }
                })
            });
        }
    }
}

pub fn enabled(level: Level, target: &str) -> bool {
    let d = dispatch();
    if !d.filter.enabled(level, target) {
        return false;
    }
    if d.rust_log_bridge.load(Ordering::Acquire) {
        return log::logger()
            .enabled(&log::Metadata::builder().level(level).target(target).build());
    }
    true
}

pub fn emit(level: Level, target: &str, args: fmt::Arguments<'_>) {
    emit_inner(level, target, args, false);
}
pub fn emit_priority(level: Level, target: &str, args: fmt::Arguments<'_>) {
    emit_inner(level, target, args, true);
}
pub fn error(target: &str, args: fmt::Arguments<'_>) {
    emit(Level::Error, target, args);
}
pub fn warn(target: &str, args: fmt::Arguments<'_>) {
    emit(Level::Warn, target, args);
}
pub fn info(target: &str, args: fmt::Arguments<'_>) {
    emit(Level::Info, target, args);
}
pub fn debug(target: &str, args: fmt::Arguments<'_>) {
    emit(Level::Debug, target, args);
}
pub fn trace(target: &str, args: fmt::Arguments<'_>) {
    emit(Level::Trace, target, args);
}

pub fn set_filter(filter: FilterConfig) -> io::Result<()> {
    filter.validate()?;
    let d = dispatch();
    let max = d.filter.update(filter);
    if d.owns_log_facade.load(Ordering::Acquire) {
        log::set_max_level(max);
    }
    Ok(())
}

pub fn set_level(level: LevelFilter) {
    let _ = set_filter(FilterConfig::with_level(level));
}
pub fn set_filter_spec(spec: &str) -> io::Result<()> {
    set_filter(FilterConfig::parse_spec(spec)?)
}
pub fn filter_snapshot() -> FilterSnapshot {
    dispatch().filter.snapshot()
}

pub fn set_external_handler(handler: LogHandler) {
    swap_backend(Backend::External(handler));
}
pub fn clear_external_handler() {
    swap_backend(Backend::Console);
}
pub fn use_rust_log_facade() -> io::Result<()> {
    if dispatch().owns_log_facade.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot bridge to Rust log facade while someipx owns the global log logger",
        ));
    }
    swap_backend(Backend::RustLogFacade);
    Ok(())
}

pub fn set_file_sink(path: &Path, max_bytes: u64, keep_files: u8) -> io::Result<()> {
    if max_bytes < MIN_MAX_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("log max_bytes must be at least {MIN_MAX_FILE_BYTES}"),
        ));
    }
    let sink = FileSink::open(path, max_bytes, keep_files)?;
    let defaults = Config::default();
    let d = dispatch();
    let logger = Logger::with_filter(
        Arc::clone(&d.filter),
        defaults.capacity,
        defaults.max_text_bytes,
        Box::new(sink),
    )?;
    d.filtered.store(0, Ordering::Relaxed);
    swap_backend(Backend::Async(logger));
    Ok(())
}

/// Bind the Rust `log` crate facade to the unified process dispatcher.
pub fn install_log_facade() -> io::Result<()> {
    let d = dispatch();
    if d.owns_log_facade
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(io::Error::other("global log facade already installed"));
    }
    if log::set_logger(&FACADE_ADAPTER).is_err() {
        d.owns_log_facade.store(false, Ordering::Release);
        return Err(io::Error::other("global log facade already installed"));
    }
    log::set_max_level(d.filter.max_level());
    Ok(())
}

/// Install an async `Logger` as the active backend and bind the Rust `log` facade.
pub fn install_global(mut logger: Logger) -> io::Result<()> {
    let filter_cfg = logger.filter.clone_config();
    install_log_facade()?;
    let d = dispatch();
    let max = d.filter.update(filter_cfg);
    logger.filter = Arc::clone(&d.filter);
    d.filtered.store(0, Ordering::Relaxed);
    swap_backend(Backend::Async(logger));
    log::set_max_level(max);
    Ok(())
}

/// Swap the active backend to an async `Logger` (assuming the facade is already bound
/// or used directly via `emit`), sharing the single process-wide `DynamicFilter`.
pub fn set_async_logger(mut logger: Logger) {
    let filter_cfg = logger.filter.clone_config();
    let d = dispatch();
    let max = d.filter.update(filter_cfg);
    logger.filter = Arc::clone(&d.filter);
    d.filtered.store(0, Ordering::Relaxed);
    swap_backend(Backend::Async(logger));
    if d.owns_log_facade.load(Ordering::Acquire) {
        log::set_max_level(max);
    }
}

/// Returns `true` when an external log handler or host Rust `log` facade is active.
pub fn has_external_backend() -> bool {
    matches!(&*backend(), Backend::External(_) | Backend::RustLogFacade)
}

pub fn flush(timeout: Duration) -> bool {
    match &*backend() {
        Backend::Async(logger) => logger.flush(timeout),
        Backend::Console => io::stderr().flush().is_ok(),
        Backend::External(_) => true,
        Backend::RustLogFacade => {
            log::logger().flush();
            true
        }
    }
}

pub fn stats() -> Option<Stats> {
    let d = dispatch();
    match &*backend() {
        Backend::Async(logger) => {
            let mut stats = logger.stats();
            stats.filtered += d.filtered.load(Ordering::Relaxed);
            Some(stats)
        }
        _ => None,
    }
}

pub fn resource_rejected(args: fmt::Arguments<'_>) {
    emit_priority(Level::Warn, resource::RESOURCE_TARGET, args);
}
pub fn resource_recovered(args: fmt::Arguments<'_>) {
    emit_priority(Level::Info, resource::RESOURCE_TARGET, args);
}

#[cfg(test)]
#[path = "internal_tests/observability_tests.rs"]
mod tests;
