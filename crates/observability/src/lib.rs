//! Bounded metadata logging. Callers must never include payloads, keys or credentials.
//! Producers never wait for a sink. A permanently blocked sink's worker is detached,
//! not joined on Drop. Explicit flush waits for a FIFO barrier with a deadline.
pub mod application;
mod record;
pub mod resource;
pub use log::Level;
use log::Log;
use record::LineFormat;
pub use record::current_thread_id;
mod storage;
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    fs::{File, OpenOptions},
    io::{self, Write},
    net::{SocketAddr, UdpSocket},
    path::Path,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
pub use storage::FilePolicy;

static SINK_THREADS_SPAWNED: AtomicUsize = AtomicUsize::new(0);

/// Total number of built-in asynchronous log sink threads spawned in this process.
pub fn sink_threads_spawned() -> usize {
    SINK_THREADS_SPAWNED.load(Ordering::Relaxed)
}

const PRIORITY_CAPACITY: usize = 64;

#[derive(Clone, Debug)]
pub struct Config {
    pub level: Level,
    pub capacity: usize,
    pub max_text_bytes: usize,
    /// Longest matching target prefix overrides the global level.
    pub target_levels: BTreeMap<String, Level>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            level: Level::Info,
            capacity: 1024,
            max_text_bytes: 2048,
            target_levels: BTreeMap::new(),
        }
    }
}
pub trait Sink: Send + 'static {
    fn write(&mut self, line: &[u8]) -> io::Result<()>;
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
    file: Option<File>,
    path: std::path::PathBuf,
    max_bytes: u64,
    keep_files: u8,
    name_lock: Option<File>,
}
impl FileSink {
    fn open(path: &Path, max_bytes: u64, keep_files: u8, lock: Option<File>) -> io::Result<Self> {
        let automatic = lock.is_some();
        let file = Self::open_append(path, automatic).map_err(|error| {
            io::Error::new(error.kind(), format!("{}: {error}", path.display()))
        })?;
        let sink = Self {
            file: Some(file),
            // Automatic names are absolute and opened without following symlinks.
            // Do not resolve the file again: rotation must stay under this name.
            path: if automatic {
                path.to_owned()
            } else {
                path.canonicalize()?
            },
            max_bytes,
            keep_files,
            name_lock: lock,
        };
        // When the configured retention shrinks, remove this writer's surplus
        // generations even if it does not fill another file before the next reboot.
        if automatic {
            for index in keep_files..storage::MAX_FILES {
                match std::fs::remove_file(sink.path.with_added_extension(index.to_string())) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(sink)
    }
    fn open_append(path: &Path, automatic: bool) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        // A FIFO without a reader would otherwise block startup before the
        // asynchronous logging worker exists. Check the opened descriptor,
        // not the path, so symlinks and path replacement cannot bypass this.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .custom_flags(
                    libc::O_NONBLOCK
                        | libc::O_CLOEXEC
                        | if automatic { libc::O_NOFOLLOW } else { 0 },
                )
                .mode(0o600);
        }
        let file = options.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if file.metadata()?.file_type().is_fifo() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "log file must not be a FIFO",
                ));
            }
        }
        if automatic && !file.metadata()?.is_file() {
            return Err(io::Error::other(
                "automatic log destination must be a regular file",
            ));
        }
        Ok(file)
    }
}
impl Sink for FileSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() as u64 > self.max_bytes {
            return Err(io::Error::other("record exceeds log file limit"));
        }
        // After a successful rename but failed reopen, retry only the reopen.
        // Never overwrite the last complete archive with an empty file.
        if self.file.is_none() {
            self.file = Some(Self::open_append(&self.path, self.name_lock.is_some())?);
        }
        let meta = self.file.as_ref().unwrap().metadata()?;
        if meta.is_file() && meta.len().saturating_add(bytes.len() as u64) > self.max_bytes {
            if self.keep_files == 1 {
                self.file.as_ref().unwrap().set_len(0)?;
            } else {
                // Stop at the first vacant generation. A previous run can have
                // stopped between renames; shifting entries beyond that gap would
                // discard history even though the archive isn't full.
                let mut last = 0;
                for index in 1..self.keep_files - 1 {
                    let path = self.path.with_added_extension(index.to_string());
                    match path.symlink_metadata() {
                        Ok(meta) if meta.is_file() => last = index,
                        Ok(_) => {
                            return Err(io::Error::other(format!(
                                "{}: expected regular archive",
                                path.display()
                            )));
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                        Err(e) => return Err(e),
                    }
                }
                for index in (1..=last).rev() {
                    std::fs::rename(
                        self.path.with_added_extension(index.to_string()),
                        self.path.with_added_extension((index + 1).to_string()),
                    )?;
                }
                std::fs::rename(&self.path, self.path.with_added_extension("1"))?;
                self.file = None;
                self.file = Some(Self::open_append(&self.path, self.name_lock.is_some())?);
            }
        }
        let file = self.file.as_mut().unwrap();
        file.write_all(bytes)?;
        file.flush()
    }
}
pub struct UdpSink {
    socket: UdpSocket,
    destination: SocketAddr,
}
impl UdpSink {
    pub fn new(destination: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(if destination.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            destination,
        })
    }
}
impl Sink for UdpSink {
    fn write(&mut self, line: &[u8]) -> io::Result<()> {
        self.socket.send_to(line, self.destination).map(|_| ())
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
    Line(Vec<u8>),
    Barrier(mpsc::Sender<bool>),
}
enum TryPushError {
    Full(Message),
    Closed,
}
struct QueueState {
    priority: VecDeque<Vec<u8>>,
    normal: VecDeque<Message>,
    closed: bool,
}
struct SharedQueue {
    state: Mutex<QueueState>,
    notify: Condvar,
    normal_capacity: usize,
    priority_capacity: usize,
    normal_len: AtomicUsize,
    closed: AtomicBool,
}
impl SharedQueue {
    fn new(normal_capacity: usize, priority_capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                priority: VecDeque::new(),
                normal: VecDeque::new(),
                closed: false,
            }),
            notify: Condvar::new(),
            normal_capacity,
            priority_capacity,
            normal_len: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        }
    }
    fn normal_appears_full_or_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
            || self.normal_len.load(Ordering::Relaxed) >= self.normal_capacity
    }
    fn try_send_normal_line(&self, line: Vec<u8>, stats: &Counters) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed || state.normal.len() >= self.normal_capacity {
            drop(state);
            stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        state.normal.push_back(Message::Line(line));
        self.normal_len.store(state.normal.len(), Ordering::Relaxed);
        stats.queued.fetch_add(1, Ordering::Relaxed);
        stats.accepted.fetch_add(1, Ordering::Relaxed);
        drop(state);
        self.notify.notify_one();
    }
    fn try_send_priority(&self, line: Vec<u8>, stats: &Counters) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed || state.priority.len() >= self.priority_capacity {
            drop(state);
            stats.priority_dropped.fetch_add(1, Ordering::Relaxed);
            stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        state.priority.push_back(line);
        stats.queued.fetch_add(1, Ordering::Relaxed);
        stats.accepted.fetch_add(1, Ordering::Relaxed);
        drop(state);
        self.notify.notify_one();
    }
    fn try_send_barrier(&self, barrier: Message) -> Result<(), TryPushError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err(TryPushError::Closed);
        }
        if state.normal.len() >= self.normal_capacity {
            return Err(TryPushError::Full(barrier));
        }
        state.normal.push_back(barrier);
        self.normal_len.store(state.normal.len(), Ordering::Relaxed);
        drop(state);
        self.notify.notify_one();
        Ok(())
    }
    fn recv(&self, stats: &Counters) -> Option<Message> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            // Drain the reserved emergency queue before ordinary traffic so a
            // saturated normal queue cannot starve fault-triggered diagnostics.
            if let Some(line) = state.priority.pop_front() {
                stats.queued.fetch_sub(1, Ordering::Relaxed);
                return Some(Message::Line(line));
            }
            if let Some(message) = state.normal.pop_front() {
                self.normal_len.store(state.normal.len(), Ordering::Relaxed);
                if matches!(message, Message::Line(_)) {
                    stats.queued.fetch_sub(1, Ordering::Relaxed);
                }
                return Some(message);
            }
            if state.closed {
                return None;
            }
            state = self.notify.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}
struct QueueCloser(Arc<SharedQueue>);
impl Drop for QueueCloser {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        self.0.closed.store(true, Ordering::Relaxed);
        drop(state);
        self.0.notify.notify_all();
    }
}
#[derive(Clone)]
pub struct Logger {
    backend: Arc<env_logger::Logger>,
    queue: Arc<SharedQueue>,
    _closer: Arc<QueueCloser>,
    format: Arc<LineFormat>,
    max_text_bytes: usize,
    stats: Arc<Counters>,
}
/// Truncate at a UTF-8 boundary without ever allocating a full formatted record.
fn prefix(s: &str, max: usize) -> &str {
    let mut n = s.len().min(max);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}
struct LimitedText {
    text: String,
    limit: usize,
}
impl std::fmt::Write for LimitedText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let part = prefix(s, self.limit - self.text.len());
        self.text.push_str(part);
        if part.len() == s.len() {
            Ok(())
        } else {
            Err(std::fmt::Error)
        }
    }
}
// env_logger delivers one complete, already formatted event to this pipe.
// The caller never writes to the device or waits for the disk worker.
struct QueueWriter {
    queue: Arc<SharedQueue>,
    stats: Arc<Counters>,
}
impl Write for QueueWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.queue.try_send_normal_line(bytes.to_vec(), &self.stats);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Logger {
    pub fn new(config: Config, mut sink: Box<dyn Sink>) -> io::Result<Self> {
        if !(1..=65536).contains(&config.capacity)
            || !(1..=4096).contains(&config.max_text_bytes)
            || config.target_levels.len() > 128
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "logging limits: capacity 1..65536, text 1..4096 bytes, filters <=128",
            ));
        }
        let queue = Arc::new(SharedQueue::new(config.capacity, PRIORITY_CAPACITY));
        let closer = Arc::new(QueueCloser(queue.clone()));
        let worker_queue = queue.clone();
        let stats = Arc::new(Counters::default());
        let worker_stats = stats.clone();
        let format = Arc::new(LineFormat::new());
        let loss_format = format.clone();
        let worker_format = format.clone();
        std::thread::Builder::new()
            .name("someipx-log-sink".into())
            .spawn(move || {
                let mut reported = (0, 0, 0);
                let mut last_report = None;
                // Write loss summaries from the sink thread, never back into its
                // own full queue. Retry on recovery; rate-limit a sustained flood.
                let mut report_loss = |sink: &mut dyn Sink, force: bool| {
                    let totals = (
                        worker_stats.dropped.load(Ordering::Relaxed),
                        worker_stats.io_errors.load(Ordering::Relaxed),
                        worker_stats.priority_dropped.load(Ordering::Relaxed),
                    );
                    if totals == reported
                        || (!force
                            && last_report
                                .is_some_and(|t: Instant| t.elapsed() < Duration::from_secs(1)))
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
                    let mut line = Vec::new();
                    let result =
                        loss_format.write(&mut line, Level::Warn, "logging.loss", &text, false);
                    if result.and_then(|()| sink.write(&line)).is_ok() {
                        reported = totals;
                    }
                };
                while let Some(message) = worker_queue.recv(&worker_stats) {
                    match message {
                        Message::Line(line) => {
                            if sink.write(&line).is_ok() {
                                worker_stats.written.fetch_add(1, Ordering::Relaxed);
                                report_loss(&mut *sink,false);
                            } else {
                                worker_stats.io_errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Message::Barrier(reply) => {
                            report_loss(&mut *sink,true);
                            let _ = reply.send(worker_stats.io_errors.load(Ordering::Relaxed) == 0);
                        }
                    }
                }
            })?;
        SINK_THREADS_SPAWNED.fetch_add(1, Ordering::Relaxed);
        let mut builder = env_logger::Builder::new();
        builder.filter_level(config.level.to_level_filter());
        for (prefix, level) in config.target_levels {
            builder.filter_module(&prefix, level.to_level_filter());
        }
        let format_stats = stats.clone();
        builder.format(move |buf, rec| {
            let mut output = LimitedText {
                text: String::new(),
                limit: config.max_text_bytes,
            };
            let truncated =
                std::fmt::write(&mut output, *rec.args()).is_err() || rec.target().len() > 128;
            if truncated {
                format_stats.truncated.fetch_add(1, Ordering::Relaxed);
            }
            worker_format.write(
                buf,
                rec.level(),
                prefix(rec.target(), 128),
                &output.text,
                truncated,
            )
        });
        builder.target(env_logger::Target::Pipe(Box::new(QueueWriter {
            queue: queue.clone(),
            stats: stats.clone(),
        })));
        Ok(Self {
            backend: Arc::new(builder.build()),
            queue,
            _closer: closer,
            format,
            max_text_bytes: config.max_text_bytes,
            stats,
        })
    }
    fn emit(&self, level: Level, target: &str, args: std::fmt::Arguments<'_>) {
        self.log(
            &log::Record::builder()
                .level(level)
                .target(target)
                .args(args)
                .build(),
        );
    }
    /// Enqueue a fault-triggered diagnostic record on the reserved priority queue,
    /// bypassing level filters and ordinary queue saturation without blocking.
    pub fn emit_priority(&self, level: Level, target: &str, args: std::fmt::Arguments<'_>) {
        let mut output = LimitedText {
            text: String::new(),
            limit: self.max_text_bytes,
        };
        let truncated = std::fmt::write(&mut output, args).is_err() || target.len() > 128;
        if truncated {
            self.stats.truncated.fetch_add(1, Ordering::Relaxed);
        }
        let mut line = Vec::new();
        if self
            .format
            .write(
                &mut line,
                level,
                prefix(target, 128),
                &output.text,
                truncated,
            )
            .is_err()
        {
            self.stats.io_errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.queue.try_send_priority(line, &self.stats);
    }
    /// Wait for records preceding this barrier, including an in-progress sink write.
    /// Returns false on any sink error or deadline; never joins a blocked sink.
    pub fn flush(&self, timeout: Duration) -> bool {
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return false;
        };
        let (tx, rx) = mpsc::channel();
        let mut barrier = Message::Barrier(tx);
        loop {
            match self.queue.try_send_barrier(barrier) {
                Ok(()) => break,
                Err(TryPushError::Closed) => return false,
                Err(TryPushError::Full(message)) => barrier = message,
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
    /// Highest log level accepted by the configured global and per-target filters.
    pub fn max_level(&self) -> log::LevelFilter {
        self.backend.filter()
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
impl log::Log for Logger {
    fn enabled(&self, meta: &log::Metadata<'_>) -> bool {
        self.backend.enabled(meta)
    }
    fn log(&self, record: &log::Record<'_>) {
        if !self.backend.enabled(record.metadata()) {
            self.stats.filtered.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Avoid formatting and buffer allocations when the normal queue already
        // appears full; `try_send_normal_line` re-checks under the queue lock.
        if self.queue.normal_appears_full_or_closed() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.backend.log(record);
    }
    fn flush(&self) {
        self.flush(Duration::from_secs(1));
    }
}
static GLOBAL: OnceLock<Logger> = OnceLock::new();
pub fn install_global(logger: Logger) -> io::Result<()> {
    let max_level = logger.max_level();
    GLOBAL
        .set(logger)
        .map_err(|_| io::Error::other("logger already installed"))?;
    log::set_logger(GLOBAL.get().unwrap())
        .map_err(|_| io::Error::other("global log facade already installed"))?;
    log::set_max_level(max_level);
    Ok(())
}
pub fn flush(timeout: Duration) -> bool {
    GLOBAL.get().is_none_or(|logger| logger.flush(timeout))
}
pub fn stats() -> Option<Stats> {
    GLOBAL.get().map(Logger::stats)
}
pub fn resource_rejected(args: std::fmt::Arguments<'_>) {
    if let Some(logger) = GLOBAL.get() {
        logger.emit_priority(Level::Warn, resource::RESOURCE_TARGET, args);
    }
    application::resource_rejected(args);
}
pub fn resource_recovered(args: std::fmt::Arguments<'_>) {
    if let Some(logger) = GLOBAL.get() {
        logger.emit_priority(Level::Info, resource::RESOURCE_TARGET, args);
    }
    application::resource_recovered(args);
}
#[cfg(test)]
#[path = "internal_tests/observability_tests.rs"]
mod tests;
