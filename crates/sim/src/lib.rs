//! Shared deterministic simulation primitives for tests and fuzz targets.
//!
//! This crate is strictly a test/fuzz dependency and must never appear in any
//! production crate's `[dependencies]`. It provides seeded PRNG, virtual
//! microsecond monotonic time, deterministic event scheduling with configurable
//! simultaneous-event tie breaking, structured trace capture, and failing-seed
//! replay formatting.

use someipx_protocol::time::{MonoDuration, MonoTime};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

pub mod model;
pub mod oracle;
pub mod scenario;
pub mod shrink;
pub mod world;

/// Deterministic SplitMix64 PRNG for reproducible simulations.
#[derive(Clone, Debug)]
pub struct Prng {
    seed: u64,
    state: u64,
}

impl Prng {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            state: seed ^ 0x9e37_79b9_7f4a_7c15,
        }
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn range(&mut self, upper: usize) -> usize {
        assert!(upper > 0, "Prng::range upper bound must be positive");
        (self.next_u64() as usize) % upper
    }

    /// Inclusive unbiased integer sample within `[min, max]`.
    pub fn range_inclusive_u64(&mut self, min: u64, max: u64) -> u64 {
        assert!(min <= max, "Prng::range_inclusive_u64 requires min <= max");
        if min == max {
            return min;
        }
        let width = max - min;
        if width == u64::MAX {
            return self.next_u64();
        }
        let span = width + 1;
        let limit = u64::MAX - (u64::MAX % span);
        loop {
            let value = self.next_u64();
            if value < limit {
                return min + (value % span);
            }
        }
    }

    pub fn bool_pct(&mut self, pct: u32) -> bool {
        (self.next_u64() % 100) < u64::from(pct)
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        if items.len() <= 1 {
            return;
        }
        for i in (1..items.len()).rev() {
            let j = self.range(i + 1);
            items.swap(i, j);
        }
    }
}

/// Policy controlling how simultaneous events scheduled at the exact same
/// [`MonoTime`] are ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TieOrder {
    /// Earlier-scheduled event fires first.
    Fifo,
    /// Later-scheduled event fires first.
    Lifo,
    /// Deterministic seeded permutation among simultaneous events.
    Seeded(u64),
}

impl TieOrder {
    pub fn label(self) -> String {
        match self {
            Self::Fifo => "fifo".to_owned(),
            Self::Lifo => "lifo".to_owned(),
            Self::Seeded(seed) => format!("seeded:0x{seed:016x}"),
        }
    }

    pub fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.eq_ignore_ascii_case("fifo") {
            Ok(Self::Fifo)
        } else if trimmed.eq_ignore_ascii_case("lifo") {
            Ok(Self::Lifo)
        } else if let Some(rest) = trimmed
            .strip_prefix("seeded:")
            .or_else(|| trimmed.strip_prefix("SEEDED:"))
        {
            parse_seed(rest).map(Self::Seeded)
        } else {
            Err(format!(
                "invalid SOMEIPX_SIM_TIE_ORDER '{trimmed}' (expected fifo, lifo, or seeded:<u64>)"
            ))
        }
    }
}

pub fn parse_seed(raw: &str) -> Result<u64, String> {
    let cleaned: String = raw.trim().chars().filter(|&c| c != '_').collect();
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex seed '{raw}': {e}"))
    } else {
        cleaned
            .parse::<u64>()
            .map_err(|e| format!("invalid decimal seed '{raw}': {e}"))
    }
}

/// Environment-driven simulation sweep and single-seed replay configuration.
///
/// Recognizes:
/// - `SOMEIPX_SIM_SEEDS`: number of seeds to run during a sweep
/// - `SOMEIPX_SIM_STEPS`: number of steps per seed
/// - `SOMEIPX_SIM_REPLAY_SEED`: replay one exact failing seed (`0x...` or decimal)
/// - `SOMEIPX_SIM_TIE_ORDER`: `fifo` (default), `lifo`, or `seeded:<seed>`
/// - `SOMEIPX_SIM_REPLAY_FILE`: optional path to a concrete serialized scenario file
/// - `SOMEIPX_SIM_DUMP_TRACE`: set to `1`/`true` to emit full structured trace lines
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimConfig {
    pub seed_count: usize,
    pub steps: usize,
    pub replay_seed: Option<u64>,
    pub tie_order: TieOrder,
}

impl SimConfig {
    pub fn replay_file_from_env() -> Option<String> {
        match std::env::var("SOMEIPX_SIM_REPLAY_FILE") {
            Ok(val) if !val.trim().is_empty() => Some(val),
            _ => None,
        }
    }

    pub fn dump_trace_from_env() -> bool {
        matches!(
            std::env::var("SOMEIPX_SIM_DUMP_TRACE")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("1" | "true" | "TRUE" | "yes" | "YES")
        )
    }
    pub fn from_env(default_seeds: usize, default_steps: usize) -> Self {
        let seed_count = match std::env::var("SOMEIPX_SIM_SEEDS") {
            Ok(val) => val
                .parse::<usize>()
                .expect("SOMEIPX_SIM_SEEDS must be a positive usize")
                .max(1),
            Err(std::env::VarError::NotPresent) => default_seeds.max(1),
            Err(err) => panic!("{err}"),
        };
        let steps = match std::env::var("SOMEIPX_SIM_STEPS") {
            Ok(val) => val
                .parse::<usize>()
                .expect("SOMEIPX_SIM_STEPS must be a positive usize")
                .max(1),
            Err(std::env::VarError::NotPresent) => default_steps.max(1),
            Err(err) => panic!("{err}"),
        };
        let replay_seed = match std::env::var("SOMEIPX_SIM_REPLAY_SEED") {
            Ok(val) if !val.trim().is_empty() => {
                Some(parse_seed(&val).expect("SOMEIPX_SIM_REPLAY_SEED must be a u64"))
            }
            Ok(_) | Err(std::env::VarError::NotPresent) => None,
            Err(err) => panic!("{err}"),
        };
        let tie_order = match std::env::var("SOMEIPX_SIM_TIE_ORDER") {
            Ok(val) if !val.trim().is_empty() => {
                TieOrder::parse(&val).expect("invalid SOMEIPX_SIM_TIE_ORDER")
            }
            Ok(_) | Err(std::env::VarError::NotPresent) => TieOrder::Fifo,
            Err(err) => panic!("{err}"),
        };
        Self {
            seed_count,
            steps,
            replay_seed,
            tie_order,
        }
    }

    pub fn seeds(&self, base_seed: u64, stride: u64) -> Vec<u64> {
        if let Some(seed) = self.replay_seed {
            vec![seed]
        } else {
            (0..self.seed_count)
                .map(|idx| base_seed.wrapping_add((idx as u64).wrapping_mul(stride)))
                .collect()
        }
    }
}

/// Owned deterministic virtual monotonic clock with microsecond precision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtualClock {
    now: MonoTime,
}

impl VirtualClock {
    pub const fn new() -> Self {
        Self {
            now: MonoTime::ZERO,
        }
    }

    pub const fn at(now: MonoTime) -> Self {
        Self { now }
    }

    #[inline]
    pub const fn now(&self) -> MonoTime {
        self.now
    }

    #[inline]
    pub const fn now_us(&self) -> u64 {
        self.now.as_micros()
    }

    #[inline]
    pub const fn now_ms(&self) -> u64 {
        self.now.as_millis()
    }

    pub fn advance(&mut self, delta: MonoDuration) -> MonoTime {
        self.now = self.now.saturating_add(delta);
        self.now
    }

    pub fn advance_checked(&mut self, delta: MonoDuration) -> Option<MonoTime> {
        let next = self.now.checked_add(delta)?;
        self.now = next;
        Some(next)
    }

    pub fn advance_us(&mut self, delta_us: u64) -> MonoTime {
        self.advance(MonoDuration::from_micros(delta_us))
    }

    pub fn advance_ms(&mut self, delta_ms: u64) -> MonoTime {
        self.advance(MonoDuration::saturating_from_millis(delta_ms))
    }

    pub fn advance_to(&mut self, target: MonoTime) {
        assert!(
            target >= self.now,
            "VirtualClock cannot move backwards: now={} target={}",
            self.now,
            target
        );
        self.now = target;
    }
}

/// Thread-safe virtual microsecond clock with an `Instant` adapter for components
/// not yet migrated off `std::time::Instant` (such as `someipx-runtime` prior to Stage 3).
#[derive(Clone, Debug)]
pub struct SharedVirtualClock {
    micros: Arc<AtomicU64>,
}

impl Default for SharedVirtualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedVirtualClock {
    pub fn new() -> Self {
        Self {
            micros: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn now(&self) -> MonoTime {
        MonoTime::from_micros(self.micros.load(Ordering::Acquire))
    }

    pub fn now_ms(&self) -> u64 {
        self.now().as_millis()
    }

    pub fn advance(&self, delta: MonoDuration) -> MonoTime {
        let mut current = self.micros.load(Ordering::Acquire);
        loop {
            let next = current.saturating_add(delta.as_micros());
            match self.micros.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return MonoTime::from_micros(next),
                Err(actual) => current = actual,
            }
        }
    }

    pub fn advance_ms(&self, delta_ms: u64) -> MonoTime {
        self.advance(MonoDuration::saturating_from_millis(delta_ms))
    }

    pub fn advance_us(&self, delta_us: u64) -> MonoTime {
        self.advance(MonoDuration::from_micros(delta_us))
    }

    pub fn instant_adapter(&self, base: Instant) -> Arc<dyn Fn() -> Instant + Send + Sync> {
        let reader = Arc::clone(&self.micros);
        Arc::new(move || base + Duration::from_micros(reader.load(Ordering::Acquire)))
    }
}

/// Unique handle identifying one scheduled event in [`EventQueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId(pub u64);

/// Event dequeued from [`EventQueue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledEvent<E> {
    pub id: EventId,
    pub at: MonoTime,
    /// Chosen tie-order key used to break ties among events scheduled at `at`.
    pub tie_key: u64,
    pub payload: E,
}

/// Stateless 64-bit SplitMix64 mixing function for order-independent tie hashing
/// and deterministic payload fingerprints.
#[inline]
pub const fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Deterministic FNV-1a 64-bit digest of arbitrary wire/application payload bytes
/// for payload-sensitive simulation trace comparison.
#[inline]
pub fn payload_digest(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Deterministic priority queue for virtual-time events with explicit tie-breaking,
/// cancellation, and simultaneous-event permutation support.
pub struct EventQueue<E> {
    tie_order: TieOrder,
    tie_seed: u64,
    tie_rng: Prng,
    next_id: u64,
    next_seq: u64,
    entries: BTreeMap<(MonoTime, u64, u64), ScheduledEvent<E>>,
    index: BTreeMap<EventId, (MonoTime, u64, u64)>,
}

impl<E> EventQueue<E> {
    pub fn new(tie_order: TieOrder) -> Self {
        let rng_seed = match tie_order {
            TieOrder::Seeded(seed) => seed,
            TieOrder::Fifo | TieOrder::Lifo => 0,
        };
        Self {
            tie_order,
            tie_seed: rng_seed,
            tie_rng: Prng::new(rng_seed),
            next_id: 1,
            next_seq: 0,
            entries: BTreeMap::new(),
            index: BTreeMap::new(),
        }
    }

    pub fn tie_order(&self) -> TieOrder {
        self.tie_order
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn next_deadline(&self) -> Option<MonoTime> {
        self.entries.keys().next().map(|(at, _, _)| *at)
    }

    pub fn schedule(&mut self, at: MonoTime, payload: E) -> EventId {
        let id = EventId(self.next_id);
        self.next_id = self.next_id.checked_add(1).expect("EventId overflow");
        let seq = self.next_seq;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .expect("EventQueue seq overflow");
        let tie = match self.tie_order {
            TieOrder::Fifo => seq,
            TieOrder::Lifo => u64::MAX - seq,
            TieOrder::Seeded(_) => self.tie_rng.next_u64(),
        };
        let key = (at, tie, id.0);
        self.entries.insert(
            key,
            ScheduledEvent {
                id,
                at,
                tie_key: tie,
                payload,
            },
        );
        self.index.insert(id, key);
        id
    }

    /// Schedule an event with a caller-supplied stable event identity key.
    ///
    /// Under [`TieOrder::Seeded`], tie-breaking hashes `(seed, at, stable_key)`
    /// statelessly rather than drawing from a mutable PRNG counter, so deleting
    /// unrelated earlier steps during failure shrinking does not reshuffle
    /// simultaneous-event ordering of later steps.
    pub fn schedule_with_key(&mut self, at: MonoTime, stable_key: u64, payload: E) -> EventId {
        let id = EventId(self.next_id);
        self.next_id = self.next_id.checked_add(1).expect("EventId overflow");
        let seq = self.next_seq;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .expect("EventQueue seq overflow");
        let tie = match self.tie_order {
            TieOrder::Fifo => seq,
            TieOrder::Lifo => u64::MAX - seq,
            TieOrder::Seeded(_) => mix64(
                self.tie_seed
                    ^ at.as_micros().wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    ^ stable_key.wrapping_mul(0xbf58_476d_1ce4_e5b9),
            ),
        };
        let key = (at, tie, id.0);
        self.entries.insert(
            key,
            ScheduledEvent {
                id,
                at,
                tie_key: tie,
                payload,
            },
        );
        self.index.insert(id, key);
        id
    }

    pub fn schedule_after(
        &mut self,
        now: MonoTime,
        delay: MonoDuration,
        payload: E,
    ) -> Option<EventId> {
        let at = now.checked_add(delay)?;
        Some(self.schedule(at, payload))
    }

    /// Cancel a pending scheduled event. Returns `false` if already delivered,
    /// previously cancelled, or unknown.
    pub fn cancel(&mut self, id: EventId) -> bool {
        if let Some(key) = self.index.remove(&id) {
            self.entries.remove(&key).is_some()
        } else {
            false
        }
    }

    /// Pop the next event whose timestamp satisfies `at <= now`.
    pub fn pop_due(&mut self, now: MonoTime) -> Option<ScheduledEvent<E>> {
        let first_key = *self.entries.keys().next()?;
        if first_key.0 > now {
            return None;
        }
        let event = self.entries.remove(&first_key)?;
        self.index.remove(&event.id);
        Some(event)
    }

    /// Pop the earliest scheduled event regardless of current clock.
    pub fn pop_next(&mut self) -> Option<ScheduledEvent<E>> {
        let first_key = *self.entries.keys().next()?;
        let event = self.entries.remove(&first_key)?;
        self.index.remove(&event.id);
        Some(event)
    }

    /// Deterministically re-order all currently pending events scheduled at exact
    /// timestamp `at` using `rng` to explore alternative legal simultaneous schedules.
    pub fn permute_simultaneous(&mut self, at: MonoTime, rng: &mut Prng) {
        let matching_keys: Vec<_> = self
            .entries
            .range((at, 0, 0)..=(at, u64::MAX, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        if matching_keys.len() <= 1 {
            return;
        }
        let mut events = Vec::with_capacity(matching_keys.len());
        for key in matching_keys {
            if let Some(ev) = self.entries.remove(&key) {
                self.index.remove(&ev.id);
                events.push(ev);
            }
        }
        rng.shuffle(&mut events);
        for (slot, mut ev) in events.into_iter().enumerate() {
            ev.tie_key = slot as u64;
            let new_key = (at, slot as u64, ev.id.0);
            self.index.insert(ev.id, new_key);
            self.entries.insert(new_key, ev);
        }
    }
}

/// One observable action captured by a simulation harness for replay and parity comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEntry {
    pub step: usize,
    pub node: String,
    pub time: MonoTime,
    pub identity: String,
    pub action: String,
    pub outcome: String,
    pub resources: BTreeMap<String, u64>,
}

/// Ordered log of observable simulation actions, independent of pointers or thread IDs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceLog {
    entries: Vec<TraceEntry>,
}

impl TraceLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, entry: TraceEntry) {
        self.entries.push(entry);
    }

    pub fn entries(&self) -> &[TraceEntry] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn render_lines(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| {
                let mut res = String::new();
                for (idx, (k, v)) in e.resources.iter().enumerate() {
                    if idx > 0 {
                        res.push(',');
                    }
                    let _ = write!(&mut res, "{k}={v}");
                }
                format!(
                    "step={} node={} t={} id={} action={} outcome={} res=[{}]",
                    e.step, e.node, e.time, e.identity, e.action, e.outcome, res
                )
            })
            .collect()
    }

    pub fn assert_identical(&self, other: &Self, context: &str) {
        let left = self.render_lines();
        let right = other.render_lines();
        for (idx, (a, b)) in left.iter().zip(right.iter()).enumerate() {
            assert_eq!(
                a, b,
                "[{context}] trace diverged at observable entry #{idx}:\n  left:  {a}\n  right: {b}"
            );
        }
        assert_eq!(
            left.len(),
            right.len(),
            "[{context}] trace length diverged: left={} right={}",
            left.len(),
            right.len()
        );
    }
}

/// Compact replay history capturing every injected input step so assertion
/// failures emit the exact failing seed and replayable sequence.
#[derive(Clone, Debug, Default)]
pub struct ReplayRecorder {
    seed: u64,
    tie_order: Option<TieOrder>,
    steps: Vec<(usize, MonoTime, String)>,
}

impl ReplayRecorder {
    pub fn new(seed: u64, tie_order: TieOrder) -> Self {
        Self {
            seed,
            tie_order: Some(tie_order),
            steps: Vec::new(),
        }
    }

    pub fn push(&mut self, step: usize, time: MonoTime, input: impl Into<String>) {
        self.steps.push((step, time, input.into()));
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    pub fn format_failure(&self, message: &str) -> String {
        let mut out = String::new();
        let tie = self
            .tie_order
            .map(|t| t.label())
            .unwrap_or_else(|| "fifo".to_owned());
        let _ = writeln!(&mut out, "simulation invariant failed: {message}");
        let _ = writeln!(
            &mut out,
            "replay command env: SOMEIPX_SIM_REPLAY_SEED=0x{:016x} SOMEIPX_SIM_TIE_ORDER={tie}",
            self.seed
        );
        let _ = writeln!(
            &mut out,
            "replayable input sequence ({} steps):",
            self.steps.len()
        );
        let tail_start = self.steps.len().saturating_sub(64);
        if tail_start > 0 {
            let _ = writeln!(&mut out, "  ... ({tail_start} earlier steps omitted) ...");
        }
        for (step, time, input) in &self.steps[tail_start..] {
            let _ = writeln!(&mut out, "  [{step}] t={time} {input}");
        }
        out
    }

    pub fn assert_or_report(&self, condition: bool, message: impl AsRef<str>) {
        if !condition {
            panic!("{}", self.format_failure(message.as_ref()));
        }
    }
}

/// Completion table modeling single-terminal operation completion, cancellation,
/// late completions after cancellation, and duplicate completions.
#[derive(Clone, Debug, Default)]
pub struct CompletionTracker<R> {
    active: BTreeSet<u64>,
    cancelled: BTreeSet<u64>,
    completed: BTreeMap<u64, R>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionStatus {
    Committed,
    IgnoredCancelled,
    IgnoredDuplicate,
    IgnoredUnknown,
}

impl<R> CompletionTracker<R> {
    pub fn new() -> Self {
        Self {
            active: BTreeSet::new(),
            cancelled: BTreeSet::new(),
            completed: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, op_id: u64) -> bool {
        assert!(
            !self.cancelled.contains(&op_id) && !self.completed.contains_key(&op_id),
            "operation id {op_id} reused"
        );
        self.active.insert(op_id)
    }

    pub fn cancel(&mut self, op_id: u64) -> bool {
        if self.active.remove(&op_id) {
            self.cancelled.insert(op_id);
            true
        } else {
            false
        }
    }

    pub fn complete(&mut self, op_id: u64, result: R) -> CompletionStatus {
        if self.active.remove(&op_id) {
            self.completed.insert(op_id, result);
            CompletionStatus::Committed
        } else if self.cancelled.contains(&op_id) {
            CompletionStatus::IgnoredCancelled
        } else if self.completed.contains_key(&op_id) {
            CompletionStatus::IgnoredDuplicate
        } else {
            CompletionStatus::IgnoredUnknown
        }
    }

    pub fn outcome(&self, op_id: u64) -> Option<&R> {
        self.completed.get(&op_id)
    }

    pub fn in_flight_count(&self) -> usize {
        self.active.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn run_deterministic_micro_scenario(seed: u64, tie_order: TieOrder) -> TraceLog {
        let mut clock = VirtualClock::new();
        let mut queue = EventQueue::new(tie_order);
        let mut rng = Prng::new(seed);
        let mut tracker: CompletionTracker<&'static str> = CompletionTracker::new();
        let mut trace = TraceLog::new();
        let mut step = 0usize;

        // Schedule events with microsecond spacing and simultaneous timestamps.
        let t_base = MonoTime::from_micros(1_000);
        clock.advance_to(t_base);
        let d_1us = MonoDuration::from_micros(1);
        let d_50us = MonoDuration::from_micros(50);

        let id_before = queue.schedule(t_base.checked_add(d_1us).unwrap(), ("op", 1u64, "before"));
        let id_sim_a = queue.schedule(t_base.checked_add(d_50us).unwrap(), ("op", 2u64, "sim-a"));
        let id_sim_b = queue.schedule(t_base.checked_add(d_50us).unwrap(), ("op", 3u64, "sim-b"));
        let id_sim_c = queue.schedule(t_base.checked_add(d_50us).unwrap(), ("op", 4u64, "sim-c"));
        let id_cancel = queue.schedule(
            t_base.checked_add(MonoDuration::from_micros(75)).unwrap(),
            ("op", 5u64, "cancelled"),
        );

        for op in 1..=5 {
            assert!(tracker.register(op));
        }
        assert!(queue.cancel(id_cancel));
        assert!(tracker.cancel(5));
        assert!(!queue.cancel(id_cancel));

        // Verify overflow protection on schedule_after.
        assert_eq!(
            queue.schedule_after(MonoTime::MAX, d_1us, ("op", 99, "overflow")),
            None
        );

        // Just before deadline: nothing due at t_base.
        assert!(queue.pop_due(clock.now()).is_none());

        // Exact deadline (1us later): id_before fires.
        clock.advance(d_1us);
        let ev = queue.pop_due(clock.now()).expect("exact deadline due");
        assert_eq!(ev.id, id_before);
        assert_eq!(
            tracker.complete(ev.payload.1, "ok"),
            CompletionStatus::Committed
        );
        // Duplicate completion ignored.
        assert_eq!(
            tracker.complete(ev.payload.1, "dup"),
            CompletionStatus::IgnoredDuplicate
        );
        step += 1;
        trace.record(TraceEntry {
            step,
            node: "n0".into(),
            time: clock.now(),
            identity: format!("op={}", ev.payload.1),
            action: ev.payload.2.into(),
            outcome: "committed".into(),
            resources: BTreeMap::from([
                ("queued".into(), queue.len() as u64),
                ("in_flight".into(), tracker.in_flight_count() as u64),
                ("sample".into(), rng.range_inclusive_u64(10, 50)),
            ]),
        });

        // 1us before simultaneous deadline: still nothing due.
        clock.advance_to(MonoTime::from_micros(1_049));
        assert!(queue.pop_due(clock.now()).is_none());

        // Exact simultaneous deadline (1050us): drain all 3 in configured TieOrder.
        clock.advance(d_1us);
        assert_eq!(clock.now(), MonoTime::from_micros(1_050));
        let mut fired_ids = Vec::new();
        while let Some(ev) = queue.pop_due(clock.now()) {
            fired_ids.push(ev.id);
            let st = tracker.complete(ev.payload.1, "ok");
            assert_eq!(st, CompletionStatus::Committed);
            step += 1;
            trace.record(TraceEntry {
                step,
                node: "n0".into(),
                time: clock.now(),
                identity: format!("op={}", ev.payload.1),
                action: ev.payload.2.into(),
                outcome: format!("{st:?}"),
                resources: BTreeMap::from([
                    ("queued".into(), queue.len() as u64),
                    ("in_flight".into(), tracker.in_flight_count() as u64),
                    ("sample".into(), rng.range_inclusive_u64(10, 50)),
                ]),
            });
        }
        assert_eq!(fired_ids.len(), 3);
        match tie_order {
            TieOrder::Fifo => assert_eq!(fired_ids, vec![id_sim_a, id_sim_b, id_sim_c]),
            TieOrder::Lifo => assert_eq!(fired_ids, vec![id_sim_c, id_sim_b, id_sim_a]),
            TieOrder::Seeded(_) => {
                let set: BTreeSet<_> = fired_ids.into_iter().collect();
                assert_eq!(set, BTreeSet::from([id_sim_a, id_sim_b, id_sim_c]));
            }
        }

        // Late completion after cancellation arrives after deadline (1076us): ignored cleanly.
        clock.advance_to(MonoTime::from_micros(1_076));
        assert!(queue.pop_due(clock.now()).is_none());
        let late = tracker.complete(5, "late");
        assert_eq!(late, CompletionStatus::IgnoredCancelled);
        assert_eq!(tracker.outcome(5), None);
        assert_eq!(tracker.in_flight_count(), 0);
        step += 1;
        trace.record(TraceEntry {
            step,
            node: "n0".into(),
            time: clock.now(),
            identity: "op=5".into(),
            action: "late_completion".into(),
            outcome: format!("{late:?}"),
            resources: BTreeMap::from([
                ("queued".into(), queue.len() as u64),
                ("in_flight".into(), tracker.in_flight_count() as u64),
            ]),
        });

        trace
    }

    #[test]
    fn simultaneous_event_tie_orders_and_explicit_permutation() {
        let fifo = run_deterministic_micro_scenario(0x1234, TieOrder::Fifo);
        let lifo = run_deterministic_micro_scenario(0x1234, TieOrder::Lifo);
        let seeded = run_deterministic_micro_scenario(0x1234, TieOrder::Seeded(0xabcd));

        // Same seed + same tie order reproduces identical trace.
        fifo.assert_identical(
            &run_deterministic_micro_scenario(0x1234, TieOrder::Fifo),
            "fifo-repeat",
        );
        seeded.assert_identical(
            &run_deterministic_micro_scenario(0x1234, TieOrder::Seeded(0xabcd)),
            "seeded-repeat",
        );

        // Varying tie order explores different legal simultaneous event orders.
        assert_ne!(fifo.render_lines(), lifo.render_lines());

        // Explicit permutation at one timestamp reorders simultaneous events deterministically.
        let mut queue = EventQueue::new(TieOrder::Fifo);
        let at = MonoTime::from_micros(500);
        for v in 0..8u32 {
            queue.schedule(at, v);
        }
        let mut rng = Prng::new(0x55aa);
        queue.permute_simultaneous(at, &mut rng);
        let mut order = Vec::new();
        while let Some(ev) = queue.pop_due(at) {
            order.push(ev.payload);
        }
        assert_eq!(order.len(), 8);
        assert_ne!(order, vec![0, 1, 2, 3, 4, 5, 6, 7]);
        let mut sorted = order.clone();
        sorted.sort();
        assert_eq!(sorted, vec![0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn failure_replay_report_includes_seed_and_sequence() {
        let mut rec = ReplayRecorder::new(0xdead_beef, TieOrder::Lifo);
        rec.push(0, MonoTime::from_micros(10), "provide(svc=0x1234)");
        rec.push(1, MonoTime::from_micros(25), "advance(15us)");
        let msg = rec.format_failure("expected 1 packet");
        assert!(msg.contains("SOMEIPX_SIM_REPLAY_SEED=0x00000000deadbeef"));
        assert!(msg.contains("SOMEIPX_SIM_TIE_ORDER=lifo"));
        assert!(msg.contains("[0] t=10us provide(svc=0x1234)"));
        assert!(msg.contains("[1] t=25us advance(15us)"));
    }

    #[test]
    fn cross_process_identical_replay_matches_step_by_step() {
        if let Ok(mode) = std::env::var("SOMEIPX_SIM_CHILD_REPLAY") {
            let seed = parse_seed(&mode).unwrap();
            let trace = run_deterministic_micro_scenario(seed, TieOrder::Seeded(0x7777));
            for line in trace.render_lines() {
                println!("TRACE_LINE:{line}");
            }
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let run_child = || {
            let out = Command::new(&exe)
                .args([
                    "--exact",
                    "tests::cross_process_identical_replay_matches_step_by_step",
                    "--nocapture",
                ])
                .env("SOMEIPX_SIM_CHILD_REPLAY", "0x51a7_cafe")
                .output()
                .expect("spawn replay child");
            assert!(out.status.success(), "child failed: {:?}", out);
            String::from_utf8(out.stdout)
                .unwrap()
                .lines()
                .filter_map(|line| line.strip_prefix("TRACE_LINE:").map(str::to_owned))
                .collect::<Vec<_>>()
        };
        let first = run_child();
        let second = run_child();
        assert!(!first.is_empty());
        assert_eq!(first, second, "cross-process replay diverged");
    }
}
